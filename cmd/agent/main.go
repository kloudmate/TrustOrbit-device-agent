//go:build darwin || windows

// Command agent is the user part of the device agent: the menu icon and the local sign-in page, in
// each session of a person. It holds no token: it hands each one to the service at once.
package main

import (
	"context"
	"crypto/rand"
	"errors"
	"log/slog"
	"net/url"
	"os"
	"sync"
	"time"

	"fyne.io/systray"

	"github.com/kloudmate/trustorbit-device-agent/internal/channel"
	"github.com/kloudmate/trustorbit-device-agent/internal/logs"
	"github.com/kloudmate/trustorbit-device-agent/internal/menu"
	"github.com/kloudmate/trustorbit-device-agent/internal/read"
	"github.com/kloudmate/trustorbit-device-agent/internal/region"
	"github.com/kloudmate/trustorbit-device-agent/internal/signin"
)

const (
	// statusPoll is how often the user part asks the service for its status.
	statusPoll = time.Minute
	// pageTouchWait is how long the user part waits for the first request to the page it opened,
	// before it names a block of the loopback listener.
	pageTouchWait = 60 * time.Second
)

// refreshGaps are the waits between the reads of the status that follow a Check now, a sign-in or
// a sign-out, so the menu shows the answer of the region within seconds, not at the next poll.
var refreshGaps = []time.Duration{2 * time.Second, 5 * time.Second, 15 * time.Second}

// checkingShown is how long Check now reads Checking… after a click. The status read at 7 s, after
// the report, ends it.
const checkingShown = 5 * time.Second

func main() {
	logger := slog.New(logs.New(logs.UserPart))
	regions := region.BuiltIn()
	if len(regions) == 0 {
		logger.Error("user part stopped", "cause", "no_region")
		os.Exit(1)
	}
	a := &agent{
		logger:  logger,
		region:  regions[0],
		calls:   region.NewClient(),
		items:   map[menu.ItemID]*systray.MenuItem{},
		refresh: make(chan struct{}, 1),
	}
	systray.Run(a.ready, func() {})
}

type agent struct {
	logger *slog.Logger
	// region is the one region of this build. The person never picks one.
	region region.Region
	calls  *region.Client
	items  map[menu.ItemID]*systray.MenuItem
	// refresh asks the poll loop to read the status now and again over the next seconds.
	refresh chan struct{}

	lock lockSender

	statusFailure statusFailure

	// paint keeps one refresh of the menu and its icon at a time.
	paint sync.Mutex
	icon  menu.Icon

	mu     sync.Mutex
	status *channel.Status
	checks menu.Watch
	page   *signin.Page
	// starting holds the slot of the page while one starts, so two clicks start one page.
	starting bool
	blocked  bool
	// stopped says that the last status poll got no answer of the service.
	stopped bool
	// checkingUntil is when Check now stops reading Checking… after a click.
	checkingUntil time.Time
	// offered says that this login session already opened the page by itself.
	offered bool
}

func (a *agent) ready() {
	a.icon = menu.IconPlain
	setIcon(a.icon.PNG())
	systray.SetTooltip("TrustOrbit Agent")
	for _, id := range menu.Order {
		if id == menu.Separator {
			systray.AddSeparator()
			continue
		}
		item := systray.AddMenuItem("", "")
		a.items[id] = item
		go a.follow(id, item)
	}
	go a.pollLoop(context.Background())
	go followProgram(a.logger, systray.Quit)
}

// pollLoop reads the status at once, each minute, and at each gap of refreshGaps after a refresh
// request.
func (a *agent) pollLoop(ctx context.Context) {
	ticker := time.NewTicker(statusPoll)
	defer ticker.Stop()
	var soon <-chan time.Time
	var gaps []time.Duration
	for {
		a.poll(ctx)
		select {
		case <-ticker.C:
			continue
		case <-a.refresh:
			gaps = refreshGaps
		case <-soon:
		}
		soon = nil
		if len(gaps) > 0 {
			soon = time.After(gaps[0])
			gaps = gaps[1:]
		}
	}
}

// refreshSoon asks the poll loop to read the status now and over the next seconds.
func (a *agent) refreshSoon() {
	select {
	case a.refresh <- struct{}{}:
	default:
	}
}

// follow opens what a click on the item asks for.
func (a *agent) follow(id menu.ItemID, item *systray.MenuItem) {
	for range item.ClickedCh {
		switch id {
		case menu.SignIn:
			a.openSignIn(context.Background())
			continue
		case menu.SignOut:
			a.signOut()
			continue
		case menu.CheckNow:
			a.checkNow(context.Background())
			continue
		case menu.Quit:
			// The menu goes until the next login. The service keeps reading and reporting.
			systray.Quit()
			continue
		}
		for _, it := range a.menuItems() {
			if it.ID == id && it.URL != "" {
				if err := openURL(it.URL); err != nil {
					a.logger.Warn("browser not opened", "cause", "open")
				}
			}
		}
	}
}

func (a *agent) poll(ctx context.Context) {
	status, err := service{}.Status()
	a.mu.Lock()
	a.stopped = err != nil && !channel.Rejected(err)
	if err != nil {
		a.status = nil
		if cause, log := a.statusFailure.failed(err); log {
			a.logger.Warn("service status not read", "cause", cause)
		}
	} else {
		a.status = &status
		a.statusFailure.read()
	}
	notices := a.checks.Notices(a.status)
	offer := err == nil && status.State == channel.StateNeedsSignIn && !a.offered
	if offer {
		a.offered = true
	}
	a.mu.Unlock()
	for _, check := range notices {
		if err := notify(check); err != nil {
			a.logger.Warn("notification not shown", "cause", "notify")
		}
	}
	if offer {
		a.openSignIn(ctx)
	}
	switch {
	case err != nil:
	case status.State == channel.StateNeedsSignIn || status.State == channel.StateOtherAccount:
		a.lock.signedOut()
	default:
		a.sendSessionLock(ctx)
	}
	a.refreshMenu()
}

func (a *agent) menuInput() menu.Input {
	a.mu.Lock()
	defer a.mu.Unlock()
	return menu.Input{
		Status:    a.status,
		Stopped:   a.stopped,
		Blocked:   a.blocked,
		Checking:  time.Now().Before(a.checkingUntil),
		AppOrigin: a.region.AppOrigin,
	}
}

func (a *agent) menuItems() []menu.Item {
	return menu.Items(a.menuInput())
}

func (a *agent) refreshMenu() {
	a.paint.Lock()
	defer a.paint.Unlock()
	in := a.menuInput()
	if icon := menu.IconOf(in); icon != a.icon {
		a.icon = icon
		setIcon(icon.PNG())
	}
	for _, it := range menu.Items(in) {
		item, ok := a.items[it.ID]
		if !ok {
			continue
		}
		item.SetTitle(it.Title)
		if it.Clickable {
			item.Enable()
		} else {
			item.Disable()
		}
		if it.Shown {
			item.Show()
		} else {
			item.Hide()
		}
	}
}

// openSignIn opens the live page again, or starts a new one.
func (a *agent) openSignIn(ctx context.Context) {
	a.mu.Lock()
	page, starting := a.page, a.starting
	if page == nil && !starting {
		a.starting = true
	}
	a.mu.Unlock()
	if starting {
		return
	}
	if page != nil {
		if err := openURL(page.URL()); err != nil {
			a.logger.Warn("browser not opened", "cause", "open")
		}
		return
	}
	defer func() {
		a.mu.Lock()
		a.starting = false
		a.mu.Unlock()
	}()
	system, err := read.SystemOS()
	if err != nil {
		a.logger.Error("sign-in page not started", "cause", "os")
		return
	}
	page, err = signin.Start(signin.Input{
		Region:  a.region,
		Calls:   a.calls,
		Service: service{},
		OS:      system,
		Random:  rand.Reader,
		Now:     time.Now,
		Logger:  a.logger,
	})
	if err != nil {
		a.logger.Error("sign-in page not started", "cause", "listen")
		return
	}
	a.mu.Lock()
	a.page, a.blocked = page, false
	a.mu.Unlock()
	go a.watch(ctx, page)
	if err := openURL(page.URL()); err != nil {
		a.logger.Warn("browser not opened", "cause", "open")
	}
}

// watch serves the page, names a block when no request reaches it, and forgets it at the end of the
// sign-in or of the page. An ended page goes on serving its stylesheet until its lifetime passes.
func (a *agent) watch(ctx context.Context, page *signin.Page) {
	served := make(chan error, 1)
	go func() { served <- page.Serve(ctx) }()
	wait := time.NewTimer(pageTouchWait)
	defer wait.Stop()
	select {
	case <-page.Touched():
	case <-wait.C:
		a.logger.Warn("sign-in page got no request", "cause", "loopback_blocked")
		a.mu.Lock()
		a.blocked = true
		a.mu.Unlock()
		a.refreshMenu()
	case err := <-served:
		served <- err
	}
	select {
	case <-page.Done():
		go func() {
			if err := <-served; err != nil {
				a.logger.Error("sign-in page stopped", "cause", "serve")
			}
		}()
	case err := <-served:
		if err != nil {
			a.logger.Error("sign-in page stopped", "cause", "serve")
		}
	}
	a.mu.Lock()
	if a.page == page {
		a.page, a.blocked = nil, false
	}
	a.mu.Unlock()
	a.refreshSoon()
}

// signOut asks the service to sign the device out, once the person confirmed it. The service tells
// the region and keeps the token until the region confirms.
func (a *agent) signOut() {
	if !confirmSignOut() {
		return
	}
	if err := (service{}).SignOut(); err != nil {
		a.logger.Warn("sign-out not asked", "cause", "channel")
	} else {
		// After a sign-out, the sign-in page opens only on a click.
		a.mu.Lock()
		a.offered = true
		a.mu.Unlock()
	}
	a.refreshSoon()
}

// checkNow asks the service to read the device and report at once, with the screen lock of this
// session read now, so the report holds a change the person just made. The service keeps its own
// bounds and ignores a click past them.
func (a *agent) checkNow(ctx context.Context) {
	a.mu.Lock()
	a.checkingUntil = time.Now().Add(checkingShown)
	a.mu.Unlock()
	a.refreshMenu()
	lock := readSessionLock(ctx)
	if err := (service{}).CheckNow(lock); err != nil {
		a.logger.Warn("check now not asked", "cause", "channel")
	} else if lock != nil {
		a.lock.kept(lock)
	}
	a.refreshSoon()
}

// sendSessionLock hands the screen lock of this session to the service when it changed.
func (a *agent) sendSessionLock(ctx context.Context) {
	if !a.lock.due(time.Now()) {
		return
	}
	lock := readSessionLock(ctx)
	if !a.lock.changed(lock) {
		return
	}
	if err := (service{}).KeepSessionLock(*lock); err != nil {
		a.logger.Warn("session lock not kept", "cause", "channel")
		return
	}
	a.lock.kept(lock)
}

// service holds the requests to the service. Each opens one connection, whose server end the
// channel checks first.
type service struct{}

func (service) exchange(req channel.Request) (channel.Answer, error) {
	conn, err := channel.Dial()
	if err != nil {
		return channel.Answer{}, err
	}
	defer conn.Close()
	answer, err := channel.Exchange(conn, req)
	if err != nil {
		return channel.Answer{}, err
	}
	if answer.Error != "" {
		return channel.Answer{}, &channel.Refusal{Code: answer.Error}
	}
	return answer, nil
}

func (s service) Status() (channel.Status, error) {
	answer, err := s.exchange(channel.Request{Kind: channel.KindStatus})
	if err != nil {
		return channel.Status{}, err
	}
	if answer.Status == nil {
		return channel.Status{}, errors.New("the service gave no status")
	}
	return *answer.Status, nil
}

func (s service) Sign(req channel.SignRequest) (string, error) {
	answer, err := s.exchange(channel.Request{Kind: channel.KindSign, Sign: &req})
	if err != nil {
		return "", err
	}
	if answer.Signature == "" {
		return "", errors.New("the service gave no signature")
	}
	return answer.Signature, nil
}

// StoreToken hands the token to the service with the screen lock of this session, so the first
// report holds it and no second report follows for the lock alone.
func (s service) StoreToken(req channel.TokenRequest) error {
	req.SessionLock = readSessionLock(context.Background())
	answer, err := s.exchange(channel.Request{Kind: channel.KindToken, Token: &req})
	if err != nil {
		return err
	}
	if !answer.Stored {
		return errors.New("the service did not store the token")
	}
	return nil
}

func (s service) KeepSessionLock(lock read.SessionLock) error {
	answer, err := s.exchange(channel.Request{Kind: channel.KindSessionLock, SessionLock: &lock})
	if err != nil {
		return err
	}
	if !answer.Kept {
		return errors.New("the service did not keep the session lock")
	}
	return nil
}

func (s service) SignOut() error {
	answer, err := s.exchange(channel.Request{Kind: channel.KindSignOut})
	if err != nil {
		return err
	}
	if !answer.SigningOut {
		return errors.New("the service did not take the sign-out")
	}
	return nil
}

func (s service) CheckNow(lock *read.SessionLock) error {
	answer, err := s.exchange(channel.Request{Kind: channel.KindCheckNow, SessionLock: lock})
	if err != nil {
		return err
	}
	if !answer.Checking {
		return errors.New("the service did not take the Check now")
	}
	return nil
}

// webAddress gives the address again in its parsed form, or an error unless it is an absolute http
// or https address with a host.
func webAddress(address string) (string, error) {
	u, err := url.Parse(address)
	if err != nil {
		return "", err
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.Opaque != "" || u.User != nil {
		return "", errors.New("not a web address")
	}
	return u.String(), nil
}
