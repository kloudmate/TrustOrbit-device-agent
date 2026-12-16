//go:build darwin || windows

// Command agent is the user part of the device agent: the menu icon and the local sign-in page, in
// each session of a person. It holds no token: it hands each one to the service at once.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"image"
	"image/color"
	"image/png"
	"log/slog"
	"os"
	"reflect"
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
	// statusPoll is how often the user part asks the service for its status. A wake from sleep fires
	// the waiting tick at once.
	statusPoll = time.Minute
	// pageTouchWait is how long the user part waits for the first request to the page it opened,
	// before it names a block of the loopback listener.
	pageTouchWait = 60 * time.Second
	// sessionLockRead is how often the user part reads the screen lock in its session.
	sessionLockRead = 15 * time.Minute
)

func main() {
	logger := slog.New(logs.New(logs.UserPart))
	regions := region.BuiltIn()
	if len(regions) == 0 {
		logger.Error("user part stopped", "cause", "no_region")
		os.Exit(1)
	}
	a := &agent{logger: logger, region: regions[0], calls: region.NewClient(), items: map[menu.ItemID]*systray.MenuItem{}}
	systray.Run(a.ready, func() {})
}

type agent struct {
	logger *slog.Logger
	// region is the one region of this build. The person never picks one.
	region region.Region
	calls  *region.Client
	items  map[menu.ItemID]*systray.MenuItem

	mu      sync.Mutex
	status  *channel.Status
	page    *signin.Page
	blocked bool
	// offered says that this login session already opened the page by itself.
	offered    bool
	lockSent   *read.SessionLock
	lockReadAt time.Time
}

func (a *agent) ready() {
	setIcon(trayIcon())
	systray.SetTooltip("TrustOrbit Agent")
	for _, id := range menu.Order {
		item := systray.AddMenuItem("", "")
		a.items[id] = item
		go a.follow(id, item)
	}
	ctx := context.Background()
	go func() {
		ticker := time.NewTicker(statusPoll)
		defer ticker.Stop()
		for {
			a.poll(ctx)
			<-ticker.C
		}
	}()
}

// follow opens what a click on the item asks for.
func (a *agent) follow(id menu.ItemID, item *systray.MenuItem) {
	for range item.ClickedCh {
		if id == menu.SignIn {
			a.openSignIn(context.Background())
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
	if err != nil {
		a.status = nil
		a.logger.Warn("service status not read", "cause", "channel")
	} else {
		a.status = &status
	}
	offer := err == nil && status.State == channel.StateNeedsSignIn && !a.offered
	if offer {
		a.offered = true
	}
	a.mu.Unlock()
	if offer {
		a.openSignIn(ctx)
	}
	if err == nil && status.State != channel.StateNeedsSignIn {
		a.sendSessionLock(ctx)
	}
	a.refreshMenu()
}

func (a *agent) menuItems() []menu.Item {
	a.mu.Lock()
	defer a.mu.Unlock()
	return menu.Items(menu.Input{Status: a.status, Blocked: a.blocked, AppOrigin: a.region.AppOrigin, Zone: time.Local})
}

func (a *agent) refreshMenu() {
	for _, it := range a.menuItems() {
		item := a.items[it.ID]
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
	page := a.page
	a.mu.Unlock()
	if page != nil {
		if err := openURL(page.URL()); err != nil {
			a.logger.Warn("browser not opened", "cause", "open")
		}
		return
	}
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

// watch serves the page, names a block when no request reaches it, and forgets it at its end.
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
	if err := <-served; err != nil {
		a.logger.Error("sign-in page stopped", "cause", "serve")
	}
	a.mu.Lock()
	if a.page == page {
		a.page, a.blocked = nil, false
	}
	a.mu.Unlock()
	a.poll(ctx)
}

// sendSessionLock hands the screen lock of this session to the service when it changed.
func (a *agent) sendSessionLock(ctx context.Context) {
	a.mu.Lock()
	due := time.Since(a.lockReadAt) >= sessionLockRead
	if due {
		a.lockReadAt = time.Now()
	}
	sent := a.lockSent
	a.mu.Unlock()
	if !due {
		return
	}
	lock := readSessionLock(ctx)
	if lock == nil || reflect.DeepEqual(lock, sent) {
		return
	}
	if err := (service{}).KeepSessionLock(*lock); err != nil {
		a.logger.Warn("session lock not kept", "cause", "channel")
		return
	}
	a.mu.Lock()
	a.lockSent = lock
	a.mu.Unlock()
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
		return channel.Answer{}, errors.New("the service refused: " + answer.Error)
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

func (s service) StoreToken(req channel.TokenRequest) error {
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

// trayIcon draws the icon of the menu: a ring with a dot, black on clear, at twice the size of the
// menu bar for sharp screens.
func trayIcon() []byte {
	const size = 44
	img := image.NewNRGBA(image.Rect(0, 0, size, size))
	center := float64(size-1) / 2
	for y := range size {
		for x := range size {
			dx, dy := float64(x)-center, float64(y)-center
			d := dx*dx + dy*dy
			if (d >= 14*14 && d <= 19*19) || d <= 5*5 {
				img.Set(x, y, color.NRGBA{A: 255})
			}
		}
	}
	var out bytes.Buffer
	if err := png.Encode(&out, img); err != nil {
		panic("menu icon not drawn: " + err.Error())
	}
	return out.Bytes()
}
