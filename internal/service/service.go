// Package service is the service of the device agent: it keeps the device token, answers the local
// channel and sends the reports.
package service

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/kloudmate/trustorbit-device-agent/internal/channel"
	"github.com/kloudmate/trustorbit-device-agent/internal/read"
	"github.com/kloudmate/trustorbit-device-agent/internal/region"
	"github.com/kloudmate/trustorbit-device-agent/internal/report"
	"github.com/kloudmate/trustorbit-device-agent/internal/store"
)

const (
	// The built-in range of the report interval. A server fault changes only how often the agent
	// reports, within this range.
	minIntervalHours = 1
	maxIntervalHours = 24
	// The agent reports at the interval minus this margin, so a tick at the same second never misses
	// the interval by the latency of the last call.
	intervalMargin = 5 * time.Minute
	// MaxNameLength bounds the name of a device.
	MaxNameLength = 64
	// checkNowGap is the least time between two Check now requests that the service takes. A
	// request within it changes nothing, so a person or a peer cannot flood the region.
	checkNowGap = time.Minute
	// The region takes at most 12 reports of a device in its window of one hour. The service takes a
	// Check now only while fewer than checkNowBudget reports went out in the last hour, so the ticks,
	// the changes and a sign-in keep room under that limit.
	checkNowBudget = 10
	reportWindow   = time.Hour
)

// The reasons that the service wakes up.
type wake int

const (
	wakeTick wake = iota
	wakeRetry
	wakeEnrolled
	// wakeSession follows a new session lock. It reports only what a tick would report.
	wakeSession
	wakeSignOut
	// wakeCheck follows a Check now of the person. It reports even when no value changed.
	wakeCheck
)

type Input struct {
	Store               *store.Store
	Identity            store.Identity
	HardwareFingerprint string
	Regions             []region.Region
	Client              *region.Client
	Read                func(context.Context, read.Input) (read.Output, error)
	Now                 func() time.Time
	// DefaultName is the computer name that the person confirms or changes at the sign-in.
	DefaultName string
	Logger      *slog.Logger
}

type Service struct {
	Input
	enrolled       chan struct{}
	sessionChanged chan struct{}
	signOutAsked   chan struct{}
	checkAsked     chan struct{}

	mu         sync.Mutex
	enrollment *store.Enrollment
	state      string
	attempt    int
	retryAt    time.Time
	// holdUntil keeps each report back until the wait that the region asked for has passed.
	holdUntil time.Time
	// checkedAt is the time of the last Check now that the service took.
	checkedAt time.Time
	// unreadLogged names the values not read, with their causes, that the log holds last.
	unreadLogged string
}

// New loads the enrollment of the device, if any.
func New(in Input) (*Service, error) {
	enrollment, err := in.Store.Enrollment()
	if err != nil {
		return nil, err
	}
	s := &Service{
		Input:          in,
		enrolled:       make(chan struct{}, 1),
		sessionChanged: make(chan struct{}, 1),
		signOutAsked:   make(chan struct{}, 1),
		checkAsked:     make(chan struct{}, 1),
		enrollment:     enrollment,
	}
	s.state = channel.StateNeedsSignIn
	if enrollment != nil {
		s.state = channel.StateReporting
	}
	if enrollment != nil && enrollment.HoldUntil.After(in.Now()) {
		s.holdUntil, s.retryAt = enrollment.HoldUntil, enrollment.HoldUntil
	}
	if enrollment != nil && enrollment.SigningOut {
		s.signOutAsked <- struct{}{}
	}
	return s, nil
}

// Run reads at each tick and reports when a report is due. With no device token, it sends nothing.
func (s *Service) Run(ctx context.Context) error {
	for {
		next, cause := s.nextWake()
		timer := time.NewTimer(max(next.Sub(s.Now()), 0))
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-s.enrolled:
			timer.Stop()
			cause = wakeEnrolled
		case <-s.sessionChanged:
			timer.Stop()
			cause = wakeSession
		case <-s.signOutAsked:
			timer.Stop()
			cause = wakeSignOut
		case <-s.checkAsked:
			timer.Stop()
			cause = wakeCheck
		case <-timer.C:
		}
		s.cycle(ctx, cause)
	}
}

// nextWake gives the next tick at the second of the hour of this install, or the retry of a failed
// report when that comes first. Each wait of a retry ends early at the next tick, which reads again.
func (s *Service) nextWake() (time.Time, wake) {
	now := s.Now()
	tick := now.Truncate(time.Hour).Add(time.Duration(s.Identity.TickSecond) * time.Second)
	if !tick.After(now) {
		tick = tick.Add(time.Hour)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.retryAt.IsZero() && s.retryAt.Before(tick) {
		return s.retryAt, wakeRetry
	}
	return tick, wakeTick
}

// cycle reads the device and reports when a report is due: at once after an enrollment, at a retry
// or a Check now, when a value changed since the last accepted report, or when that report is at
// least the interval old. Once the person asked to sign out, it sends the sign-out instead of a
// report. Within a wait that the region asked for, only a new enrollment reports.
func (s *Service) cycle(ctx context.Context, cause wake) {
	s.mu.Lock()
	enrollment := s.enrollment
	held := s.held()
	if cause == wakeTick && !held {
		s.retryAt = time.Time{}
	}
	s.mu.Unlock()
	if enrollment == nil || (held && cause != wakeEnrolled) {
		return
	}
	if enrollment.SigningOut {
		s.signOut(ctx, *enrollment)
		return
	}
	out, err := s.Read(ctx, read.Input{
		Person:  enrollment.LocalAccount,
		Kept:    enrollment.PersonValues,
		Session: enrollment.SessionLock,
	})
	if err != nil {
		s.Logger.Warn("device read failed", "cause", "os")
		return
	}
	s.logUnread(out.Unread)
	e := *enrollment
	if !reflect.DeepEqual(out.Person, e.PersonValues) {
		e.PersonValues = out.Person
		s.keepPersonValues(e)
	}
	now := s.Now()
	built, err := report.Build(report.BuildInput{ReadAt: now, AgentVersion: report.AgentVersion, Reads: out.Reads})
	if err != nil {
		s.Logger.Error("report not built", "cause", "published_list")
		return
	}
	key, err := report.ReadsKey(built)
	if err != nil {
		s.Logger.Error("report not built", "cause", "encode")
		return
	}
	interval := time.Duration(clampInterval(e.IntervalHours)) * time.Hour
	due := (cause != wakeTick && cause != wakeSession) || key != e.LastReadsKey ||
		e.LastReportAt.IsZero() || now.Sub(e.LastReportAt) >= interval-intervalMargin
	if !due {
		return
	}
	s.send(ctx, e, built, key)
}

// logUnread logs each value that could not be read, with its cause, once while the causes stay
// the same, so each read does not repeat the line.
func (s *Service) logUnread(unread []read.Unread) {
	var key strings.Builder
	for _, u := range unread {
		key.WriteString(u.Field + ":" + u.Cause + ";")
	}
	s.mu.Lock()
	changed := key.String() != s.unreadLogged
	s.unreadLogged = key.String()
	s.mu.Unlock()
	if !changed {
		return
	}
	for _, u := range unread {
		s.Logger.Warn("value not read", "field", u.Field, "cause", u.Cause)
	}
}

// keepPersonValues stores the newest values of the person at once, also when no report is due, so
// a logoff right after this read still reports them.
func (s *Service) keepPersonValues(e store.Enrollment) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.current(e.DeviceToken) {
		return
	}
	kept := *s.enrollment
	kept.PersonValues = e.PersonValues
	if err := s.Store.SaveEnrollment(kept); err != nil {
		s.Logger.Error("person values not stored", "cause", "store")
		return
	}
	s.enrollment = &kept
}

func (s *Service) send(ctx context.Context, enrollment store.Enrollment, built report.Report, key string) {
	sent := enrollment.DeviceToken
	target, ok := region.OfToken(sent, s.Regions)
	if !ok {
		s.dropToken(sent, "token_region")
		return
	}
	s.noteReport(sent)
	answer, err := s.Client.SendReport(ctx, region.ReportInput{
		Region:         target,
		DeviceToken:    sent,
		OrganizationID: enrollment.OrganizationID,
		DeviceID:       enrollment.DeviceID,
		Report:         built,
	})
	switch {
	case err == nil:
		enrollment.IntervalHours = clampInterval(answer.IntervalHours)
		enrollment.LatestVersion = answer.LatestVersion
		enrollment.LastReportAt = s.Now()
		enrollment.LastReadsKey = key
		enrollment.FailingChecks = answer.FailingChecks
		s.accepted(enrollment)
	case region.Unauthenticated(err):
		s.dropToken(sent, "unauthenticated")
	case region.Gone(err):
		s.dropToken(sent, "not_found")
	case region.Paused(err):
		s.settle(sent, channel.StatePaused, "paused")
	case region.ClockRefused(err):
		s.settle(sent, channel.StateClock, "clock")
	case region.RetryAfter(err) > 0:
		s.retry(retryInput{token: sent, wait: region.RetryAfter(err), hold: true, event: "report failed", cause: "too_many_reports"})
	default:
		s.retry(retryInput{token: sent, backoff: true, event: "report failed", cause: statusCause(err)})
	}
}

// signOut ends the device token at the region, and forgets it only once the region confirmed the
// sign-out, so a device never drops out unseen. A token that the region already ended by a move, a
// revoke or the end of its person, or whose device or organization is gone, has no sign-out to
// record.
func (s *Service) signOut(ctx context.Context, enrollment store.Enrollment) {
	sent := enrollment.DeviceToken
	target, ok := region.OfToken(sent, s.Regions)
	if !ok {
		s.dropToken(sent, "token_region")
		return
	}
	err := s.Client.SignOut(ctx, region.SignOutInput{
		Region:         target,
		DeviceToken:    sent,
		OrganizationID: enrollment.OrganizationID,
		DeviceID:       enrollment.DeviceID,
	})
	switch {
	case err == nil:
		s.dropToken(sent, "signed_out")
	case region.Unauthenticated(err):
		s.dropToken(sent, "unauthenticated")
	case region.Gone(err):
		s.dropToken(sent, "not_found")
	case region.RetryAfter(err) > 0:
		s.retry(retryInput{token: sent, wait: region.RetryAfter(err), hold: true, event: "sign-out failed", cause: "too_many_requests"})
	default:
		s.retry(retryInput{token: sent, backoff: true, event: "sign-out failed", cause: statusCause(err)})
	}
}

func statusCause(err error) string {
	var refusal *region.Refusal
	if errors.As(err, &refusal) {
		return fmt.Sprintf("status_%d", refusal.Status)
	}
	return "network"
}

// current tells whether the token of an answer is still the stored one. An answer to a report that
// raced a new enrollment never touches the new token. The caller holds the lock.
func (s *Service) current(token string) bool {
	return s.enrollment != nil && s.enrollment.DeviceToken == token
}

// held tells whether the wait that the region asked for still lasts. No such wait passes
// region.MaxRetryAfter, so one that ends later comes from a clock that was set back, and the service
// forgets it. The region still refuses a report that comes too early, with a new wait. The caller
// holds the lock.
func (s *Service) held() bool {
	now := s.Now()
	if s.holdUntil.Sub(now) > region.MaxRetryAfter {
		s.holdUntil, s.retryAt = time.Time{}, time.Time{}
	}
	return now.Before(s.holdUntil)
}

func (s *Service) clearRetry() {
	s.attempt = 0
	s.retryAt = time.Time{}
	s.holdUntil = time.Time{}
}

// noteReport keeps the time of a report that goes out, with those of the last hour.
func (s *Service) noteReport(token string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.current(token) {
		return
	}
	now := s.Now()
	kept := *s.enrollment
	kept.RecentReports = append(recentReports(kept.RecentReports, now), now)
	if err := s.Store.SaveEnrollment(kept); err != nil {
		s.Logger.Error("report time not stored", "cause", "store")
	}
	s.enrollment = &kept
}

// recentReports gives the times within the report window before now. A time after now comes from a
// clock that was set back, and counts as now. So it keeps its place in the budget for one more window
// at most.
func recentReports(times []time.Time, now time.Time) []time.Time {
	var recent []time.Time
	for _, at := range times {
		if at.After(now) {
			at = now
		}
		if now.Sub(at) < reportWindow {
			recent = append(recent, at)
		}
	}
	return recent
}

func (s *Service) accepted(e store.Enrollment) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.current(e.DeviceToken) {
		return
	}
	// The session lock, the request to sign out and the time of this report can change over the
	// channel or before the call while the report is on its way.
	e.SessionLock = s.enrollment.SessionLock
	e.SigningOut = s.enrollment.SigningOut
	e.RecentReports = s.enrollment.RecentReports
	e.HoldUntil = time.Time{}
	if err := s.Store.SaveEnrollment(e); err != nil {
		s.Logger.Error("report progress not stored", "cause", "store")
	}
	s.enrollment = &e
	s.state = channel.StateReporting
	s.clearRetry()
	s.Logger.Info("report accepted", "interval_hours", e.IntervalHours)
}

// dropToken forgets a device token that the region no longer takes, so the person signs in again.
func (s *Service) dropToken(token, cause string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.current(token) {
		return
	}
	if err := s.Store.DropEnrollment(); err != nil {
		s.Logger.Error("device token not removed", "cause", "store")
	}
	s.enrollment = nil
	s.state = channel.StateNeedsSignIn
	s.clearRetry()
	s.Logger.Warn("device token dropped", "cause", cause)
}

// settle keeps the token and tries again at the next tick.
func (s *Service) settle(token, state, cause string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.current(token) {
		return
	}
	s.state = state
	s.clearRetry()
	s.Logger.Warn("report refused", "cause", cause)
}

type retryInput struct {
	token string
	// wait is the wait that the region asked for. With backoff, the wait comes from the attempt.
	wait    time.Duration
	backoff bool
	// hold keeps the ticks back too, until the wait has passed.
	hold bool
	// event names the failed call in the log.
	event string
	cause string
}

func (s *Service) retry(in retryInput) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.current(in.token) {
		return
	}
	wait := in.wait
	if in.backoff {
		wait = region.Backoff(s.attempt)
		s.attempt++
	}
	s.retryAt = s.Now().Add(wait)
	if !in.hold {
		s.state = channel.StateOffline
	} else {
		// The region answered, so the device is not offline: it only waits.
		s.state = channel.StateReporting
		s.holdUntil = s.retryAt
		kept := *s.enrollment
		kept.HoldUntil = s.holdUntil
		if err := s.Store.SaveEnrollment(kept); err != nil {
			s.Logger.Error("region wait not stored", "cause", "store")
		}
		s.enrollment = &kept
	}
	s.Logger.Warn(in.event, "cause", in.cause, "retry_in_seconds", int(wait.Seconds()))
}

func clampInterval(hours int) int {
	return min(max(hours, minIntervalHours), maxIntervalHours)
}

// SignedIn tells whether the service holds the enrollment of a person.
func (s *Service) SignedIn() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.enrollment != nil
}

// signedInBy tells whether the peer has the account that signed the device in. The caller holds the
// lock and has checked that an enrollment exists.
func (s *Service) signedInBy(peer channel.Peer) bool {
	return peer.Account != "" && peer.Account == s.enrollment.LocalAccount
}

// Status gives each account what the sign-in page needs, and the rest of the enrollment only to the
// account that signed the device in. A sign-out on its way shows to each account, as no account can
// sign the device in from the menu until the region confirms it.
func (s *Service) Status(peer channel.Peer) channel.Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	status := channel.Status{
		State:               s.state,
		HardwareFingerprint: s.HardwareFingerprint,
		PublicKey:           base64.RawURLEncoding.EncodeToString(s.Identity.PrivateKey.Public().(ed25519.PublicKey)),
		DefaultName:         s.DefaultName,
	}
	e := s.enrollment
	switch {
	case e == nil:
		return status
	case e.SigningOut:
		status.State = channel.StateSigningOut
	case !s.signedInBy(peer):
		status.State = channel.StateOtherAccount
	}
	if s.signedInBy(peer) {
		status.DeviceName = e.DeviceName
		status.OrganizationID = e.OrganizationID
		status.OrganizationName = e.OrganizationName
		status.LatestVersion = e.LatestVersion
		status.UpdateAvailable = report.Newer(e.LatestVersion, report.AgentVersion)
		status.FailingChecks = e.FailingChecks
	}
	return status
}

var sessionHashPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Sign signs the enrollment text of one sign-in. The service builds the text itself, with its own
// hardware fingerprint, and signs no other text. So the device key proves this device to the region and to
// nothing else.
func (s *Service) Sign(req channel.SignRequest) (string, error) {
	if !region.ValidOrganizationID(req.OrganizationID) || !sessionHashPattern.MatchString(req.SessionHash) {
		return "", errors.New("sign request off its pattern")
	}
	text := "trustorbit-enroll:v1:" + req.OrganizationID + ":" + s.HardwareFingerprint + ":" + req.SessionHash
	return base64.RawURLEncoding.EncodeToString(ed25519.Sign(s.Identity.PrivateKey, []byte(text))), nil
}

// StoreToken keeps the device token of a new enrollment with the local account of the peer and the
// screen lock of its session, and reports at once. So a sign-in sends one report.
func (s *Service) StoreToken(peer channel.Peer, req channel.TokenRequest) error {
	target, cause := tokenRefusal(peer, req, s.Regions)
	if cause != "" {
		s.Logger.Warn("device token not stored", "cause", cause)
		return errors.New("token request refused: " + cause)
	}
	e := store.Enrollment{
		DeviceToken:      req.DeviceToken,
		Region:           target.Name,
		OrganizationID:   req.OrganizationID,
		OrganizationName: req.OrganizationName,
		DeviceID:         req.DeviceID,
		DeviceName:       req.DeviceName,
		LocalAccount:     peer.Account,
		IntervalHours:    clampInterval(req.IntervalHours),
		LatestVersion:    req.LatestVersion,
		SessionLock:      req.SessionLock,
	}
	s.mu.Lock()
	err := s.Store.SaveEnrollment(e)
	if err == nil {
		s.enrollment = &e
		s.state = channel.StateReporting
		s.clearRetry()
	}
	s.mu.Unlock()
	if err != nil {
		s.Logger.Error("device token not stored", "cause", "store")
		return err
	}
	s.Logger.Info("device token stored")
	select {
	case s.enrolled <- struct{}{}:
	default:
	}
	return nil
}

// KeepSessionLock keeps the screen lock that the user part read in its session, only for the
// person who signed the device in. A value from the session of another account never reaches the
// report. A new value wakes the service, which reports when it changed the reads.
func (s *Service) KeepSessionLock(peer channel.Peer, lock read.SessionLock) error {
	if !lock.Valid() {
		return errors.New("session lock off its bounds")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case s.enrollment == nil:
		return errors.New("no person signed the device in")
	case !s.signedInBy(peer):
		return errors.New("the peer is not the person who signed the device in")
	}
	changed, err := s.keepLock(lock)
	if err != nil || !changed {
		return err
	}
	select {
	case s.sessionChanged <- struct{}{}:
	default:
	}
	return nil
}

// keepLock stores a new screen lock of the session. The caller holds the lock of the service and
// has checked the peer.
func (s *Service) keepLock(lock read.SessionLock) (bool, error) {
	if reflect.DeepEqual(s.enrollment.SessionLock, &lock) {
		return false, nil
	}
	kept := *s.enrollment
	kept.SessionLock = &lock
	if err := s.Store.SaveEnrollment(kept); err != nil {
		s.Logger.Error("session lock not stored", "cause", "store")
		return false, err
	}
	s.enrollment = &kept
	return true, nil
}

// SignOut keeps the request of the person who signed the device in to sign it out, and wakes the
// service to send it at once, or once the wait that the region asked for has passed. The token
// stays until the region confirms the sign-out.
func (s *Service) SignOut(peer channel.Peer) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case s.enrollment == nil:
		return errors.New("no person signed the device in")
	case !s.signedInBy(peer):
		s.Logger.Warn("sign-out refused", "cause", "peer_account")
		return errors.New("the peer is not the person who signed the device in")
	case s.enrollment.SigningOut:
		return nil
	}
	kept := *s.enrollment
	kept.SigningOut = true
	if err := s.Store.SaveEnrollment(kept); err != nil {
		s.Logger.Error("sign-out not stored", "cause", "store")
		return err
	}
	s.enrollment = &kept
	if !s.held() {
		s.clearRetry()
	}
	s.Logger.Info("sign-out asked")
	select {
	case s.signOutAsked <- struct{}{}:
	default:
	}
	return nil
}

// CheckNow wakes the service to read the device and report, at the request of the person who signed
// it in, with the screen lock that the user part just read in its session, if any. The service takes
// a Check now only when checkNowReady allows it: another changes nothing.
func (s *Service) CheckNow(peer channel.Peer, lock *read.SessionLock) error {
	if lock != nil && !lock.Valid() {
		return errors.New("session lock off its bounds")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case s.enrollment == nil:
		return errors.New("no person signed the device in")
	case !s.signedInBy(peer):
		s.Logger.Warn("check now refused", "cause", "peer_account")
		return errors.New("the peer is not the person who signed the device in")
	case s.enrollment.SigningOut:
		return errors.New("the device is signing out")
	}
	if err := s.checkNowReady(); err != nil {
		s.Logger.Info("check now not taken", "cause", err.Error())
		return nil
	}
	if lock != nil {
		if _, err := s.keepLock(*lock); err != nil {
			return err
		}
	}
	s.checkedAt = s.Now()
	s.Logger.Info("check now asked")
	select {
	case s.checkAsked <- struct{}{}:
	default:
	}
	return nil
}

// checkNowReady tells why the service would not take a Check now: no sign-in, a sign-out, a wait
// that the region asked for, a Check now within the last minute, or the reports of the last hour.
// The caller holds the lock of the service.
func (s *Service) checkNowReady() error {
	now := s.Now()
	if s.enrollment != nil {
		// Kept, so the window of a time after now runs from this request and not from each later one.
		kept := *s.enrollment
		kept.RecentReports = recentReports(kept.RecentReports, now)
		s.enrollment = &kept
	}
	switch {
	case s.enrollment == nil || s.enrollment.SigningOut:
		return errors.New("signed_out")
	case s.held():
		return errors.New("region_wait")
	case !s.checkedAt.IsZero() && now.Sub(s.checkedAt) >= 0 && now.Sub(s.checkedAt) < checkNowGap:
		return errors.New("last_minute")
	case len(s.enrollment.RecentReports) >= checkNowBudget:
		return errors.New("report_budget")
	}
	return nil
}

// tokenRefusal gives the region of the token, or names what is wrong with the token request.
func tokenRefusal(peer channel.Peer, req channel.TokenRequest, regions []region.Region) (region.Region, string) {
	target, ok := region.OfToken(req.DeviceToken, regions)
	switch {
	case !ok:
		return target, "token_region"
	case !region.ValidOrganizationID(req.OrganizationID) || !region.ValidDeviceID(req.DeviceID):
		return target, "ids"
	case !textWithin(req.DeviceName, MaxNameLength) || !textWithin(req.OrganizationName, 200):
		return target, "names"
	case req.LatestVersion != "" && !report.ValidVersion(req.LatestVersion):
		return target, "latest_version"
	case req.SessionLock != nil && !req.SessionLock.Valid():
		return target, "session_lock"
	case peer.Account == "":
		return target, "peer_account"
	}
	return target, ""
}

func textWithin(s string, max int) bool {
	n := len([]rune(s))
	return n >= 1 && n <= max
}
