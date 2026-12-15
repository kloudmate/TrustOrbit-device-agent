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
	"regexp"
	"sync"
	"time"

	"github.com/kloudmate/trustorbit-device-agent/internal/channel"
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
	// MaxNameLength bounds the name of a laptop.
	MaxNameLength = 64
)

// The reasons that the service wakes up.
type wake int

const (
	wakeTick wake = iota
	wakeRetry
	wakeEnrolled
)

type Input struct {
	Store    *store.Store
	Identity store.Identity
	DeviceID string
	Regions  []region.Region
	Client   *region.Client
	Read     func(context.Context) (report.Reads, error)
	Now      func() time.Time
	// DefaultName is the computer name that the person confirms or changes at the sign-in.
	DefaultName string
	Logger      *slog.Logger
}

type Service struct {
	Input
	enrolled chan struct{}

	mu         sync.Mutex
	enrollment *store.Enrollment
	state      string
	attempt    int
	retryAt    time.Time
}

// New loads the enrollment of the laptop, if any.
func New(in Input) (*Service, error) {
	enrollment, err := in.Store.Enrollment()
	if err != nil {
		return nil, err
	}
	s := &Service{Input: in, enrolled: make(chan struct{}, 1), enrollment: enrollment}
	s.state = channel.StateNeedsSignIn
	if enrollment != nil {
		s.state = channel.StateReporting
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

// cycle reads the laptop and reports when a report is due: at once after an enrollment, at a retry,
// when a value changed since the last accepted report, or when that report is at least the
// interval old.
func (s *Service) cycle(ctx context.Context, cause wake) {
	s.mu.Lock()
	enrollment := s.enrollment
	if cause == wakeTick {
		s.retryAt = time.Time{}
	}
	s.mu.Unlock()
	if enrollment == nil {
		return
	}
	reads, err := s.Read(ctx)
	if err != nil {
		s.Logger.Warn("laptop read failed", "cause", "os")
		return
	}
	now := s.Now()
	built, err := report.Build(report.BuildInput{ReadAt: now, AgentVersion: report.AgentVersion, Reads: reads})
	if err != nil {
		s.Logger.Error("report not built", "cause", "published_list")
		return
	}
	key, err := report.ReadsKey(built)
	if err != nil {
		s.Logger.Error("report not built", "cause", "encode")
		return
	}
	interval := time.Duration(clampInterval(enrollment.IntervalHours)) * time.Hour
	due := cause != wakeTick || key != enrollment.LastReadsKey ||
		enrollment.LastReportAt.IsZero() || now.Sub(enrollment.LastReportAt) >= interval-intervalMargin
	if !due {
		return
	}
	s.send(ctx, *enrollment, built, key)
}

func (s *Service) send(ctx context.Context, enrollment store.Enrollment, built report.Report, key string) {
	target, ok := region.OfToken(enrollment.DeviceToken, s.Regions)
	if !ok {
		s.dropToken("token_region")
		return
	}
	answer, err := s.Client.SendReport(ctx, region.ReportInput{
		Region:         target,
		DeviceToken:    enrollment.DeviceToken,
		OrganizationID: enrollment.OrganizationID,
		LaptopID:       enrollment.LaptopID,
		Report:         built,
	})
	switch {
	case err == nil:
		enrollment.IntervalHours = clampInterval(answer.IntervalHours)
		enrollment.LatestVersion = answer.LatestVersion
		enrollment.LastReportAt = s.Now()
		enrollment.LastReadsKey = key
		s.accepted(enrollment)
	case region.Unauthenticated(err):
		s.dropToken("unauthenticated")
	case region.Paused(err):
		s.settle(channel.StatePaused, "paused")
	case region.ClockRefused(err):
		s.settle(channel.StateClock, "clock")
	case region.RetryAfter(err) > 0:
		s.retry(s.Now().Add(region.RetryAfter(err)), "too_many_reports")
	default:
		s.mu.Lock()
		attempt := s.attempt
		s.attempt++
		s.mu.Unlock()
		s.retry(s.Now().Add(region.Backoff(attempt)), statusCause(err))
	}
}

func statusCause(err error) string {
	var refusal *region.Refusal
	if errors.As(err, &refusal) {
		return fmt.Sprintf("status_%d", refusal.Status)
	}
	return "network"
}

func (s *Service) accepted(e store.Enrollment) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.enrollment == nil || s.enrollment.DeviceToken != e.DeviceToken {
		return
	}
	if err := s.Store.SaveEnrollment(e); err != nil {
		s.Logger.Error("report progress not stored", "cause", "store")
	}
	s.enrollment = &e
	s.state = channel.StateReporting
	s.attempt = 0
	s.retryAt = time.Time{}
	s.Logger.Info("report accepted", "interval_hours", e.IntervalHours)
}

// dropToken forgets a device token that the region no longer takes, so the person signs in again.
func (s *Service) dropToken(cause string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.Store.DropEnrollment(); err != nil {
		s.Logger.Error("device token not removed", "cause", "store")
	}
	s.enrollment = nil
	s.state = channel.StateNeedsSignIn
	s.attempt = 0
	s.retryAt = time.Time{}
	s.Logger.Warn("device token dropped", "cause", cause)
}

// settle keeps the token and tries again at the next tick.
func (s *Service) settle(state, cause string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state = state
	s.attempt = 0
	s.retryAt = time.Time{}
	s.Logger.Warn("report refused", "cause", cause)
}

func (s *Service) retry(at time.Time, cause string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state = channel.StateOffline
	s.retryAt = at
	s.Logger.Warn("report failed", "cause", cause, "retry_in_seconds", int(at.Sub(s.Now()).Seconds()))
}

func clampInterval(hours int) int {
	return min(max(hours, minIntervalHours), maxIntervalHours)
}

func (s *Service) Status() channel.Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	status := channel.Status{
		State:       s.state,
		DeviceID:    s.DeviceID,
		PublicKey:   base64.RawURLEncoding.EncodeToString(s.Identity.PrivateKey.Public().(ed25519.PublicKey)),
		DefaultName: s.DefaultName,
	}
	if e := s.enrollment; e != nil {
		status.LaptopName = e.LaptopName
		status.OrganizationName = e.OrganizationName
		status.LatestVersion = e.LatestVersion
		status.UpdateAvailable = report.Newer(e.LatestVersion, report.AgentVersion)
		if !e.LastReportAt.IsZero() {
			status.LastReportAt = e.LastReportAt.UTC().Format(time.RFC3339)
		}
	}
	return status
}

var sessionHashPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Sign signs the enrollment text of one sign-in. The service builds the text itself, with its own
// device ID, and signs no other text. So the device key proves this laptop to the region and to
// nothing else.
func (s *Service) Sign(req channel.SignRequest) (string, error) {
	if !region.ValidOrganizationID(req.OrganizationID) || !sessionHashPattern.MatchString(req.SessionHash) {
		return "", errors.New("sign request off its pattern")
	}
	text := "trustorbit-enroll:v1:" + req.OrganizationID + ":" + s.DeviceID + ":" + req.SessionHash
	return base64.RawURLEncoding.EncodeToString(ed25519.Sign(s.Identity.PrivateKey, []byte(text))), nil
}

var latestVersionPattern = regexp.MustCompile(`^$|^\d{1,4}\.\d{1,4}\.\d{1,4}$`)

// StoreToken keeps the device token of a new enrollment with the local account of the peer, and
// reports at once.
func (s *Service) StoreToken(peer channel.Peer, req channel.TokenRequest) error {
	target, ok := region.OfToken(req.DeviceToken, s.Regions)
	switch {
	case !ok:
		return errors.New("device token of no built-in region")
	case !region.ValidOrganizationID(req.OrganizationID) || !region.ValidLaptopID(req.LaptopID):
		return errors.New("enrollment IDs off their pattern")
	case !textWithin(req.LaptopName, MaxNameLength) || !textWithin(req.OrganizationName, 200):
		return errors.New("enrollment names off their bounds")
	case !latestVersionPattern.MatchString(req.LatestVersion):
		return errors.New("latest version off its pattern")
	case peer.Account == "":
		return errors.New("peer without an account")
	}
	e := store.Enrollment{
		DeviceToken:      req.DeviceToken,
		Region:           target.Name,
		OrganizationID:   req.OrganizationID,
		OrganizationName: req.OrganizationName,
		LaptopID:         req.LaptopID,
		LaptopName:       req.LaptopName,
		LocalAccount:     peer.Account,
		IntervalHours:    clampInterval(req.IntervalHours),
		LatestVersion:    req.LatestVersion,
	}
	s.mu.Lock()
	err := s.Store.SaveEnrollment(e)
	if err == nil {
		s.enrollment = &e
		s.state = channel.StateReporting
		s.attempt = 0
		s.retryAt = time.Time{}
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

func textWithin(s string, max int) bool {
	n := len([]rune(s))
	return n >= 1 && n <= max
}
