package service

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kloudmate/trustorbit-device-agent/internal/channel"
	"github.com/kloudmate/trustorbit-device-agent/internal/read"
	"github.com/kloudmate/trustorbit-device-agent/internal/region"
	"github.com/kloudmate/trustorbit-device-agent/internal/report"
	"github.com/kloudmate/trustorbit-device-agent/internal/store"
)

const (
	orgID               = "org_2a3b4c5d6e7f8g"
	deviceID            = "itm_2a3b4c5d6e7f8h"
	token               = "us.abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ"
	hardwareFingerprint = "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0"
)

type memVault struct {
	mu    sync.Mutex
	items map[store.Item][]byte
}

func (v *memVault) Read(item store.Item) ([]byte, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	secret, ok := v.items[item]
	if !ok {
		return nil, store.ErrNotFound
	}
	return secret, nil
}

func (v *memVault) Write(item store.Item, secret []byte) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.items[item] = secret
	return nil
}

func (v *memVault) Remove(item store.Item) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if _, ok := v.items[item]; !ok {
		return store.ErrNotFound
	}
	delete(v.items, item)
	return nil
}

// stubRegion answers each report with the status and body that the test sets.
type stubRegion struct {
	mu      sync.Mutex
	paths   []string
	reports []map[string]any
	status  int
	body    string
	header  map[string]string
}

func (r *stubRegion) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var fields map[string]any
	text, _ := io.ReadAll(req.Body)
	_ = json.Unmarshal(text, &fields)
	r.paths = append(r.paths, req.URL.Path)
	r.reports = append(r.reports, fields)
	for k, v := range r.header {
		w.Header().Set(k, v)
	}
	w.WriteHeader(r.status)
	_, _ = w.Write([]byte(r.body))
}

func (r *stubRegion) answer(status int, body string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.status, r.body = status, body
}

func (r *stubRegion) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.reports)
}

// calls gives the last part of the path of each call: reports or sign-out.
func (r *stubRegion) calls() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var calls []string
	for _, p := range r.paths {
		calls = append(calls, p[strings.LastIndex(p, "/")+1:])
	}
	return calls
}

type world struct {
	service *Service
	vault   *memVault
	region  *stubRegion
	now     time.Time
	reads   report.Reads
	person  read.PersonValues
	unread  []read.Unread
	inputs  []read.Input
}

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{
		vault:  &memVault{items: map[store.Item][]byte{}},
		region: &stubRegion{status: 200, body: `{"intervalHours":24,"latestVersion":"0.1.0"}`},
		now:    time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC),
		reads: report.Reads{
			OS:             report.OS{Family: report.MacOS, Version: "14.5", Build: "23F79", Arch: report.ARM64},
			DiskEncryption: new(bool),
		},
	}
	server := httptest.NewServer(w.region)
	t.Cleanup(server.Close)
	st := store.New(w.vault)
	identity, err := st.Identity(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	identity.TickSecond = 600
	w.service, err = New(Input{
		Store:               st,
		Identity:            identity,
		HardwareFingerprint: hardwareFingerprint,
		Regions:             []region.Region{{Name: "us", APIOrigin: server.URL, AppOrigin: "https://app.example.test"}},
		Client:              region.NewClient(),
		Read: func(_ context.Context, in read.Input) (read.Output, error) {
			w.inputs = append(w.inputs, in)
			return read.Output{Reads: w.reads, Person: w.person, Unread: w.unread}, nil
		},
		Now:         func() time.Time { return w.now },
		DefaultName: "Anna's MacBook",
		Logger:      slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	return w
}

var (
	console = channel.Peer{Account: "501", ConsoleAccount: "501", Path: "/user/part"}
	// second is another account of the device, at the console after the first.
	second = channel.Peer{Account: "502", ConsoleAccount: "502", Path: "/user/part"}
)

func (w *world) enroll(t *testing.T) {
	t.Helper()
	err := w.service.StoreToken(console, channel.TokenRequest{
		DeviceToken:      token,
		OrganizationID:   orgID,
		OrganizationName: "Example",
		DeviceID:         deviceID,
		DeviceName:       "Anna's MacBook",
		IntervalHours:    24,
		LatestVersion:    "0.1.0",
	})
	if err != nil {
		t.Fatal(err)
	}
}

// The service sends nothing before the first sign-in, at any tick or retry.
func TestNothingBeforeTheFirstSignIn(t *testing.T) {
	w := newWorld(t)
	for _, cause := range []wake{wakeTick, wakeRetry, wakeTick} {
		w.service.cycle(context.Background(), cause)
		w.now = w.now.Add(time.Hour)
	}
	if w.region.count() != 0 {
		t.Errorf("%d reports before the first sign-in", w.region.count())
	}
	if w.service.Status(console).State != channel.StateNeedsSignIn {
		t.Errorf("state %s", w.service.Status(console).State)
	}
}

func TestReportsAtOnceAfterTheToken(t *testing.T) {
	w := newWorld(t)
	w.enroll(t)
	select {
	case <-w.service.enrolled:
	default:
		t.Fatal("storing the token did not wake the service")
	}
	w.service.cycle(context.Background(), wakeEnrolled)
	if w.region.count() != 1 {
		t.Fatalf("%d reports after the enrollment, want 1", w.region.count())
	}
	saved, err := store.New(w.vault).Enrollment()
	if err != nil || saved == nil || saved.LocalAccount != "501" || saved.LastReportAt != w.now {
		t.Errorf("stored enrollment %+v %v", saved, err)
	}
	if got := w.region.reports[0]; got["schemaVersion"] != float64(report.SchemaVersion) || got["deviceToken"] != nil {
		t.Errorf("report %v", got)
	}
}

func TestReportsOnChangeOrAtTheInterval(t *testing.T) {
	w := newWorld(t)
	w.enroll(t)
	w.service.cycle(context.Background(), wakeEnrolled)
	w.now = w.now.Add(time.Hour)
	w.service.cycle(context.Background(), wakeTick)
	if w.region.count() != 1 {
		t.Fatalf("an unchanged read reported before the interval")
	}
	w.reads.DiskEncryption = nil
	w.service.cycle(context.Background(), wakeTick)
	if w.region.count() != 2 {
		t.Fatalf("a changed read did not report")
	}
	w.now = w.now.Add(24*time.Hour - 6*time.Minute)
	w.service.cycle(context.Background(), wakeTick)
	if w.region.count() != 2 {
		t.Fatalf("reported before the interval minus 5 minutes")
	}
	w.now = w.now.Add(time.Minute)
	w.service.cycle(context.Background(), wakeTick)
	if w.region.count() != 3 {
		t.Fatalf("no report at the interval minus 5 minutes")
	}
}

// The session lock reaches the service right after the report of the enrollment. The region keeps
// only a report read after the last one it took, so the second report carries a later time.
// A sign-in hands the screen lock of the session with the token, so the sign-in sends one report
// that holds it. A later change of the lock still sends a later report, with a later time.
func TestSignInSendsOneReportWithTheSessionLock(t *testing.T) {
	w := newWorld(t)
	on := true
	lock := read.SessionLock{AskForPassword: &on}
	err := w.service.StoreToken(console, channel.TokenRequest{
		DeviceToken: token, OrganizationID: orgID, OrganizationName: "Example", DeviceID: deviceID,
		DeviceName: "Anna's MacBook", IntervalHours: 24, LatestVersion: "0.1.0", SessionLock: &lock,
	})
	if err != nil {
		t.Fatal(err)
	}
	w.service.cycle(context.Background(), wakeEnrolled)
	if w.region.count() != 1 || !reflect.DeepEqual(w.inputs[0].Session, &lock) {
		t.Fatalf("%d reports, first read with %+v", w.region.count(), w.inputs[0].Session)
	}
	if err := w.service.KeepSessionLock(console, lock); err != nil {
		t.Fatal(err)
	}
	select {
	case <-w.service.sessionChanged:
		t.Fatal("the first poll after the sign-in woke the service for the same lock")
	default:
	}
	w.now = w.now.Add(107 * time.Millisecond)
	off := false
	if err := w.service.KeepSessionLock(console, read.SessionLock{AskForPassword: &off}); err != nil {
		t.Fatal(err)
	}
	w.reads.ScreenLock = &report.ScreenLock{On: false}
	w.service.cycle(context.Background(), wakeSession)
	if w.region.count() != 2 {
		t.Fatalf("%d reports, want the sign-in report and the changed lock report", w.region.count())
	}
	var times [2]time.Time
	for i, sent := range w.region.reports {
		text, _ := sent["reportedAt"].(string)
		at, err := time.Parse(time.RFC3339Nano, text)
		if err != nil {
			t.Fatalf("reportedAt %q: %v", text, err)
		}
		times[i] = at
	}
	if !times[1].After(times[0]) {
		t.Errorf("the session lock report at %s is not after the sign-in report at %s", times[1], times[0])
	}
}

func TestIntervalStaysInTheBuiltInRange(t *testing.T) {
	for answer, want := range map[int]int{0: 1, -5: 1, 6: 6, 48: 24, 1 << 30: 24} {
		w := newWorld(t)
		w.region.answer(200, `{"intervalHours":`+itoa(answer)+`,"latestVersion":"0.1.0"}`)
		w.enroll(t)
		w.service.cycle(context.Background(), wakeEnrolled)
		saved, _ := store.New(w.vault).Enrollment()
		if saved == nil || saved.IntervalHours != want {
			t.Errorf("answer %d kept %+v, want %d hours", answer, saved, want)
		}
	}
}

func itoa(n int) string {
	text, _ := json.Marshal(n)
	return string(text)
}

// After its token is revoked, the agent asks the person to sign in again.
func TestRevokedTokenIsDropped(t *testing.T) {
	w := newWorld(t)
	w.enroll(t)
	w.region.answer(401, `{"error":{"code":"unauthenticated","requestId":"r"}}`)
	w.service.cycle(context.Background(), wakeEnrolled)
	if w.service.Status(console).State != channel.StateNeedsSignIn {
		t.Errorf("state %s after a 401", w.service.Status(console).State)
	}
	if saved, _ := store.New(w.vault).Enrollment(); saved != nil {
		t.Error("the revoked token stayed in the store")
	}
	w.now = w.now.Add(25 * time.Hour)
	w.service.cycle(context.Background(), wakeTick)
	if w.region.count() != 1 {
		t.Errorf("%d reports after the revoke, want none after the first", w.region.count())
	}
}

// When the region no longer knows the device or its organization, as after a reset of the region,
// the agent drops the enrollment and asks the person to sign in again, as after a revoke. The log
// names the cause and no organization or device.
func TestGoneEnrollmentIsDropped(t *testing.T) {
	w := newWorld(t)
	w.enroll(t)
	var lines strings.Builder
	w.service.Logger = slog.New(slog.NewTextHandler(&lines, nil))
	w.region.answer(404, `{"error":{"code":"not_found","requestId":"r"}}`)
	w.service.cycle(context.Background(), wakeEnrolled)
	status := w.service.Status(console)
	if status.State != channel.StateNeedsSignIn || status.OrganizationID != "" {
		t.Errorf("status %+v after a 404", status)
	}
	if saved, _ := store.New(w.vault).Enrollment(); saved != nil {
		t.Error("the gone enrollment stayed in the store")
	}
	if _, cause := w.service.nextWake(); cause != wakeTick {
		t.Errorf("next wake %v after a 404, want the tick", cause)
	}
	if !strings.Contains(lines.String(), "cause=not_found") || strings.Contains(lines.String(), orgID) || strings.Contains(lines.String(), deviceID) {
		t.Errorf("log %q", lines.String())
	}
	w.now = w.now.Add(25 * time.Hour)
	w.service.cycle(context.Background(), wakeTick)
	if w.region.count() != 1 {
		t.Errorf("%d reports after the 404, want none after the first", w.region.count())
	}
}

func TestOtherRefusalsKeepTheToken(t *testing.T) {
	cases := []struct {
		status int
		body   string
		header map[string]string
		state  string
		retry  bool
	}{
		{403, `{"error":{"code":"denied","requestId":"r"}}`, nil, channel.StatePaused, false},
		{409, `{"error":{"code":"refused","requestId":"r","reason":"clock"}}`, nil, channel.StateClock, false},
		{429, `{"error":{"code":"too_many_reports","requestId":"r"}}`, map[string]string{"Retry-After": "300"}, channel.StateReporting, true},
		{500, `{"error":{"code":"internal","requestId":"r"}}`, nil, channel.StateOffline, true},
		{503, `{"error":{"code":"unavailable","requestId":"r"}}`, nil, channel.StateOffline, true},
		{404, `<html>Not Found</html>`, nil, channel.StateOffline, true},
		{400, `{"error":{"code":"invalid_input","requestId":"r"}}`, nil, channel.StateOffline, true},
	}
	for _, c := range cases {
		w := newWorld(t)
		w.enroll(t)
		w.region.answer(c.status, c.body)
		w.region.header = c.header
		w.service.cycle(context.Background(), wakeEnrolled)
		if got := w.service.Status(console).State; got != c.state {
			t.Errorf("%d: state %s, want %s", c.status, got, c.state)
		}
		if saved, _ := store.New(w.vault).Enrollment(); saved == nil {
			t.Errorf("%d: the token was dropped", c.status)
		}
		next, cause := w.service.nextWake()
		if (cause == wakeRetry) != c.retry {
			t.Errorf("%d: next wake %v at %v", c.status, cause, next)
		}
		if c.status == 429 && !next.Equal(w.now.Add(5*time.Minute)) {
			t.Errorf("429: retry at %v, want after Retry-After", next)
		}
	}
}

func TestNextWake(t *testing.T) {
	w := newWorld(t)
	w.now = time.Date(2026, 12, 15, 10, 9, 0, 0, time.UTC)
	if next, cause := w.service.nextWake(); cause != wakeTick || !next.Equal(time.Date(2026, 12, 15, 10, 10, 0, 0, time.UTC)) {
		t.Errorf("next wake %v %v", next, cause)
	}
	w.now = time.Date(2026, 12, 15, 10, 10, 0, 0, time.UTC)
	if next, _ := w.service.nextWake(); !next.Equal(time.Date(2026, 12, 15, 11, 10, 0, 0, time.UTC)) {
		t.Errorf("next wake at the tick itself %v", next)
	}
	w.service.retryAt = w.now.Add(2 * time.Hour)
	if _, cause := w.service.nextWake(); cause != wakeTick {
		t.Error("a retry after the next tick came first")
	}
	w.service.retryAt = w.now.Add(time.Minute)
	if next, cause := w.service.nextWake(); cause != wakeRetry || !next.Equal(w.service.retryAt) {
		t.Error("an earlier retry did not come first")
	}
}

// The service signs only the enrollment text, which it builds with its own hardware fingerprint.
func TestSignOnlyTheEnrollmentText(t *testing.T) {
	w := newWorld(t)
	hash := strings.Repeat("ab", 32)
	signature, err := w.service.Sign(channel.SignRequest{OrganizationID: orgID, SessionHash: hash})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.RawURLEncoding.DecodeString(signature)
	if err != nil || len(raw) != ed25519.SignatureSize {
		t.Fatalf("signature %q %v", signature, err)
	}
	public := w.service.Identity.PrivateKey.Public().(ed25519.PublicKey)
	text := "trustorbit-enroll:v1:" + orgID + ":" + hardwareFingerprint + ":" + hash
	if !ed25519.Verify(public, []byte(text), raw) {
		t.Error("the signature is not of the enrollment text")
	}
	for name, req := range map[string]channel.SignRequest{
		"text in the organization": {OrganizationID: orgID + ":x", SessionHash: hash},
		"text in the hash":         {OrganizationID: orgID, SessionHash: hash + ":other"},
		"upper-case hash":          {OrganizationID: orgID, SessionHash: strings.ToUpper(hash)},
		"empty":                    {},
	} {
		if _, err := w.service.Sign(req); err == nil {
			t.Errorf("%s: signed", name)
		}
	}
}

func TestStatus(t *testing.T) {
	w := newWorld(t)
	w.region.answer(200, `{"intervalHours":24,"latestVersion":"9.0.0"}`)
	w.enroll(t)
	w.service.cycle(context.Background(), wakeEnrolled)
	status := w.service.Status(console)
	if !status.UpdateAvailable || status.LatestVersion != "9.0.0" || status.State != channel.StateReporting {
		t.Errorf("status %+v", status)
	}
	if status.HardwareFingerprint != hardwareFingerprint || status.DeviceName != "Anna's MacBook" || status.OrganizationID != orgID {
		t.Errorf("status %+v", status)
	}
	key, err := base64.RawURLEncoding.DecodeString(status.PublicKey)
	if err != nil || len(key) != ed25519.PublicKeySize {
		t.Errorf("public key %q", status.PublicKey)
	}
	text, _ := json.Marshal(status)
	if strings.Contains(string(text), token[3:]) {
		t.Error("status holds the device token")
	}
}

// An account that did not sign the device in learns that another account did, and gets the values
// that its own sign-in needs. It gets nothing else of the enrollment, whatever the reports do, and
// the answer to the first account stays whole.
func TestStatusOfASecondAccount(t *testing.T) {
	w := newWorld(t)
	first := w.service.Status(console)
	if got := w.service.Status(second); !reflect.DeepEqual(got, first) || got.State != channel.StateNeedsSignIn {
		t.Errorf("status %+v of a device that nobody signed in", got)
	}
	want := channel.Status{
		State:               channel.StateOtherAccount,
		HardwareFingerprint: hardwareFingerprint,
		PublicKey:           first.PublicKey,
		DefaultName:         "Anna's MacBook",
	}
	w.enroll(t)
	w.region.answer(200, `{"intervalHours":24,"latestVersion":"9.0.0","failingChecks":[{"checkId":"chk_2a3b4c5d6e7f8h","name":"Screen lock"}]}`)
	w.service.cycle(context.Background(), wakeEnrolled)
	for _, state := range []string{channel.StateReporting, channel.StatePaused, channel.StateOffline, channel.StateClock} {
		w.service.state = state
		for _, peer := range []channel.Peer{second, {}} {
			if got := w.service.Status(peer); !reflect.DeepEqual(got, want) {
				t.Errorf("%s: status %+v of peer %+v, want %+v", state, got, peer, want)
			}
		}
		got := w.service.Status(console)
		if got.State != state || got.OrganizationID != orgID || got.OrganizationName != "Example" || got.DeviceName != "Anna's MacBook" || !got.UpdateAvailable || len(got.FailingChecks) != 1 {
			t.Errorf("%s: status %+v of the first account", state, got)
		}
	}
	if err := w.service.SignOut(console); err != nil {
		t.Fatal(err)
	}
	want.State = channel.StateSigningOut
	if got := w.service.Status(second); !reflect.DeepEqual(got, want) {
		t.Errorf("status %+v during the sign-out, want %+v", got, want)
	}
}

// The read of the status and the signature of a second account change nothing for the first one, as
// when the second person cancels the move. Its token makes it the account that signed the device in,
// and the first account is then the other one.
func TestMoveToASecondAccount(t *testing.T) {
	w := newWorld(t)
	w.enroll(t)
	w.service.cycle(context.Background(), wakeEnrolled)
	before := w.service.Status(console)
	w.service.Status(second)
	if _, err := w.service.Sign(channel.SignRequest{OrganizationID: orgID, SessionHash: strings.Repeat("0", 64)}); err != nil {
		t.Fatal(err)
	}
	if saved, _ := store.New(w.vault).Enrollment(); saved == nil || saved.DeviceToken != token || saved.LocalAccount != console.Account {
		t.Errorf("stored %+v before the move", saved)
	}
	if got := w.service.Status(console); !reflect.DeepEqual(got, before) {
		t.Errorf("status %+v of the first account before the move, want %+v", got, before)
	}
	newToken := "us.ZYXWVUTSRQPONMLKJIHGFEDCBAzyxwvutsrqponmlkj"
	if err := w.service.StoreToken(second, channel.TokenRequest{
		DeviceToken: newToken, OrganizationID: orgID, OrganizationName: "Example", DeviceID: deviceID, DeviceName: "Ben's MacBook", IntervalHours: 24,
	}); err != nil {
		t.Fatal(err)
	}
	if saved, _ := store.New(w.vault).Enrollment(); saved == nil || saved.DeviceToken != newToken || saved.LocalAccount != second.Account {
		t.Errorf("stored %+v after the move", saved)
	}
	if got := w.service.Status(second); got.State != channel.StateReporting || got.DeviceName != "Ben's MacBook" {
		t.Errorf("status %+v of the second account after the move", got)
	}
	if got := w.service.Status(console); got.State != channel.StateOtherAccount || got.DeviceName != "" || got.OrganizationID != "" {
		t.Errorf("status %+v of the first account after the move", got)
	}
}

func TestStoreTokenRefusesBadInput(t *testing.T) {
	good := channel.TokenRequest{DeviceToken: token, OrganizationID: orgID, OrganizationName: "Example", DeviceID: deviceID, DeviceName: "Mac", IntervalHours: 24}
	cases := map[string]func(*channel.TokenRequest){
		"token of another region":    func(r *channel.TokenRequest) { r.DeviceToken = "eu" + token[2:] },
		"short token":                func(r *channel.TokenRequest) { r.DeviceToken = "us.short" },
		"organization off pattern":   func(r *channel.TokenRequest) { r.OrganizationID = "../x" },
		"device off pattern":         func(r *channel.TokenRequest) { r.DeviceID = "itm_0" },
		"long device name":           func(r *channel.TokenRequest) { r.DeviceName = strings.Repeat("a", 65) },
		"latest version off pattern": func(r *channel.TokenRequest) { r.LatestVersion = "rm -rf" },
		"session lock off its bounds": func(r *channel.TokenRequest) {
			half := 0.5
			r.SessionLock = &read.SessionLock{DelaySeconds: &half}
		},
	}
	for name, change := range cases {
		w := newWorld(t)
		req := good
		change(&req)
		if err := w.service.StoreToken(console, req); err == nil {
			t.Errorf("%s: stored", name)
		}
		if saved, _ := store.New(w.vault).Enrollment(); saved != nil {
			t.Errorf("%s: a token is in the store", name)
		}
	}
}

// A 401 for a report that raced a new enrollment never drops the new token.
func TestAnswerOfAnOldTokenKeepsTheNewOne(t *testing.T) {
	w := newWorld(t)
	w.enroll(t)
	enrollment := *w.service.enrollment
	built, err := report.Build(report.BuildInput{ReadAt: w.now, AgentVersion: report.AgentVersion, Reads: w.reads})
	if err != nil {
		t.Fatal(err)
	}
	newToken := "us.ZYXWVUTSRQPONMLKJIHGFEDCBAzyxwvutsrqponmlkj"
	if err := w.service.StoreToken(console, channel.TokenRequest{
		DeviceToken: newToken, OrganizationID: orgID, OrganizationName: "Example", DeviceID: deviceID, DeviceName: "Mac", IntervalHours: 24,
	}); err != nil {
		t.Fatal(err)
	}
	for _, status := range []int{401, 403, 404, 500} {
		w.region.answer(status, `{"error":{"code":"not_found","requestId":"r"}}`)
		w.service.send(context.Background(), enrollment, built, "key")
		saved, _ := store.New(w.vault).Enrollment()
		if saved == nil || saved.DeviceToken != newToken || w.service.Status(console).State != channel.StateReporting {
			t.Errorf("%d for the old token changed the new enrollment: %+v %s", status, saved, w.service.Status(console).State)
		}
	}
}

// No report goes out before the wait of a 429 has passed, even at a tick.
func TestTooManyReportsHoldsTheTicks(t *testing.T) {
	w := newWorld(t)
	w.enroll(t)
	w.region.header = map[string]string{"Retry-After": "1800"}
	w.region.answer(429, `{"error":{"code":"too_many_reports","requestId":"r"}}`)
	w.service.cycle(context.Background(), wakeEnrolled)
	w.region.answer(200, `{"intervalHours":24,"latestVersion":"0.1.0"}`)
	w.now = w.now.Add(10 * time.Minute)
	w.service.cycle(context.Background(), wakeTick)
	if w.region.count() != 1 {
		t.Fatalf("%d reports inside the wait of a 429", w.region.count())
	}
	if next, cause := w.service.nextWake(); cause != wakeRetry || !next.Equal(w.now.Add(20*time.Minute)) {
		t.Errorf("the tick dropped the retry: %v %v", next, cause)
	}
	w.now = w.now.Add(20 * time.Minute)
	w.service.cycle(context.Background(), wakeRetry)
	if w.region.count() != 2 || w.service.Status(console).State != channel.StateReporting {
		t.Errorf("no report after the wait: %d %s", w.region.count(), w.service.Status(console).State)
	}
}

func TestBackoffGrowsAndResets(t *testing.T) {
	w := newWorld(t)
	w.enroll(t)
	w.region.answer(500, `{"error":{"code":"internal","requestId":"r"}}`)
	for want := 1; want <= 3; want++ {
		w.service.cycle(context.Background(), wakeRetry)
		if w.service.attempt != want {
			t.Fatalf("attempt %d, want %d", w.service.attempt, want)
		}
	}
	w.region.answer(200, `{"intervalHours":24,"latestVersion":"0.1.0"}`)
	w.service.cycle(context.Background(), wakeRetry)
	if w.service.attempt != 0 || !w.service.retryAt.IsZero() {
		t.Error("a success kept the backoff")
	}
}

// Run reports at once when a token arrives, without waiting for the tick.
func TestRunReportsAtOnceAfterTheToken(t *testing.T) {
	w := newWorld(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- w.service.Run(ctx) }()
	w.enroll(t)
	deadline := time.Now().Add(5 * time.Second)
	for w.region.count() == 0 && time.Now().Before(deadline) {
		runtime.Gosched()
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if w.region.count() != 1 {
		t.Errorf("%d reports after the token, want 1 at once", w.region.count())
	}
}

// No answer of the real service holds the device token or the private key.
func TestNoAnswerHoldsTheTokenOrTheKey(t *testing.T) {
	w := newWorld(t)
	w.enroll(t)
	w.service.cycle(context.Background(), wakeEnrolled)
	signature, err := w.service.Sign(channel.SignRequest{OrganizationID: orgID, SessionHash: strings.Repeat("0", 64)})
	if err != nil {
		t.Fatal(err)
	}
	status := w.service.Status(console)
	text, _ := json.Marshal([]channel.Answer{{Status: &status}, {Signature: signature}, {Stored: true}})
	secrets := []string{token[3:], base64.RawURLEncoding.EncodeToString(w.service.Identity.PrivateKey.Seed()),
		base64.StdEncoding.EncodeToString(w.service.Identity.PrivateKey.Seed())}
	for _, secret := range secrets {
		if strings.Contains(string(text), secret) {
			t.Errorf("an answer holds a secret: %s", text)
		}
	}
}

// The read gets the person of the device and the kept values, and a change of the person values is
// stored at once, also when no report is due, so a logoff right after it still reports them.
func TestPersonValuesAreKeptWhenNoReportIsDue(t *testing.T) {
	w := newWorld(t)
	w.enroll(t)
	w.service.cycle(context.Background(), wakeEnrolled)
	minutes := 5
	w.person = read.PersonValues{Read: true, ScreenLock: &report.ScreenLock{On: true, Minutes: &minutes}}
	w.now = w.now.Add(time.Hour)
	w.service.cycle(context.Background(), wakeTick)
	if w.region.count() != 1 {
		t.Fatalf("%d reports, want 1: the reads did not change", w.region.count())
	}
	saved, err := store.New(w.vault).Enrollment()
	if err != nil || saved == nil || !reflect.DeepEqual(saved.PersonValues, w.person) {
		t.Fatalf("stored person values %+v %v", saved, err)
	}
	w.service.cycle(context.Background(), wakeTick)
	last := w.inputs[len(w.inputs)-1]
	if last.Person != "501" || !reflect.DeepEqual(last.Kept, w.person) {
		t.Errorf("read input %+v", last)
	}
}

// The person values belong to one enrollment: a new sign-in starts without them, and the values of
// a replaced token are never stored over the new one.
func TestPersonValuesFollowTheEnrollment(t *testing.T) {
	w := newWorld(t)
	w.enroll(t)
	old := *w.service.enrollment
	w.person = read.PersonValues{Read: true}
	w.service.cycle(context.Background(), wakeEnrolled)
	w.enroll(t)
	if saved, _ := store.New(w.vault).Enrollment(); saved == nil || saved.PersonValues != (read.PersonValues{}) {
		t.Fatalf("a new sign-in kept the person values: %+v", saved)
	}
	old.PersonValues = w.person
	old.DeviceToken = "us.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	w.service.keepPersonValues(old)
	if saved, _ := store.New(w.vault).Enrollment(); saved == nil || saved.PersonValues != (read.PersonValues{}) {
		t.Errorf("the values of a replaced token were stored: %+v", saved)
	}
}

// The service keeps a session lock only from the person who signed the device in, stores it with
// the enrollment, and passes it to the next read.
func TestSessionLockOnlyFromTheSignedInPerson(t *testing.T) {
	w := newWorld(t)
	on, delay := true, 300.0
	lock := read.SessionLock{AskForPassword: &on, DelaySeconds: &delay}
	if err := w.service.KeepSessionLock(console, lock); err == nil {
		t.Error("a session lock was kept before the sign-in")
	}
	w.enroll(t)
	other := console
	other.Account, other.ConsoleAccount = "502", "502"
	if err := w.service.KeepSessionLock(other, lock); err == nil {
		t.Error("the session lock of another account was kept")
	}
	if err := w.service.KeepSessionLock(channel.Peer{}, lock); err == nil {
		t.Error("a peer with no account was kept")
	}
	if saved, _ := store.New(w.vault).Enrollment(); saved == nil || saved.SessionLock != nil {
		t.Fatalf("stored %+v", saved)
	}
	if err := w.service.KeepSessionLock(console, lock); err != nil {
		t.Fatal(err)
	}
	if saved, _ := store.New(w.vault).Enrollment(); saved == nil || !reflect.DeepEqual(saved.SessionLock, &lock) {
		t.Fatalf("stored %+v", saved)
	}
	w.service.cycle(context.Background(), wakeEnrolled)
	if last := w.inputs[len(w.inputs)-1]; !reflect.DeepEqual(last.Session, &lock) {
		t.Errorf("read input %+v", last)
	}
	if saved, _ := store.New(w.vault).Enrollment(); saved == nil || !reflect.DeepEqual(saved.SessionLock, &lock) {
		t.Errorf("the accepted report dropped the session lock: %+v", saved)
	}
	w.enroll(t)
	if saved, _ := store.New(w.vault).Enrollment(); saved == nil || saved.SessionLock != nil {
		t.Errorf("a new sign-in kept the session lock: %+v", saved)
	}
}

func TestSessionLockOffItsBoundsIsRefused(t *testing.T) {
	w := newWorld(t)
	w.enroll(t)
	for _, seconds := range []float64{-1, 86401, 1.5} {
		n := seconds
		if err := w.service.KeepSessionLock(console, read.SessionLock{IdleSeconds: &n}); err == nil {
			t.Errorf("idle %v kept", seconds)
		}
		if err := w.service.KeepSessionLock(console, read.SessionLock{DelaySeconds: &n}); err == nil {
			t.Errorf("delay %v kept", seconds)
		}
	}
}

// A session lock that arrives while a report is on its way stays with the enrollment.
func TestSessionLockDuringAReport(t *testing.T) {
	w := newWorld(t)
	w.enroll(t)
	before := *w.service.enrollment
	on := true
	lock := read.SessionLock{AskForPassword: &on}
	if err := w.service.KeepSessionLock(console, lock); err != nil {
		t.Fatal(err)
	}
	before.LastReportAt = w.now
	w.service.accepted(before)
	if saved, _ := store.New(w.vault).Enrollment(); saved == nil || !reflect.DeepEqual(saved.SessionLock, &lock) || saved.LastReportAt != w.now {
		t.Errorf("stored %+v", saved)
	}
}

// A new session lock wakes the service, which reports only when the reads changed.
func TestNewSessionLockWakesTheService(t *testing.T) {
	w := newWorld(t)
	w.enroll(t)
	w.service.cycle(context.Background(), wakeEnrolled)
	on := true
	if err := w.service.KeepSessionLock(console, read.SessionLock{AskForPassword: &on}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-w.service.sessionChanged:
	default:
		t.Fatal("a new session lock did not wake the service")
	}
	w.service.cycle(context.Background(), wakeSession)
	if w.region.count() != 1 {
		t.Fatalf("%d reports with unchanged reads, want 1", w.region.count())
	}
	minutes := 5
	w.reads.ScreenLock = &report.ScreenLock{On: true, Minutes: &minutes}
	w.service.cycle(context.Background(), wakeSession)
	if w.region.count() != 2 {
		t.Fatalf("%d reports after a changed lock, want 2", w.region.count())
	}
	if err := w.service.KeepSessionLock(console, read.SessionLock{AskForPassword: &on}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-w.service.sessionChanged:
		t.Error("the same session lock woke the service again")
	default:
	}
}

// A refused token request logs its cause, and never the token.
func TestRefusedTokenLogsItsCause(t *testing.T) {
	w := newWorld(t)
	var lines strings.Builder
	w.service.Logger = slog.New(slog.NewTextHandler(&lines, nil))
	short := "us.abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO"
	err := w.service.StoreToken(console, channel.TokenRequest{DeviceToken: short, OrganizationID: orgID, OrganizationName: "Example", DeviceID: deviceID, DeviceName: "Anna's MacBook"})
	if err == nil {
		t.Fatal("a token off its pattern was stored")
	}
	if !strings.Contains(lines.String(), "cause=token_region") || strings.Contains(lines.String(), short[3:]) {
		t.Errorf("log %q", lines.String())
	}
}

// A value that could not be read logs its field and cause once while the cause stays the same.
func TestUnreadValueLogsItsCauseOnce(t *testing.T) {
	w := newWorld(t)
	w.enroll(t)
	var lines strings.Builder
	w.service.Logger = slog.New(slog.NewTextHandler(&lines, nil))
	w.unread = []read.Unread{{Field: report.FieldPasswordMinLength, Cause: "pwpolicy_exit"}}
	w.service.cycle(context.Background(), wakeEnrolled)
	w.service.cycle(context.Background(), wakeCheck)
	if got := strings.Count(lines.String(), "field=passwordMinLength cause=pwpolicy_exit"); got != 1 {
		t.Errorf("%d lines for one cause, want 1: %q", got, lines.String())
	}
	w.unread = []read.Unread{{Field: report.FieldPasswordMinLength, Cause: "profile_read"}}
	w.service.cycle(context.Background(), wakeCheck)
	w.unread = nil
	w.service.cycle(context.Background(), wakeCheck)
	w.unread = []read.Unread{{Field: report.FieldPasswordMinLength, Cause: "profile_read"}}
	w.service.cycle(context.Background(), wakeCheck)
	if got := strings.Count(lines.String(), "cause=profile_read"); got != 2 {
		t.Errorf("%d lines for a new cause and its return, want 2: %q", got, lines.String())
	}
}

const failingAnswer = `{"intervalHours":24,"latestVersion":"0.1.0","failingChecks":[{"checkId":"chk_2a3b4c5d6e7f8g","name":"Screen lock"}]}`

// The failing checks of the last report answer reach the status, and leave with the token.
func TestFailingChecksFollowTheLastAnswer(t *testing.T) {
	w := newWorld(t)
	w.enroll(t)
	if got := w.service.Status(console).FailingChecks; got != nil {
		t.Errorf("failing checks %v before any answer", got)
	}
	w.region.answer(200, failingAnswer)
	w.service.cycle(context.Background(), wakeEnrolled)
	want := []region.FailingCheck{{CheckID: "chk_2a3b4c5d6e7f8g", Name: "Screen lock"}}
	if got := w.service.Status(console).FailingChecks; !reflect.DeepEqual(got, want) {
		t.Errorf("failing checks %v, want %v", got, want)
	}
	if saved, _ := store.New(w.vault).Enrollment(); saved == nil || !reflect.DeepEqual(saved.FailingChecks, want) {
		t.Errorf("stored %+v", saved)
	}
	w.region.answer(200, `{"intervalHours":24,"latestVersion":"0.1.0","failingChecks":[]}`)
	w.service.cycle(context.Background(), wakeRetry)
	if got := w.service.Status(console).FailingChecks; got == nil || len(got) != 0 {
		t.Errorf("failing checks %#v after all pass", got)
	}
	w.region.answer(401, `{"error":{"code":"unauthenticated","requestId":"r"}}`)
	w.service.cycle(context.Background(), wakeRetry)
	if got := w.service.Status(console).FailingChecks; got != nil {
		t.Errorf("failing checks %v after the token was dropped", got)
	}
}

// The token and the person values leave the store only after the region confirmed the sign-out. A
// failed call keeps them and retries with the backoff.
func TestSignOutDropsTheTokenOnlyAfterTheRegionConfirms(t *testing.T) {
	w := newWorld(t)
	w.enroll(t)
	w.person = read.PersonValues{Read: true}
	w.service.cycle(context.Background(), wakeEnrolled)
	if err := w.service.SignOut(console); err != nil {
		t.Fatal(err)
	}
	select {
	case <-w.service.signOutAsked:
	default:
		t.Fatal("the sign-out did not wake the service")
	}
	if got := w.service.Status(console).State; got != channel.StateSigningOut {
		t.Errorf("state %s after the request", got)
	}
	w.region.answer(503, `{"error":{"code":"unavailable","requestId":"r"}}`)
	w.service.cycle(context.Background(), wakeSignOut)
	saved, _ := store.New(w.vault).Enrollment()
	if saved == nil || saved.DeviceToken != token || !saved.SigningOut || !saved.PersonValues.Read {
		t.Fatalf("a failed sign-out left %+v", saved)
	}
	if got := w.service.Status(console).State; got != channel.StateSigningOut {
		t.Errorf("state %s after a failed sign-out", got)
	}
	if _, cause := w.service.nextWake(); cause != wakeRetry || w.service.attempt != 1 {
		t.Errorf("next wake %v, attempt %d, want a retry with the backoff", cause, w.service.attempt)
	}
	w.region.answer(200, `{"signedOutAt":"2026-12-15T10:00:00.000Z"}`)
	w.service.cycle(context.Background(), wakeRetry)
	if saved, _ := store.New(w.vault).Enrollment(); saved != nil {
		t.Errorf("a confirmed sign-out left %+v", saved)
	}
	if got := w.service.Status(console); got.State != channel.StateNeedsSignIn || got.OrganizationID != "" {
		t.Errorf("status %+v after the sign-out", got)
	}
	w.now = w.now.Add(25 * time.Hour)
	w.service.cycle(context.Background(), wakeTick)
	if got := w.region.calls(); !reflect.DeepEqual(got, []string{"reports", "sign-out", "sign-out"}) {
		t.Errorf("calls %v", got)
	}
}

// Only the person who signed the device in can sign it out.
func TestSignOutOnlyFromTheSignedInPerson(t *testing.T) {
	w := newWorld(t)
	if err := w.service.SignOut(console); err == nil {
		t.Error("a sign-out passed before the sign-in")
	}
	w.enroll(t)
	other := console
	other.Account, other.ConsoleAccount = "502", "502"
	for _, peer := range []channel.Peer{other, {}} {
		if err := w.service.SignOut(peer); err == nil {
			t.Errorf("peer %+v signed the device out", peer)
		}
	}
	if saved, _ := store.New(w.vault).Enrollment(); saved == nil || saved.SigningOut {
		t.Errorf("stored %+v", saved)
	}
	if got := w.service.Status(console).State; got != channel.StateReporting {
		t.Errorf("state %s", got)
	}
}

// A token that the region already ended by another cause, or whose device or organization is gone,
// is dropped: there is no sign-out to wait for. Any other refusal keeps the token and retries.
func TestSignOutRefusals(t *testing.T) {
	for _, c := range []struct {
		status  int
		body    string
		dropped bool
	}{
		{401, `{"error":{"code":"unauthenticated","requestId":"r"}}`, true},
		{404, `{"error":{"code":"not_found","requestId":"r"}}`, true},
		{403, `{"error":{"code":"origin_refused","requestId":"r"}}`, false},
		{421, `{"error":{"code":"wrong_region","requestId":"r"}}`, false},
		{429, `{"error":{"code":"rate_limited","requestId":"r"}}`, false},
	} {
		w := newWorld(t)
		w.enroll(t)
		if err := w.service.SignOut(console); err != nil {
			t.Fatal(err)
		}
		w.region.answer(c.status, c.body)
		w.service.cycle(context.Background(), wakeSignOut)
		saved, _ := store.New(w.vault).Enrollment()
		if (saved == nil) != c.dropped {
			t.Errorf("%d: stored %+v", c.status, saved)
		}
		want := channel.StateSigningOut
		if c.dropped {
			want = channel.StateNeedsSignIn
		}
		if got := w.service.Status(console).State; got != want {
			t.Errorf("%d: state %s, want %s", c.status, got, want)
		}
	}
}

// A sign-out that the region has not confirmed goes on after a restart of the service.
func TestSignOutOutlivesARestart(t *testing.T) {
	w := newWorld(t)
	w.enroll(t)
	if err := w.service.SignOut(console); err != nil {
		t.Fatal(err)
	}
	restarted, err := New(w.service.Input)
	if err != nil {
		t.Fatal(err)
	}
	if got := restarted.Status(console).State; got != channel.StateSigningOut {
		t.Errorf("state %s after a restart", got)
	}
	select {
	case <-restarted.signOutAsked:
	default:
		t.Error("the restart did not wake the sign-out")
	}
}

// A report answer that arrives after the request to sign out keeps the request.
func TestReportDuringASignOut(t *testing.T) {
	w := newWorld(t)
	w.enroll(t)
	before := *w.service.enrollment
	if err := w.service.SignOut(console); err != nil {
		t.Fatal(err)
	}
	w.service.accepted(before)
	if saved, _ := store.New(w.vault).Enrollment(); saved == nil || !saved.SigningOut || w.service.Status(console).State != channel.StateSigningOut {
		t.Errorf("the report answer dropped the sign-out: %+v", saved)
	}
}

// The service reports with no menu at all, as after a quit of the menu: from the token it loaded
// at its start, at each due tick, with no request on the local channel.
func TestReportsWithNoMenu(t *testing.T) {
	w := newWorld(t)
	w.enroll(t)
	restarted, err := New(w.service.Input)
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		w.now = w.now.Add(25 * time.Hour)
		restarted.cycle(context.Background(), wakeTick)
	}
	if got := w.region.calls(); !reflect.DeepEqual(got, []string{"reports", "reports", "reports"}) {
		t.Errorf("calls %v with no menu", got)
	}
}

func checkAsked(s *Service) bool {
	select {
	case <-s.checkAsked:
		return true
	default:
		return false
	}
}

// A Check now wakes the service, which reads and reports even when no value changed.
func TestCheckNowReportsWithNoChange(t *testing.T) {
	w := newWorld(t)
	w.enroll(t)
	w.service.cycle(context.Background(), wakeEnrolled)
	w.now = w.now.Add(10 * time.Minute)
	w.service.cycle(context.Background(), wakeTick)
	if w.region.count() != 1 {
		t.Fatalf("%d reports with unchanged reads, want 1", w.region.count())
	}
	if err := w.service.CheckNow(console, nil); err != nil {
		t.Fatal(err)
	}
	if !checkAsked(w.service) {
		t.Fatal("the Check now did not wake the service")
	}
	reads := len(w.inputs)
	w.service.cycle(context.Background(), wakeCheck)
	if w.region.count() != 2 || len(w.inputs) != reads+1 {
		t.Errorf("%d reports and %d reads after the Check now, want 2 and %d", w.region.count(), len(w.inputs), reads+1)
	}
}

// The service takes at most one Check now each minute. Another within the minute changes nothing.
func TestCheckNowOnceAMinute(t *testing.T) {
	w := newWorld(t)
	w.enroll(t)
	if err := w.service.CheckNow(console, nil); err != nil || !checkAsked(w.service) {
		t.Fatalf("first Check now: %v", err)
	}
	for _, after := range []time.Duration{0, 30 * time.Second, 59 * time.Second} {
		w.now = w.now.Add(after - (w.now.Sub(w.service.checkedAt)))
		if err := w.service.CheckNow(console, nil); err != nil {
			t.Fatal(err)
		}
		if checkAsked(w.service) {
			t.Errorf("a Check now %v after the last one woke the service", after)
		}
	}
	w.now = w.service.checkedAt.Add(time.Minute)
	if err := w.service.CheckNow(console, nil); err != nil || !checkAsked(w.service) {
		t.Errorf("a Check now a minute later was not taken: %v", err)
	}
}

// A Check now does nothing for a signed-out device, for another account, or while the device signs
// out.
func TestCheckNowRefusals(t *testing.T) {
	w := newWorld(t)
	if err := w.service.CheckNow(console, nil); err == nil {
		t.Error("a Check now passed before the sign-in")
	}
	w.service.cycle(context.Background(), wakeCheck)
	if w.region.count() != 0 {
		t.Errorf("%d reports before the sign-in", w.region.count())
	}
	w.enroll(t)
	other := console
	other.Account, other.ConsoleAccount = "502", "502"
	for _, peer := range []channel.Peer{other, {}} {
		if err := w.service.CheckNow(peer, nil); err == nil {
			t.Errorf("peer %+v asked for a Check now", peer)
		}
	}
	if err := w.service.SignOut(console); err != nil {
		t.Fatal(err)
	}
	if err := w.service.CheckNow(console, nil); err == nil {
		t.Error("a Check now passed during the sign-out")
	}
	if checkAsked(w.service) || !w.service.checkedAt.IsZero() {
		t.Error("a refused Check now woke the service or took the minute")
	}
}

// A Check now never ends early a wait that the region asked for.
func TestCheckNowKeepsTheRetryAfter(t *testing.T) {
	w := newWorld(t)
	w.enroll(t)
	w.region.header = map[string]string{"Retry-After": "1800"}
	w.region.answer(429, `{"error":{"code":"too_many_reports","requestId":"r"}}`)
	w.service.cycle(context.Background(), wakeEnrolled)
	w.region.answer(200, `{"intervalHours":24,"latestVersion":"0.1.0"}`)
	w.now = w.now.Add(5 * time.Minute)
	if err := w.service.CheckNow(console, nil); err != nil {
		t.Fatal(err)
	}
	w.service.cycle(context.Background(), wakeCheck)
	if w.region.count() != 1 {
		t.Fatalf("%d reports inside the wait of a 429", w.region.count())
	}
	if end := w.now.Add(25 * time.Minute); !w.service.retryAt.Equal(end) || !w.service.holdUntil.Equal(end) {
		t.Errorf("the Check now moved the wait: retry %v, hold %v", w.service.retryAt, w.service.holdUntil)
	}
}

// A sign-out asked within a wait that the region asked for is sent when that wait ends, not before.
func TestSignOutKeepsTheRetryAfter(t *testing.T) {
	w := newWorld(t)
	w.enroll(t)
	w.region.header = map[string]string{"Retry-After": "1800"}
	w.region.answer(429, `{"error":{"code":"too_many_reports","requestId":"r"}}`)
	w.service.cycle(context.Background(), wakeEnrolled)
	w.now = w.now.Add(5 * time.Minute)
	if err := w.service.SignOut(console); err != nil {
		t.Fatal(err)
	}
	w.region.answer(200, `{"signedOutAt":"2026-12-15T10:05:00.000Z"}`)
	w.service.cycle(context.Background(), wakeSignOut)
	if got := w.region.calls(); !reflect.DeepEqual(got, []string{"reports"}) {
		t.Fatalf("calls %v inside the wait of a 429", got)
	}
	end := w.now.Add(25 * time.Minute)
	if !w.service.retryAt.Equal(end) || !w.service.holdUntil.Equal(end) {
		t.Fatalf("the sign-out moved the wait: retry %v, hold %v", w.service.retryAt, w.service.holdUntil)
	}
	w.now = end.Add(-time.Second)
	w.service.cycle(context.Background(), wakeTick)
	if got := w.region.calls(); !reflect.DeepEqual(got, []string{"reports"}) {
		t.Fatalf("calls %v at a tick inside the wait", got)
	}
	w.now = end
	w.service.cycle(context.Background(), wakeRetry)
	if got := w.region.calls(); !reflect.DeepEqual(got, []string{"reports", "sign-out"}) {
		t.Errorf("calls %v after the wait", got)
	}
}

// Run reports at once after a Check now, without waiting for the tick.
func TestRunReportsAtOnceAfterCheckNow(t *testing.T) {
	w := newWorld(t)
	w.enroll(t)
	w.service.cycle(context.Background(), wakeEnrolled)
	<-w.service.enrolled
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- w.service.Run(ctx) }()
	if err := w.service.CheckNow(console, nil); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for w.region.count() < 2 && time.Now().Before(deadline) {
		runtime.Gosched()
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if w.region.count() != 2 {
		t.Errorf("%d reports after the Check now, want 2", w.region.count())
	}
}

// A Check now keeps the screen lock that the user part read at the click, and its one report carries
// it. It does not wake the service a second time for the new lock.
func TestCheckNowCarriesTheSessionLock(t *testing.T) {
	w := newWorld(t)
	w.enroll(t)
	w.service.cycle(context.Background(), wakeEnrolled)
	off := false
	lock := read.SessionLock{AskForPassword: &off}
	if err := w.service.CheckNow(console, &lock); err != nil {
		t.Fatal(err)
	}
	if saved, _ := store.New(w.vault).Enrollment(); saved == nil || !reflect.DeepEqual(saved.SessionLock, &lock) {
		t.Fatalf("stored %+v", saved)
	}
	select {
	case <-w.service.sessionChanged:
		t.Error("the lock of a Check now woke the service again")
	default:
	}
	if !checkAsked(w.service) {
		t.Fatal("the Check now did not wake the service")
	}
	w.service.cycle(context.Background(), wakeCheck)
	if w.region.count() != 2 || !reflect.DeepEqual(w.inputs[len(w.inputs)-1].Session, &lock) {
		t.Errorf("%d reports, last read with %+v", w.region.count(), w.inputs[len(w.inputs)-1].Session)
	}
	bad := 2.5
	if err := w.service.CheckNow(console, &read.SessionLock{IdleSeconds: &bad}); err == nil {
		t.Error("a Check now took a lock off its bounds")
	}
}

// The region takes at most 12 reports of a device in an hour. The service takes a Check now only
// while fewer than 10 went out in the last hour, and at most one a minute.
func TestCheckNowKeepsUnderTheReportLimit(t *testing.T) {
	w := newWorld(t)
	w.enroll(t)
	start := w.now
	for i := range checkNowBudget {
		w.now = start.Add(time.Duration(i) * 2 * time.Minute)
		w.service.cycle(context.Background(), wakeRetry)
	}
	if w.region.count() != checkNowBudget {
		t.Fatalf("%d reports", w.region.count())
	}
	w.now = w.now.Add(2 * time.Minute)
	if err := w.service.CheckNow(console, nil); err != nil || checkAsked(w.service) {
		t.Errorf("a Check now at the budget was taken: %v", err)
	}
	w.now = start.Add(reportWindow)
	if err := w.service.CheckNow(console, nil); err != nil || !checkAsked(w.service) {
		t.Errorf("a Check now under the budget was not taken: %v", err)
	}
	w.now = w.now.Add(30 * time.Second)
	if err := w.service.CheckNow(console, nil); err != nil || checkAsked(w.service) {
		t.Errorf("a Check now within a minute of the last one was taken: %v", err)
	}
}

// A wait of the region is not offline, and Check now waits for its end.
func TestRegionWaitIsNotOffline(t *testing.T) {
	w := newWorld(t)
	w.enroll(t)
	w.region.header = map[string]string{"Retry-After": "1800"}
	w.region.answer(429, `{"error":{"code":"too_many_reports","requestId":"r"}}`)
	w.service.cycle(context.Background(), wakeEnrolled)
	if got := w.service.Status(console).State; got != channel.StateReporting {
		t.Errorf("state %s within the wait", got)
	}
	if err := w.service.CheckNow(console, nil); err != nil || checkAsked(w.service) {
		t.Errorf("a Check now within the wait was taken: %v", err)
	}
	w.now = w.now.Add(30 * time.Minute)
	if err := w.service.CheckNow(console, nil); err != nil || !checkAsked(w.service) {
		t.Errorf("a Check now after the wait was not taken: %v", err)
	}
	w.region.answer(500, `{"error":{"code":"internal","requestId":"r"}}`)
	w.service.cycle(context.Background(), wakeRetry)
	if got := w.service.Status(console).State; got != channel.StateOffline {
		t.Errorf("state %s after a failed call", got)
	}
}

// A restart keeps the wait of the region and the times of the reports of the last hour.
func TestRegionWaitAndReportsOutliveARestart(t *testing.T) {
	w := newWorld(t)
	w.enroll(t)
	w.service.cycle(context.Background(), wakeEnrolled)
	w.region.header = map[string]string{"Retry-After": "1800"}
	w.region.answer(429, `{"error":{"code":"too_many_reports","requestId":"r"}}`)
	w.now = w.now.Add(time.Minute)
	w.service.cycle(context.Background(), wakeRetry)
	end := w.now.Add(30 * time.Minute)
	restarted, err := New(w.service.Input)
	if err != nil {
		t.Fatal(err)
	}
	if !restarted.holdUntil.Equal(end) || !restarted.retryAt.Equal(end) {
		t.Fatalf("wait %v, retry %v after a restart, want %v", restarted.holdUntil, restarted.retryAt, end)
	}
	if got := len(restarted.enrollment.RecentReports); got != 2 {
		t.Errorf("%d report times after a restart, want 2", got)
	}
	if err := restarted.CheckNow(console, nil); err != nil || checkAsked(restarted) {
		t.Errorf("a Check now within the kept wait was taken: %v", err)
	}
	w.region.answer(200, `{"intervalHours":24,"latestVersion":"0.1.0"}`)
	restarted.cycle(context.Background(), wakeTick)
	if w.region.count() != 2 {
		t.Fatalf("%d reports within the kept wait", w.region.count())
	}
	w.now = end
	restarted.cycle(context.Background(), wakeRetry)
	if saved, _ := store.New(w.vault).Enrollment(); w.region.count() != 3 || saved == nil || !saved.HoldUntil.IsZero() {
		t.Errorf("%d reports after the wait, stored wait %v", w.region.count(), saved.HoldUntil)
	}
	w.now = w.now.Add(2 * time.Hour)
	restarted.cycle(context.Background(), wakeRetry)
	if saved, _ := store.New(w.vault).Enrollment(); saved == nil || len(saved.RecentReports) != 1 {
		t.Errorf("report times %v, want only the one of the last hour", saved.RecentReports)
	}
}

// restart gives a service that knows only what the store holds.
func (w *world) restart(t *testing.T) *Service {
	t.Helper()
	restarted, err := New(w.service.Input)
	if err != nil {
		t.Fatal(err)
	}
	return restarted
}

// A wait taken while the clock was days ahead does not hold the device back once the clock is right,
// in the running service or after a restart.
func TestRegionWaitEndsWhenTheClockIsSetBack(t *testing.T) {
	for name, restarted := range map[string]bool{"running": false, "restarted": true} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.enroll(t)
			start := w.now
			w.now = start.Add(72 * time.Hour)
			w.region.header = map[string]string{"Retry-After": "1800"}
			w.region.answer(429, `{"error":{"code":"too_many_reports","requestId":"r"}}`)
			w.service.cycle(context.Background(), wakeEnrolled)
			w.now = start.Add(time.Minute)
			s := w.service
			if restarted {
				s = w.restart(t)
			}
			if next, cause := s.nextWake(); cause != wakeTick || next.Sub(w.now) > time.Hour {
				t.Errorf("next wake %v at %v", cause, next)
			}
			// The region still refuses the first report after the change. Its new wait holds.
			s.cycle(context.Background(), wakeTick)
			if w.region.count() != 2 {
				t.Fatalf("%d reports at the first tick with the right clock, want 2", w.region.count())
			}
			end := w.now.Add(30 * time.Minute)
			w.region.answer(200, `{"intervalHours":24,"latestVersion":"0.1.0"}`)
			w.now = end.Add(-time.Second)
			s.cycle(context.Background(), wakeTick)
			if w.region.count() != 2 || !s.holdUntil.Equal(end) {
				t.Fatalf("%d reports within the new wait, which ends at %v", w.region.count(), s.holdUntil)
			}
			w.now = end
			s.cycle(context.Background(), wakeRetry)
			if w.region.count() != 3 {
				t.Errorf("%d reports after the new wait, want 3", w.region.count())
			}
		})
	}
}

// Check now works again as soon as the clock is right.
func TestCheckNowAfterAWaitOfAWrongClock(t *testing.T) {
	w := newWorld(t)
	w.enroll(t)
	start := w.now
	w.now = start.Add(72 * time.Hour)
	w.region.header = map[string]string{"Retry-After": "1800"}
	w.region.answer(429, `{"error":{"code":"too_many_reports","requestId":"r"}}`)
	w.service.cycle(context.Background(), wakeEnrolled)
	w.now = start.Add(time.Minute)
	restarted := w.restart(t)
	if err := restarted.CheckNow(console, nil); err != nil || !checkAsked(restarted) {
		t.Errorf("a Check now with the right clock was not taken: %v", err)
	}
}

// The longest wait that the agent takes holds in full, from its first moment and over a restart.
func TestLongestRegionWaitHolds(t *testing.T) {
	w := newWorld(t)
	w.enroll(t)
	w.region.header = map[string]string{"Retry-After": "86400"}
	w.region.answer(429, `{"error":{"code":"too_many_reports","requestId":"r"}}`)
	w.service.cycle(context.Background(), wakeEnrolled)
	end := w.now.Add(region.MaxRetryAfter)
	for _, s := range []*Service{w.service, w.restart(t)} {
		for _, at := range []time.Time{end.Add(-region.MaxRetryAfter), end.Add(-time.Second)} {
			w.now = at
			s.cycle(context.Background(), wakeTick)
			if w.region.count() != 1 || !s.holdUntil.Equal(end) {
				t.Fatalf("%d reports %v before the end of the wait", w.region.count(), end.Sub(at))
			}
		}
	}
}

// Reports sent while the clock was days ahead count as sent now once the clock is right. So they
// keep the budget for one more hour, not for days.
func TestReportBudgetAfterAClockSetBack(t *testing.T) {
	w := newWorld(t)
	w.enroll(t)
	start := w.now
	w.now = start.Add(72 * time.Hour)
	for range checkNowBudget {
		w.service.cycle(context.Background(), wakeCheck)
	}
	w.now = start.Add(time.Minute)
	restarted := w.restart(t)
	for _, after := range []time.Duration{0, reportWindow - time.Second} {
		w.now = start.Add(time.Minute + after)
		if err := restarted.CheckNow(console, nil); err != nil || checkAsked(restarted) {
			t.Errorf("a Check now %v after the change passed the budget: %v", after, err)
		}
	}
	w.now = start.Add(time.Minute + reportWindow)
	if err := restarted.CheckNow(console, nil); err != nil || !checkAsked(restarted) {
		t.Errorf("a Check now an hour after the change was not taken: %v", err)
	}
}
