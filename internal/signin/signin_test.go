package signin

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kloudmate/trustorbit-device-agent/internal/channel"
	"github.com/kloudmate/trustorbit-device-agent/internal/region"
	"github.com/kloudmate/trustorbit-device-agent/internal/report"
)

const (
	orgID        = "org_2a3b4c5d6e7f8g"
	deviceID     = "itm_2a3b4c5d6e7f8h"
	sessionToken = "agent-session-token"
	deviceToken  = "us.abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ"
)

var signedIn = region.SignIn{
	SessionToken: sessionToken,
	Organization: region.Organization{ID: orgID, Name: "Example"},
	Person:       region.Person{Name: "Anna", Email: "anna@example.test"},
}

type fakeRegion struct {
	mu        sync.Mutex
	sso       []region.SSOStart
	trades    []region.CodeTrade
	enrolls   []region.EnrollInput
	enrollErr []error
	tradeErr  error
	// verifyErr, when set, refuses each try of a code, also the right one.
	verifyErr error
	requests  int
	// noNonceFrom is the first request that answers no nonce, or 0 for none.
	noNonceFrom int
	// firstAsked and firstAnswers, when set, hold the answer of the first request until the test
	// lets it go.
	firstAsked   chan struct{}
	firstAnswers chan struct{}
	tries        []region.CodeTry
}

func (f *fakeRegion) Providers(context.Context, region.Region) ([]string, error) {
	return []string{"google", "microsoft"}, nil
}

func (f *fakeRegion) StartSSO(_ context.Context, in region.SSOStart) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sso = append(f.sso, in)
	return "https://accounts.example.test/auth", nil
}

func (f *fakeRegion) TradeCode(_ context.Context, in region.CodeTrade) (region.SignIn, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.trades = append(f.trades, in)
	if f.tradeErr != nil {
		return region.SignIn{}, f.tradeErr
	}
	return signedIn, nil
}

// RequestCode gives a new nonce for each request, as the region does.
func (f *fakeRegion) RequestCode(context.Context, region.Region, string) (string, error) {
	f.mu.Lock()
	f.requests++
	n, held := f.requests, f.firstAnswers != nil && f.requests == 1
	f.mu.Unlock()
	if held {
		close(f.firstAsked)
		<-f.firstAnswers
	}
	if f.noNonceFrom > 0 && n >= f.noNonceFrom {
		return "", nil
	}
	return fmt.Sprintf("%043d", n), nil
}

func (f *fakeRegion) VerifyCode(_ context.Context, in region.CodeTry) (region.SignIn, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tries = append(f.tries, in)
	if f.verifyErr != nil {
		return region.SignIn{}, f.verifyErr
	}
	if in.Email != "anna@example.test" || in.Code != "123456" {
		return region.SignIn{}, &region.Refusal{Status: 401, Code: "code_refused"}
	}
	return signedIn, nil
}

func (f *fakeRegion) Enroll(_ context.Context, in region.EnrollInput) (region.Enrollment, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.enrolls = append(f.enrolls, in)
	if len(f.enrollErr) > 0 {
		err := f.enrollErr[0]
		f.enrollErr = f.enrollErr[1:]
		return region.Enrollment{}, err
	}
	return region.Enrollment{DeviceID: deviceID, OrganizationID: orgID, DeviceToken: deviceToken, IntervalHours: 24, LatestVersion: "0.2.0"}, nil
}

type fakeService struct {
	mu       sync.Mutex
	signed   []channel.SignRequest
	stored   []channel.TokenRequest
	storeErr error
}

func (f *fakeService) Status() (channel.Status, error) {
	return channel.Status{State: channel.StateNeedsSignIn, HardwareFingerprint: strings.Repeat("d", 64), PublicKey: "public-key", DefaultName: "Anna's MacBook"}, nil
}

func (f *fakeService) Sign(req channel.SignRequest) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.signed = append(f.signed, req)
	return "proof", nil
}

func (f *fakeService) StoreToken(req channel.TokenRequest) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.storeErr != nil {
		return f.storeErr
	}
	f.stored = append(f.stored, req)
	return nil
}

type testPage struct {
	*Page
	region  *fakeRegion
	service *fakeService
	logs    *bytes.Buffer
	now     time.Time
	mu      sync.Mutex
	client  *http.Client
}

func startPage(t *testing.T) *testPage {
	t.Helper()
	tp := &testPage{region: &fakeRegion{}, service: &fakeService{}, logs: &bytes.Buffer{}, now: time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)}
	page, err := Start(Input{
		Region:  region.Region{Name: "us", APIOrigin: "https://api.example.test", AppOrigin: "https://app.example.test"},
		Calls:   tp.region,
		Service: tp.service,
		OS:      report.OS{Family: report.MacOS, Version: "14.5", Build: "23F79", Arch: report.ARM64},
		Random:  rand.Reader,
		Now: func() time.Time {
			tp.mu.Lock()
			defer tp.mu.Unlock()
			return tp.now
		},
		Logger: slog.New(slog.NewTextHandler(tp.logs, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	tp.Page = page
	tp.client = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- page.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-served; err != nil {
			t.Errorf("serve: %v", err)
		}
	})
	return tp
}

// logsHoldNone fails when a log line of the page holds one of the values.
func (tp *testPage) logsHoldNone(t *testing.T, values ...string) {
	t.Helper()
	logs := tp.logs.String()
	for _, v := range values {
		if strings.Contains(logs, v) {
			t.Errorf("a log line holds %q: %s", v, logs)
		}
	}
}

func (tp *testPage) advance(d time.Duration) {
	tp.mu.Lock()
	defer tp.mu.Unlock()
	tp.now = tp.now.Add(d)
}

type request struct {
	method, path, host, origin, site string
	form                             url.Values
}

// do sends a request as the browser tab of the page sends it, unless the request says otherwise.
func (tp *testPage) do(t *testing.T, r request) (*http.Response, string) {
	t.Helper()
	var body io.Reader
	if r.form != nil {
		body = strings.NewReader(r.form.Encode())
	}
	req, err := http.NewRequest(r.method, "http://"+tp.host+r.path, body)
	if err != nil {
		t.Fatal(err)
	}
	if r.host != "" {
		req.Host = r.host
	}
	if r.method == http.MethodPost {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", "http://"+tp.host)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		switch r.origin {
		case "":
		case "-":
			req.Header.Del("Origin")
		default:
			req.Header.Set("Origin", r.origin)
		}
		switch r.site {
		case "":
		case "-":
			req.Header.Del("Sec-Fetch-Site")
		default:
			req.Header.Set("Sec-Fetch-Site", r.site)
		}
	}
	resp, err := tp.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	text, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, string(text)
}

func (tp *testPage) post(t *testing.T, action string, form url.Values) (*http.Response, string) {
	t.Helper()
	return tp.do(t, request{method: http.MethodPost, path: tp.path + action, form: form})
}

func (tp *testPage) get(t *testing.T) string {
	t.Helper()
	resp, text := tp.do(t, request{method: http.MethodGet, path: tp.path})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("page answered %d", resp.StatusCode)
	}
	return text
}

func (tp *testPage) signInWithCode(t *testing.T) {
	t.Helper()
	if resp, _ := tp.post(t, "code", url.Values{"email": {"anna@example.test"}}); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("code answered %d", resp.StatusCode)
	}
	if page := tp.get(t); !strings.Contains(page, "anna@example.test") {
		t.Fatal("the code step does not name the email")
	}
	tp.post(t, "verify", url.Values{"code": {"123456"}})
	if page := tp.get(t); !strings.Contains(page, "Name this device") || !strings.Contains(page, "Anna&#39;s MacBook") {
		t.Fatalf("device step: %s", page)
	}
}

// The local page refuses another Host, a POST without the same Origin or Sec-Fetch-Site, another
// path, and any request after its end or after 15 minutes.
func TestLocalPageRefusals(t *testing.T) {
	tp := startPage(t)
	refused := map[string]request{
		"another Host":             {method: http.MethodGet, path: tp.path, host: "localhost:" + strings.Split(tp.host, ":")[1]},
		"a rebinding Host":         {method: http.MethodGet, path: tp.path, host: "attacker.example.test"},
		"a POST of another Origin": {method: http.MethodPost, path: tp.path + "code", origin: "https://attacker.example.test", form: url.Values{"email": {"a@example.test"}}},
		"a POST of another site":   {method: http.MethodPost, path: tp.path + "code", site: "cross-site", form: url.Values{"email": {"a@example.test"}}},
		"a POST with no site":      {method: http.MethodPost, path: tp.path + "code", site: "none", form: url.Values{"email": {"a@example.test"}}},
		"a POST of Origin null":    {method: http.MethodPost, path: tp.path + "code", origin: "null", form: url.Values{"email": {"a@example.test"}}},
		"a POST with no Origin":    {method: http.MethodPost, path: tp.path + "code", origin: "-", form: url.Values{"email": {"a@example.test"}}},
		"another path":             {method: http.MethodGet, path: "/"},
		"a guessed path":           {method: http.MethodGet, path: "/" + strings.Repeat("A", 43) + "/"},
		"a callback with no flow":  {method: http.MethodGet, path: "/callback?code=c&state=s"},
	}
	for name, r := range refused {
		if resp, _ := tp.do(t, r); resp.StatusCode < 400 {
			t.Errorf("%s answered %d", name, resp.StatusCode)
		}
	}
	if resp, text := tp.do(t, request{method: http.MethodPost, path: tp.path + "code", site: "-", form: url.Values{"email": {"a@example.test"}}}); resp.StatusCode != http.StatusForbidden || !strings.Contains(text, "Safari to version 16.4") {
		t.Errorf("a POST of a browser with no Sec-Fetch-Site answered %d %q", resp.StatusCode, text)
	}
	if len(tp.region.sso)+len(tp.region.enrolls) != 0 {
		t.Error("a refused post reached the region")
	}
	resp, page := tp.do(t, request{method: http.MethodGet, path: tp.path})
	if resp.StatusCode != http.StatusOK || !strings.Contains(page, "Sign in with Google") || !strings.Contains(page, "Email me a code") {
		t.Fatalf("page %d: %s", resp.StatusCode, page)
	}
	if csp := resp.Header.Get("Content-Security-Policy"); csp != "default-src 'self'; frame-ancestors 'none'" {
		t.Errorf("Content-Security-Policy %q", csp)
	}
	if resp.Header.Get("Referrer-Policy") != "same-origin" || resp.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("headers %v", resp.Header)
	}
	if strings.Contains(page, "https://") {
		t.Error("the page loads an outside resource")
	}
	tp.advance(Lifetime)
	for name, r := range map[string]request{
		"a GET":      {method: http.MethodGet, path: tp.path},
		"a POST":     {method: http.MethodPost, path: tp.path + "code", form: url.Values{"email": {"a@example.test"}}},
		"a callback": {method: http.MethodGet, path: "/callback?code=c&state=s"},
	} {
		if resp, _ := tp.do(t, r); resp.StatusCode != http.StatusGone {
			t.Errorf("after 15 minutes %s answered %d", name, resp.StatusCode)
		}
	}
}

// A person signs in with an email code, names the device, confirms a move, and the device token goes
// to the service. The page then refuses each request.
func TestEmailCodeEnrollsWithAMove(t *testing.T) {
	tp := startPage(t)
	tp.region.enrollErr = []error{&region.Refusal{Status: 409, Code: "refused", Reason: "move_needs_confirmation"}}
	tp.get(t)
	tp.signInWithCode(t)
	tp.post(t, "enroll", url.Values{"name": {"Anna's Device"}, "move": {"true"}})
	if page := tp.get(t); !strings.Contains(page, "Move it to me") {
		t.Fatalf("move step: %s", page)
	}
	if len(tp.service.stored) != 0 {
		t.Fatal("a token was stored before the move was confirmed")
	}
	resp, page := tp.post(t, "enroll", url.Values{"move": {"true"}, "name": {"Another Name"}})
	if resp.StatusCode != http.StatusOK || !strings.Contains(page, "You can close this tab") {
		t.Fatalf("end %d: %s", resp.StatusCode, page)
	}
	if strings.Contains(page, deviceToken) || strings.Contains(page, sessionToken) {
		t.Error("the page shows a token")
	}
	enrolls := tp.region.enrolls
	if len(enrolls) != 2 || enrolls[0].Move || !enrolls[1].Move {
		t.Fatalf("enrollments %+v", enrolls)
	}
	for _, e := range enrolls {
		if e.Name != "Anna's Device" || e.Proof != "proof" || e.PublicKey != "public-key" || e.SessionToken != sessionToken || e.Organization != orgID || e.OS.Family != report.MacOS {
			t.Errorf("enrollment %+v", e)
		}
	}
	hash := sha256.Sum256([]byte(sessionToken))
	for _, s := range tp.service.signed {
		if s.OrganizationID != orgID || s.SessionHash != hex.EncodeToString(hash[:]) {
			t.Errorf("signed %+v", s)
		}
	}
	stored := tp.service.stored
	if len(stored) != 1 || stored[0].DeviceToken != deviceToken || stored[0].DeviceID != deviceID || stored[0].OrganizationName != "Example" || stored[0].DeviceName != "Anna's Device" {
		t.Fatalf("stored %+v", stored)
	}
	select {
	case <-tp.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the page did not end")
	}
	after := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://"+tp.host+tp.path, nil)
	tp.ServeHTTP(after, req)
	if after.Code != http.StatusGone {
		t.Errorf("after its end the page answered %d", after.Code)
	}
	css := httptest.NewRecorder()
	tp.ServeHTTP(css, httptest.NewRequest(http.MethodGet, "http://"+tp.host+tp.path+"style.css", nil))
	if css.Code != http.StatusOK || !strings.Contains(css.Body.String(), "--primary") {
		t.Errorf("after its end the stylesheet answered %d", css.Code)
	}
	if resp, text := tp.do(t, request{method: http.MethodGet, path: tp.path + "style.css"}); resp.StatusCode != http.StatusOK || !strings.Contains(text, "--primary") {
		t.Errorf("the listener of an ended page answered the stylesheet with %d", resp.StatusCode)
	}
	wrongHost := httptest.NewRequest(http.MethodGet, "http://attacker.example.test"+tp.path+"style.css", nil)
	wrongHostCSS := httptest.NewRecorder()
	tp.ServeHTTP(wrongHostCSS, wrongHost)
	if wrongHostCSS.Code != http.StatusForbidden {
		t.Errorf("after its end the stylesheet of another Host answered %d", wrongHostCSS.Code)
	}
	for _, path := range []string{tp.path, tp.path + "?step=1", "/callback?code=c&state=s", tp.path + "page.html"} {
		other := httptest.NewRecorder()
		tp.ServeHTTP(other, httptest.NewRequest(http.MethodGet, "http://"+tp.host+path, nil))
		if other.Code != http.StatusGone {
			t.Errorf("after its end %s answered %d", path, other.Code)
		}
	}
	tp.advance(Lifetime)
	expiredCSS := httptest.NewRecorder()
	tp.ServeHTTP(expiredCSS, httptest.NewRequest(http.MethodGet, "http://"+tp.host+tp.path+"style.css", nil))
	if expiredCSS.Code != http.StatusGone {
		t.Errorf("after 15 minutes the stylesheet answered %d", expiredCSS.Code)
	}
	afterPost := httptest.NewRecorder()
	post := httptest.NewRequest(http.MethodPost, "http://"+tp.host+tp.path+"enroll", strings.NewReader("name=x"))
	post.Header.Set("Origin", "http://"+tp.host)
	post.Header.Set("Sec-Fetch-Site", "same-origin")
	tp.ServeHTTP(afterPost, post)
	if afterPost.Code != http.StatusGone || len(tp.region.enrolls) != 2 {
		t.Errorf("a POST after the end answered %d", afterPost.Code)
	}
	tp.logsHoldNone(t, fmt.Sprintf("%043d", 1), "123456", "anna@example.test", sessionToken, deviceToken)
}

// Each try of the code carries the nonce of the newest request, which the page never shows.
func TestCodeCarriesTheNonceOfItsRequest(t *testing.T) {
	tp := startPage(t)
	tp.post(t, "code", url.Values{"email": {"anna@example.test"}})
	tp.post(t, "code", url.Values{"email": {"anna@example.test"}})
	newest := fmt.Sprintf("%043d", 2)
	tp.post(t, "verify", url.Values{"code": {"654321"}})
	if page := tp.get(t); strings.Contains(page, newest) || strings.Contains(page, fmt.Sprintf("%043d", 1)) {
		t.Error("the page shows a nonce")
	}
	tp.post(t, "verify", url.Values{"code": {"123456"}})
	tries := tp.region.tries
	if len(tries) != 2 {
		t.Fatalf("tries %+v", tries)
	}
	for _, try := range tries {
		if try.Nonce != newest || try.Email != "anna@example.test" {
			t.Errorf("try %+v", try)
		}
	}
	tp.logsHoldNone(t, newest, "123456", "654321", "anna@example.test")
}

// A request that answers no nonce, throttled or past the nonces of the email, keeps the nonce of
// the email's earlier request. Another email starts with none.
func TestCodeKeepsTheNonceOfTheEmail(t *testing.T) {
	tp := startPage(t)
	tp.region.noNonceFrom = 2
	first := fmt.Sprintf("%043d", 1)
	tp.post(t, "code", url.Values{"email": {"anna@example.test"}})
	tp.post(t, "code", url.Values{"email": {"anna@example.test"}})
	tp.post(t, "verify", url.Values{"code": {"654321"}})
	tp.post(t, "code", url.Values{"email": {"Anna@Example.test"}})
	tp.post(t, "verify", url.Values{"code": {"654321"}})
	tp.post(t, "code", url.Values{"email": {"ben@example.test"}})
	tp.post(t, "verify", url.Values{"code": {"654321"}})
	tries := tp.region.tries
	if len(tries) != 3 || tries[0].Nonce != first || tries[1].Nonce != first || tries[2].Nonce != "" || tries[2].Email != "ben@example.test" {
		t.Fatalf("tries %+v", tries)
	}
	if page := tp.get(t); strings.Contains(page, first) {
		t.Error("the page shows a nonce")
	}
	tp.logsHoldNone(t, first, "654321", "anna@example.test", "ben@example.test")
}

// The answer of an older request that comes back after a newer one keeps none of its nonce: the
// open code is the one of the newer request.
func TestLateAnswerKeepsTheNewerNonce(t *testing.T) {
	tp := startPage(t)
	tp.region.firstAsked, tp.region.firstAnswers = make(chan struct{}), make(chan struct{})
	late := make(chan struct{})
	go func() {
		defer close(late)
		tp.post(t, "code", url.Values{"email": {"anna@example.test"}})
	}()
	<-tp.region.firstAsked
	tp.post(t, "code", url.Values{"email": {"anna@example.test"}})
	close(tp.region.firstAnswers)
	<-late
	tp.post(t, "verify", url.Values{"code": {"654321"}})
	if tries := tp.region.tries; len(tries) != 1 || tries[0].Nonce != fmt.Sprintf("%043d", 2) {
		t.Fatalf("tries %+v", tries)
	}
}

// A sign-in spends the code, so a later request that answers no nonce sends none.
func TestSignInSpendsTheNonce(t *testing.T) {
	tp := startPage(t)
	tp.region.noNonceFrom = 2
	tp.region.enrollErr = []error{&region.Refusal{Status: 401, Code: "unauthenticated"}}
	tp.signInWithCode(t)
	tp.post(t, "enroll", url.Values{"name": {"Anna's MacBook"}})
	tp.post(t, "code", url.Values{"email": {"anna@example.test"}})
	tp.post(t, "verify", url.Values{"code": {"654321"}})
	tries := tp.region.tries
	if len(tries) != 2 || tries[0].Nonce != fmt.Sprintf("%043d", 1) || tries[1].Nonce != "" {
		t.Fatalf("tries %+v", tries)
	}
}

// The first enrollment never sends a move, whatever the form says.
func TestMoveOnlyAfterTheConfirmation(t *testing.T) {
	tp := startPage(t)
	tp.signInWithCode(t)
	tp.post(t, "enroll", url.Values{"name": {"Anna's MacBook"}, "move": {"true"}})
	if len(tp.region.enrolls) != 1 || tp.region.enrolls[0].Move {
		t.Errorf("enrollments %+v", tp.region.enrolls)
	}
}

func TestBadInputIsRefused(t *testing.T) {
	tp := startPage(t)
	tp.post(t, "code", url.Values{"email": {"not an email"}})
	if page := tp.get(t); !strings.Contains(page, "Check what you typed") {
		t.Errorf("a bad email: %s", page)
	}
	tp.post(t, "enroll", url.Values{"name": {"Anna's MacBook"}})
	if len(tp.region.enrolls) != 0 {
		t.Error("an enrollment went out with no sign-in")
	}
	tp.signInWithCode(t)
	for _, name := range []string{"", strings.Repeat("a", 65), "<script>", "name/with/slash"} {
		tp.post(t, "enroll", url.Values{"name": {name}})
	}
	if len(tp.region.enrolls) != 0 {
		t.Errorf("bad names enrolled: %+v", tp.region.enrolls)
	}
	tp.post(t, "verify", url.Values{"code": {"12345"}})
	if resp, _ := tp.post(t, "unknown", url.Values{}); resp.StatusCode != http.StatusNotFound {
		t.Errorf("an unknown action answered %d", resp.StatusCode)
	}
}

// The SSO code is taken only with the state of this page, once, and goes to the region with the
// verifier whose S256 challenge started the flow.
func TestSSOCallback(t *testing.T) {
	tp := startPage(t)
	tp.get(t)
	resp, _ := tp.post(t, "sso", url.Values{"provider": {"google"}, "email": {"anna@example.test"}})
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "https://accounts.example.test/auth" {
		t.Fatalf("sso answered %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	start := tp.region.sso[0]
	if start.Provider != "google" || start.Email != "anna@example.test" || start.Port != tp.port() || len(start.State) != 43 {
		t.Fatalf("sso start %+v", start)
	}
	if resp, _ := tp.do(t, request{method: http.MethodGet, path: "/callback?code=c&state=" + strings.Repeat("x", 43)}); resp.StatusCode != http.StatusNotFound {
		t.Errorf("a callback with another state answered %d", resp.StatusCode)
	}
	if resp, _ := tp.do(t, request{method: http.MethodGet, path: "/callback?code=c&state=" + start.State}); resp.StatusCode != http.StatusSeeOther {
		t.Errorf("the callback answered %d", resp.StatusCode)
	}
	if resp, _ := tp.do(t, request{method: http.MethodGet, path: "/callback?code=c&state=" + start.State}); resp.StatusCode != http.StatusNotFound {
		t.Errorf("a second callback answered %d", resp.StatusCode)
	}
	if len(tp.region.trades) != 1 {
		t.Fatalf("trades %+v", tp.region.trades)
	}
	trade := tp.region.trades[0]
	challenge := sha256.Sum256([]byte(trade.CodeVerifier))
	if trade.Code != "c" || trade.Port != tp.port() || base64.RawURLEncoding.EncodeToString(challenge[:]) != start.CodeChallenge {
		t.Errorf("trade %+v does not match the challenge", trade)
	}
	if page := tp.get(t); !strings.Contains(page, "Name this device") {
		t.Errorf("after the callback: %s", page)
	}
}

func TestSSOOfAnUnknownProviderIsRefused(t *testing.T) {
	tp := startPage(t)
	tp.get(t)
	if resp, _ := tp.post(t, "sso", url.Values{"provider": {"github"}}); resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != tp.path {
		t.Errorf("sso of an unknown provider answered %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if len(tp.region.sso) != 0 {
		t.Error("an unknown provider reached the region")
	}
}

// A second try with the same account gets the same refusal, so the page says what to do instead.
func TestRefusedAccountIsNamed(t *testing.T) {
	for code, want := range map[string]string{
		"personal_account":   "A personal account cannot sign in here. Use your work account.",
		"email_not_verified": "has not verified the email of this account",
		"no_invitation":      "This account has no invitation to TrustOrbit.",
		"binding_refused":    "This account cannot sign in here. Use your work account, or another way to sign in.",
	} {
		t.Run(code, func(t *testing.T) {
			tp := startPage(t)
			tp.get(t)
			tp.post(t, "sso", url.Values{"provider": {"microsoft"}})
			tp.do(t, request{method: http.MethodGet, path: "/callback?error=" + code + "&state=" + tp.region.sso[0].State})
			if page := tp.get(t); !strings.Contains(page, want) || !strings.Contains(page, "Email me a code") {
				t.Errorf("page lacks %q: %s", want, page)
			}
		})
	}
}

// The region gives a session to a member of a read-only organization, and denies the enrollment.
func TestReadOnlyOrganizationIsNamed(t *testing.T) {
	tp := startPage(t)
	tp.region.enrollErr = []error{&region.Refusal{Status: 403, Code: "denied"}}
	tp.signInWithCode(t)
	tp.post(t, "enroll", url.Values{"name": {"Anna's MacBook"}})
	if page := tp.get(t); !strings.Contains(page, "Your organization is read-only in TrustOrbit") {
		t.Errorf("page: %s", page)
	}
	if len(tp.service.stored) != 0 {
		t.Error("a token was stored after a denied enrollment")
	}
}

func TestCallbackErrorIsShown(t *testing.T) {
	tp := startPage(t)
	tp.get(t)
	tp.post(t, "sso", url.Values{"provider": {"microsoft"}})
	state := tp.region.sso[0].State
	tp.do(t, request{method: http.MethodGet, path: "/callback?error=provider_not_allowed&state=" + state})
	if page := tp.get(t); !strings.Contains(page, "does not allow this way") {
		t.Errorf("page after a refused callback: %s", page)
	}
}

func TestWrongCodeIsNamed(t *testing.T) {
	tp := startPage(t)
	tp.post(t, "code", url.Values{"email": {"anna@example.test"}})
	tp.post(t, "verify", url.Values{"code": {"654321"}})
	if page := tp.get(t); !strings.Contains(page, "That code is wrong or has expired.") || !strings.Contains(page, "Code from the email") {
		t.Errorf("page after a wrong code: %s", page)
	}
}

// The region refuses the right code too during the wait that a wrong code starts, so the page asks
// for the same code again, and that code then signs the person in.
func TestCodeDuringAWaitAsksToWait(t *testing.T) {
	tp := startPage(t)
	tp.post(t, "code", url.Values{"email": {"anna@example.test"}})
	tp.region.verifyErr = &region.Refusal{Status: 429, Code: "code_blocked", RetryAfter: 2 * time.Second}
	tp.post(t, "verify", url.Values{"code": {"123456"}})
	if page := tp.get(t); !strings.Contains(page, "Wait a moment, then try the same code again.") || !strings.Contains(page, "Code from the email") {
		t.Errorf("page during the wait: %s", page)
	}
	tp.region.verifyErr = nil
	tp.post(t, "verify", url.Values{"code": {"123456"}})
	if page := tp.get(t); !strings.Contains(page, "Name this device") {
		t.Errorf("page after the wait: %s", page)
	}
}

func TestRateLimitAsksToWait(t *testing.T) {
	tp := startPage(t)
	tp.post(t, "code", url.Values{"email": {"anna@example.test"}})
	tp.region.verifyErr = &region.Refusal{Status: 429, Code: "rate_limited", RetryAfter: 5 * time.Minute}
	tp.post(t, "verify", url.Values{"code": {"123456"}})
	if page := tp.get(t); !strings.Contains(page, "Wait a few minutes and try again.") {
		t.Errorf("page over the rate limit: %s", page)
	}
}

// The person typed no code in a single sign-on, so the page blames none.
func TestRefusedSSOCodeBlamesNoTypedCode(t *testing.T) {
	tp := startPage(t)
	tp.get(t)
	tp.post(t, "sso", url.Values{"provider": {"google"}})
	tp.region.tradeErr = &region.Refusal{Status: 401, Code: "code_refused"}
	tp.do(t, request{method: http.MethodGet, path: "/callback?code=c&state=" + tp.region.sso[0].State})
	if page := tp.get(t); !strings.Contains(page, "The sign-in failed. Try again.") || strings.Contains(page, "That code") {
		t.Errorf("page after a refused SSO code: %s", page)
	}
}

func TestEndedSessionGoesBackToSignIn(t *testing.T) {
	tp := startPage(t)
	tp.region.enrollErr = []error{&region.Refusal{Status: 401, Code: "unauthenticated"}}
	tp.signInWithCode(t)
	tp.post(t, "enroll", url.Values{"name": {"Anna's MacBook"}})
	if page := tp.get(t); !strings.Contains(page, "The sign-in ended") || !strings.Contains(page, "Email me a code") {
		t.Errorf("page: %s", page)
	}
}

func TestUnreachableServiceStoresNothing(t *testing.T) {
	tp := startPage(t)
	tp.signInWithCode(t)
	tp.region.enrollErr = []error{errors.New("network")}
	tp.post(t, "enroll", url.Values{"name": {"Anna's MacBook"}})
	if page := tp.get(t); !strings.Contains(page, "Cannot reach TrustOrbit") {
		t.Errorf("page: %s", page)
	}
	if len(tp.service.stored) != 0 {
		t.Error("a token was stored after a failed enrollment")
	}
}

func TestValidName(t *testing.T) {
	for name, want := range map[string]bool{
		"Anna's MacBook Pro (2024)": true,
		"Ünal-PC.local":             true,
		"":                          false,
		strings.Repeat("é", 64):     true,
		strings.Repeat("é", 65):     false,
		"a_b":                       false,
	} {
		if ValidName(name) != want {
			t.Errorf("%q: %v", name, !want)
		}
	}
}

// A service that answers and refuses the token reads as a refusal, not as a service that is down.
func TestServiceRefusalIsNamed(t *testing.T) {
	for _, c := range []struct {
		err  error
		want string
	}{
		{&channel.Refusal{Code: channel.ErrorFailed}, "refused the sign-in"},
		{errors.New("dial unix: no such file"), "does not answer"},
	} {
		tp := startPage(t)
		tp.service.storeErr = c.err
		tp.signInWithCode(t)
		tp.post(t, "enroll", url.Values{"name": {"Anna's MacBook"}})
		if page := tp.get(t); !strings.Contains(page, c.want) {
			t.Errorf("%v: page lacks %q", c.err, c.want)
		}
	}
}
