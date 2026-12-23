// Package signin is the local page of the user part: the sign-in of the person, the name of the
// device, a move, and the hand-over of the device token to the service. The page talks only to the
// user part, and the user part makes each call to the region.
package signin

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log/slog"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/kloudmate/trustorbit-device-agent/internal/channel"
	"github.com/kloudmate/trustorbit-device-agent/internal/region"
	"github.com/kloudmate/trustorbit-device-agent/internal/report"
)

const (
	// Lifetime bounds the page: long enough for an emailed code, short enough to bound a stray tab.
	Lifetime = 15 * time.Minute
	// secretBytes is the size of the one-time path, of the PKCE verifier and of the state.
	secretBytes    = 32
	maxFormBytes   = 8 << 10
	maxEmailLength = 254
	// MaxNameLength bounds the name of a device.
	MaxNameLength = 64
	callTimeout   = 40 * time.Second
	callbackPath  = "/callback"
	shutdownWait  = 5 * time.Second
)

// Region holds the calls of the user part to its region.
type Region interface {
	Providers(ctx context.Context, r region.Region) ([]string, error)
	StartSSO(ctx context.Context, in region.SSOStart) (string, error)
	TradeCode(ctx context.Context, in region.CodeTrade) (region.SignIn, error)
	RequestCode(ctx context.Context, r region.Region, email string) (string, error)
	VerifyCode(ctx context.Context, in region.CodeTry) (region.SignIn, error)
	Enroll(ctx context.Context, in region.EnrollInput) (region.Enrollment, error)
}

// Service holds the requests of the user part to the service over the local channel.
type Service interface {
	Status() (channel.Status, error)
	Sign(channel.SignRequest) (string, error)
	StoreToken(channel.TokenRequest) error
}

type Input struct {
	Region  region.Region
	Calls   Region
	Service Service
	// OS is the system of the device, which the enrollment names.
	OS     report.OS
	Random io.Reader
	Now    func() time.Time
	Logger *slog.Logger
}

type step string

const (
	stepSignIn step = "signIn"
	stepCode   step = "code"
	stepDevice step = "device"
	stepMove   step = "move"
	stepEnd    step = "end"
)

// Page is one local sign-in page. It serves one sign-in, then refuses each request.
type Page struct {
	in       Input
	listener net.Listener
	host     string
	path     string
	started  time.Time
	touched  chan struct{}
	touch    sync.Once
	done     chan struct{}
	end      sync.Once

	mu        sync.Mutex
	step      step
	message   string
	providers []string
	email     string
	// nonce is the nonce of the open code request. It lives only in memory, with the page.
	nonce string
	// codeRequests counts the code requests sent, and codeAnswered is the newest one whose answer
	// is kept, so that an older answer that comes back late never replaces the nonce of a newer one.
	codeRequests int
	codeAnswered int
	name         string
	flow         *ssoFlow
	session      *region.SignIn
}

// ssoFlow binds the code of the region to this page: the state comes back with the code, and the
// verifier goes only to the region.
type ssoFlow struct {
	state    string
	verifier string
}

// Start listens on a port of the loopback address that the system picks.
func Start(in Input) (*Page, error) {
	secret, err := randomText(in.Random)
	if err != nil {
		return nil, err
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	return &Page{
		in:       in,
		listener: listener,
		host:     listener.Addr().String(),
		path:     "/" + secret + "/",
		started:  in.Now(),
		touched:  make(chan struct{}),
		done:     make(chan struct{}),
		step:     stepSignIn,
	}, nil
}

// URL is the address of the page, which only the user part opens.
func (p *Page) URL() string {
	return "http://" + p.host + p.path
}

// Touched closes at the first request that reaches the page. No request means that something on
// the device blocks the loopback listener.
func (p *Page) Touched() <-chan struct{} { return p.touched }

// Done closes when the sign-in ends with the token in the service.
func (p *Page) Done() <-chan struct{} { return p.done }

// Serve serves the page until the context ends or the lifetime passes. After the sign-in ends it
// serves only the stylesheet, which the end page loads after its own answer.
func (p *Page) Serve(ctx context.Context) error {
	server := &http.Server{
		Handler:           p,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      2 * callTimeout,
		MaxHeaderBytes:    16 << 10,
	}
	expired := time.NewTimer(Lifetime - p.in.Now().Sub(p.started))
	defer expired.Stop()
	go func() {
		select {
		case <-ctx.Done():
		case <-expired.C:
		}
		// Shutdown lets the answer of the last step finish, within its bound.
		stop, cancel := context.WithTimeout(context.Background(), shutdownWait)
		defer cancel()
		if err := server.Shutdown(stop); err != nil {
			p.in.Logger.Warn("sign-in page not closed in time", "cause", "shutdown")
		}
	}()
	if err := server.Serve(p.listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func (p *Page) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.touch.Do(func() { close(p.touched) })
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	// The one-time path never goes to the provider in a Referer. A policy of no-referrer would make
	// the browser send Origin null on the form posts, which the page refuses.
	h.Set("Referrer-Policy", "same-origin")
	stylesheet := r.Method == http.MethodGet && r.URL.Path == p.path+"style.css"
	switch {
	case r.Host != p.host:
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	case p.expired() || (p.ended() && !stylesheet):
		http.Error(w, "This sign-in page has ended.", http.StatusGone)
		return
	case r.Method == http.MethodPost && r.Header.Get("Origin") == "http://"+p.host && r.Header.Get("Sec-Fetch-Site") == "":
		// Safari before 16.4 sends no Sec-Fetch-Site. The page names the block rather than a bare refusal.
		http.Error(w, texts["error.browser"], http.StatusForbidden)
		return
	case r.Method == http.MethodPost && (r.Header.Get("Origin") != "http://"+p.host || r.Header.Get("Sec-Fetch-Site") != "same-origin"):
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == p.path:
		p.render(r.Context(), w)
	case stylesheet:
		h.Set("Content-Type", "text/css; charset=utf-8")
		_, _ = w.Write(style)
	case r.Method == http.MethodGet && r.URL.Path == callbackPath:
		p.callback(w, r)
	case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, p.path):
		r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
		if err := r.ParseForm(); err != nil {
			http.Error(w, "Bad request", http.StatusBadRequest)
			return
		}
		p.act(w, r, strings.TrimPrefix(r.URL.Path, p.path))
	default:
		http.NotFound(w, r)
	}
}

func (p *Page) ended() bool {
	select {
	case <-p.done:
		return true
	default:
		return false
	}
}

func (p *Page) expired() bool {
	return p.in.Now().Sub(p.started) >= Lifetime
}

func (p *Page) act(w http.ResponseWriter, r *http.Request, action string) {
	ctx, cancel := context.WithTimeout(r.Context(), callTimeout)
	defer cancel()
	switch action {
	case "sso":
		if address, ok := p.startSSO(ctx, r.PostForm.Get("provider"), r.PostForm.Get("email")); ok {
			http.Redirect(w, r, address, http.StatusSeeOther)
			return
		}
	case "code":
		p.requestCode(ctx, r.PostForm.Get("email"))
	case "verify":
		p.verifyCode(ctx, r.PostForm.Get("code"))
	case "restart":
		p.mu.Lock()
		p.step, p.message, p.flow, p.session = stepSignIn, "", nil, nil
		p.mu.Unlock()
	case "enroll":
		if p.enroll(ctx, r.PostForm.Get("name"), r.PostForm.Get("move") == "true") {
			p.render(ctx, w)
			p.end.Do(func() { close(p.done) })
			return
		}
	default:
		http.NotFound(w, r)
		return
	}
	http.Redirect(w, r, p.path, http.StatusSeeOther)
}

var emailPattern = regexp.MustCompile(`^[^\s@]+@[^\s@]+\.[^\s@]+$`)

func validEmail(email string) bool {
	return len(email) <= maxEmailLength && emailPattern.MatchString(email)
}

func (p *Page) startSSO(ctx context.Context, provider, email string) (string, bool) {
	email = strings.TrimSpace(email)
	p.mu.Lock()
	known := p.step == stepSignIn && contains(p.providers, provider)
	p.mu.Unlock()
	if !known || (email != "" && !validEmail(email)) {
		p.fail("error.invalid_input")
		return "", false
	}
	state, err := randomText(p.in.Random)
	if err != nil {
		p.fail("error.failed")
		return "", false
	}
	verifier, err := randomText(p.in.Random)
	if err != nil {
		p.fail("error.failed")
		return "", false
	}
	challenge := sha256.Sum256([]byte(verifier))
	address, err := p.in.Calls.StartSSO(ctx, region.SSOStart{
		Region:        p.in.Region,
		Provider:      provider,
		Email:         email,
		Port:          p.port(),
		State:         state,
		CodeChallenge: base64.RawURLEncoding.EncodeToString(challenge[:]),
	})
	if err != nil {
		p.refused(err)
		return "", false
	}
	p.mu.Lock()
	p.flow, p.message = &ssoFlow{state: state, verifier: verifier}, ""
	p.mu.Unlock()
	return address, true
}

// callback takes the code of the region, only for the state of the flow of this page. The code is
// traded at most once: a second callback finds no flow.
func (p *Page) callback(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	p.mu.Lock()
	flow := p.flow
	matched := flow != nil && subtle.ConstantTimeCompare([]byte(query.Get("state")), []byte(flow.state)) == 1
	if matched {
		p.flow = nil
	}
	p.mu.Unlock()
	if !matched {
		http.NotFound(w, r)
		return
	}
	if code := query.Get("error"); code != "" {
		p.fail(errorText(code))
		http.Redirect(w, r, p.path, http.StatusSeeOther)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), callTimeout)
	defer cancel()
	in, err := p.in.Calls.TradeCode(ctx, region.CodeTrade{Region: p.in.Region, Code: query.Get("code"), CodeVerifier: flow.verifier, Port: p.port()})
	if err != nil {
		p.refused(err)
		// The region gives code_refused here too, but the person typed no code on this path.
		if region.RefusalCode(err) == "code_refused" {
			p.fail("error.failed")
		}
	} else {
		p.signedIn(in)
	}
	http.Redirect(w, r, p.path, http.StatusSeeOther)
}

func (p *Page) requestCode(ctx context.Context, email string) {
	email = strings.TrimSpace(email)
	if !validEmail(email) {
		p.fail("error.invalid_input")
		return
	}
	p.mu.Lock()
	p.codeRequests++
	request := p.codeRequests
	p.mu.Unlock()
	nonce, err := p.in.Calls.RequestCode(ctx, p.in.Region, email)
	if err != nil {
		p.refused(err)
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if request < p.codeAnswered {
		return
	}
	// A throttled request, or one past the nonces of the email, answers none, while the nonce of an
	// earlier request of the same email still holds for the open code. An email that differs only
	// in case is the same address.
	if nonce == "" && strings.EqualFold(email, p.email) {
		nonce = p.nonce
	}
	p.codeAnswered = request
	p.step, p.email, p.nonce, p.message = stepCode, email, nonce, ""
}

var codePattern = regexp.MustCompile(`^[0-9]{6}$`)

func (p *Page) verifyCode(ctx context.Context, code string) {
	code = strings.TrimSpace(code)
	p.mu.Lock()
	email, nonce, ready := p.email, p.nonce, p.step == stepCode
	p.mu.Unlock()
	if !ready || !codePattern.MatchString(code) {
		p.fail("error.invalid_input")
		return
	}
	in, err := p.in.Calls.VerifyCode(ctx, region.CodeTry{Region: p.in.Region, Email: email, Code: code, Nonce: nonce})
	if err != nil {
		p.refused(err)
		return
	}
	p.signedIn(in)
}

func (p *Page) signedIn(in region.SignIn) {
	p.mu.Lock()
	defer p.mu.Unlock()
	// The code of the nonce is spent once a sign-in succeeds.
	p.session, p.step, p.message, p.nonce = &in, stepDevice, "", ""
}

var namePattern = regexp.MustCompile(`^[\p{L}\p{N} '.()-]+$`)

// ValidName tells whether a device name meets the rule of the region.
func ValidName(name string) bool {
	n := len([]rune(name))
	return n >= 1 && n <= MaxNameLength && namePattern.MatchString(name)
}

// enroll signs the enrollment text with the device key in the service, enrolls the device, and
// hands the device token to the service. Only the move step sends a move.
func (p *Page) enroll(ctx context.Context, name string, move bool) bool {
	name = strings.TrimSpace(name)
	p.mu.Lock()
	session, current := p.session, p.step
	if current == stepMove {
		name = p.name
	}
	p.mu.Unlock()
	if session == nil || (current != stepDevice && current != stepMove) || !ValidName(name) {
		p.fail("error.invalid_input")
		return false
	}
	move = move && current == stepMove
	status, err := p.in.Service.Status()
	if err != nil {
		p.serviceFailed(err)
		return false
	}
	hash := sha256.Sum256([]byte(session.SessionToken))
	proof, err := p.in.Service.Sign(channel.SignRequest{OrganizationID: session.Organization.ID, SessionHash: hex.EncodeToString(hash[:])})
	if err != nil {
		p.serviceFailed(err)
		return false
	}
	enrolled, err := p.in.Calls.Enroll(ctx, region.EnrollInput{
		Region:              p.in.Region,
		SessionToken:        session.SessionToken,
		Organization:        session.Organization.ID,
		HardwareFingerprint: status.HardwareFingerprint,
		PublicKey:           status.PublicKey,
		Proof:               proof,
		Name:                name,
		OS:                  p.in.OS,
		AgentVersion:        report.AgentVersion,
		Move:                move,
	})
	switch code := region.RefusalCode(err); {
	case err == nil:
	case code == "move_needs_confirmation":
		p.mu.Lock()
		p.step, p.name, p.message = stepMove, name, ""
		p.mu.Unlock()
		return false
	case code == "unauthenticated":
		p.mu.Lock()
		p.step, p.session = stepSignIn, nil
		p.mu.Unlock()
		p.fail("error.unauthenticated")
		return false
	default:
		p.refused(err)
		return false
	}
	err = p.in.Service.StoreToken(channel.TokenRequest{
		DeviceToken:      enrolled.DeviceToken,
		OrganizationID:   enrolled.OrganizationID,
		OrganizationName: session.Organization.Name,
		DeviceID:         enrolled.DeviceID,
		DeviceName:       name,
		IntervalHours:    enrolled.IntervalHours,
		LatestVersion:    enrolled.LatestVersion,
	})
	if err != nil {
		p.serviceFailed(err)
		return false
	}
	p.mu.Lock()
	p.step, p.session, p.message = stepEnd, nil, ""
	p.mu.Unlock()
	p.in.Logger.Info("device signed in", "move", move)
	return true
}

// serviceFailed tells a service that answered and refused from one that did not answer.
func (p *Page) serviceFailed(err error) {
	var refusal *channel.Refusal
	if errors.As(err, &refusal) {
		p.in.Logger.Warn("service refused a sign-in request", "code", refusal.Code)
		p.fail("error.serviceRefused")
		return
	}
	p.in.Logger.Warn("service did not answer", "cause", "channel")
	p.fail("error.service")
}

func (p *Page) fail(text string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.message = text
}

// refused shows the refusal of the region in plain words. A log line names only its code.
func (p *Page) refused(err error) {
	code := region.RefusalCode(err)
	if code == "" {
		p.in.Logger.Warn("sign-in call failed", "cause", "network")
		p.fail("error.unreachable")
		return
	}
	p.in.Logger.Warn("sign-in call refused", "code", code)
	p.fail(errorText(code))
}

func errorText(code string) string {
	key := "error." + code
	if _, ok := texts[key]; ok {
		return key
	}
	return "error.failed"
}

func (p *Page) port() int {
	return p.listener.Addr().(*net.TCPAddr).Port
}

func randomText(random io.Reader) (string, error) {
	b := make([]byte, secretBytes)
	if _, err := io.ReadFull(random, b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

//go:embed text/en.json
var textJSON []byte

//go:embed page.html
var pageHTML string

//go:embed style.css
var style []byte

// texts holds the words of the page. The product has one language at launch.
var texts = func() map[string]string {
	var t map[string]string
	if err := json.Unmarshal(textJSON, &t); err != nil {
		panic(fmt.Sprintf("texts of the sign-in page: %v", err))
	}
	return t
}()

var pageTemplate = template.Must(template.New("page").Funcs(template.FuncMap{
	"t": func(key string, args ...string) string {
		text := texts[key]
		for i := 0; i+1 < len(args); i += 2 {
			text = strings.ReplaceAll(text, "{"+args[i]+"}", args[i+1])
		}
		return text
	},
}).Parse(pageHTML))

type view struct {
	Step         step
	Path         string
	Message      string
	Providers    []string
	Email        string
	Name         string
	Organization string
	Person       string
	PersonEmail  string
}

func (p *Page) render(ctx context.Context, w http.ResponseWriter) {
	p.mu.Lock()
	needProviders := p.step == stepSignIn && p.providers == nil
	p.mu.Unlock()
	if needProviders {
		callCtx, cancel := context.WithTimeout(ctx, callTimeout)
		providers, err := p.in.Calls.Providers(callCtx, p.in.Region)
		cancel()
		if err != nil {
			p.refused(err)
		}
		p.mu.Lock()
		if err == nil {
			p.providers = providers
		}
		p.mu.Unlock()
	}
	p.mu.Lock()
	v := view{Step: p.step, Path: p.path, Message: p.message, Email: p.email, Name: p.name}
	for _, provider := range p.providers {
		if _, ok := texts["provider."+provider]; ok {
			v.Providers = append(v.Providers, provider)
		}
	}
	if s := p.session; s != nil {
		v.Organization, v.Person, v.PersonEmail = s.Organization.Name, s.Person.Name, s.Person.Email
	}
	p.mu.Unlock()
	if v.Step == stepDevice && v.Name == "" {
		if status, err := p.in.Service.Status(); err == nil {
			v.Name = status.DefaultName
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := pageTemplate.Execute(w, v); err != nil {
		p.in.Logger.Error("sign-in page not shown", "cause", "template")
	}
}
