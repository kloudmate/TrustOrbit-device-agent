package channel

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kloudmate/trustorbit-device-agent/internal/read"
)

func TestAdmitMac(t *testing.T) {
	r := Rules{UserPartPath: "/Applications/TrustOrbit Agent.app/Contents/MacOS/TrustOrbit Agent"}
	good := Peer{Account: "501", ConsoleAccount: "501", Path: r.UserPartPath}
	with := func(change func(*Peer)) Peer { p := good; change(&p); return p }
	cases := map[string]struct {
		peer Peer
		want bool
	}{
		"user part of the console user":       {good, true},
		"bad signature":                       {with(func(p *Peer) { p.SignatureErr = errors.New("OSStatus -67050") }), false},
		"no hardened runtime":                 {with(func(p *Peer) { p.SignatureErr = errors.New("no hardened runtime") }), false},
		"another executable":                  {with(func(p *Peer) { p.Path = "/usr/bin/nc" }), false},
		"a genuine copy at another path":      {with(func(p *Peer) { p.Path = "/Users/a/agent" }), false},
		"unreadable image path":               {with(func(p *Peer) { p.Path = "" }), false},
		"background user of fast switching":   {with(func(p *Peer) { p.Account = "502" }), false},
		"ssh session while nobody at console": {with(func(p *Peer) { p.ConsoleAccount = "" }), false},
		"root while nobody at console":        {with(func(p *Peer) { p.Account, p.ConsoleAccount = "0", "" }), false},
		"no account while nobody at console":  {with(func(p *Peer) { p.Account, p.ConsoleAccount = "", "" }), false},
	}
	for name, c := range cases {
		if got := Admit(c.peer, r) == nil; got != c.want {
			t.Errorf("%s: admitted %v, want %v", name, got, c.want)
		}
	}
	if Admit(good, Rules{}) == nil {
		t.Error("an empty rule admitted a peer")
	}
}

func TestAdmitWindows(t *testing.T) {
	r := Rules{UserPartPath: `C:\Program Files\TrustOrbit\agent.exe`}
	const anna, ben = "S-1-5-21-1-2-3-1001", "S-1-5-21-1-2-3-1002"
	good := Peer{Account: anna, ConsoleAccount: anna, Path: r.UserPartPath, Session: 1, ConsoleSession: 1}
	with := func(change func(*Peer)) Peer { p := good; change(&p); return p }
	cases := map[string]struct {
		peer Peer
		want bool
	}{
		"user part of the console user":                {good, true},
		"unsigned or another signer":                   {with(func(p *Peer) { p.SignatureErr = errors.New("TRUST_E_NOSIGNATURE") }), false},
		"powershell on the pipe":                       {with(func(p *Peer) { p.Path = `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` }), false},
		"image path that cannot be read":               {with(func(p *Peer) { p.Path = "" }), false},
		"background session of fast user switching":    {with(func(p *Peer) { p.Account, p.Session = ben, 2 }), false},
		"same person in a remote desktop session":      {with(func(p *Peer) { p.Session = 3 }), false},
		"runas another account in the console session": {with(func(p *Peer) { p.Account = ben }), false},
		"sign-in screen, nobody at the console":        {with(func(p *Peer) { p.ConsoleAccount = "" }), false},
	}
	for name, c := range cases {
		if got := Admit(c.peer, r) == nil; got != c.want {
			t.Errorf("%s: admitted %v, want %v", name, got, c.want)
		}
	}
}

const secretToken = "us.SECRETSECRETSECRETSECRETSECRETSECRETSECRE"

type fakeConn struct {
	net.Conn
	peer   Peer
	closed chan struct{}
	once   sync.Once
}

func (c *fakeConn) Peer() (Peer, error) { return c.peer, nil }

func (c *fakeConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

// clientConn is the client end of a fake connection. serverClosed ends when the server closes its
// end, which comes after the drain and just before the connection frees its slot of MaxConnections.
type clientConn struct {
	net.Conn
	serverClosed <-chan struct{}
}

type fakeListener struct {
	conns  chan Conn
	closed chan struct{}
	once   sync.Once
}

func newFakeListener() *fakeListener {
	return &fakeListener{conns: make(chan Conn), closed: make(chan struct{})}
}

func (l *fakeListener) Accept() (Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *fakeListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

// dial gives the client end of a new connection with the peer facts that the server reads.
func (l *fakeListener) dial(peer Peer) *clientConn {
	server, client := net.Pipe()
	closed := make(chan struct{})
	l.conns <- &fakeConn{Conn: server, peer: peer, closed: closed}
	return &clientConn{Conn: client, serverClosed: closed}
}

type fakeHandler struct {
	mu     sync.Mutex
	stored []TokenRequest
	signed []SignRequest
	locks  []keptLock
	// signOuts are the accounts of the peers that asked to sign out.
	signOuts []string
	// checks are the accounts of the peers that asked for a Check now.
	checks []string
	// checkLocks are the session locks that came with each Check now.
	checkLocks []*read.SessionLock
	// refuseCheck makes the handler refuse each Check now.
	refuseCheck bool
	block       chan struct{}
	// statuses are the accounts of the peers that asked for the status.
	statuses []string
}

type keptLock struct {
	account string
	lock    read.SessionLock
}

func (h *fakeHandler) Status(peer Peer) Status {
	if h.block != nil {
		<-h.block
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.statuses = append(h.statuses, peer.Account)
	return Status{State: StateReporting, HardwareFingerprint: strings.Repeat("a", 64), PublicKey: "pk"}
}

func (h *fakeHandler) Sign(req SignRequest) (string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.signed = append(h.signed, req)
	return "signature", nil
}

func (h *fakeHandler) StoreToken(_ Peer, req TokenRequest) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.stored = append(h.stored, req)
	return nil
}

var admitted = Peer{Account: "501", ConsoleAccount: "501", Path: "/user/part"}

func (h *fakeHandler) KeepSessionLock(peer Peer, lock read.SessionLock) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.locks = append(h.locks, keptLock{account: peer.Account, lock: lock})
	return nil
}

func (h *fakeHandler) SignOut(peer Peer) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.signOuts = append(h.signOuts, peer.Account)
	return nil
}

func (h *fakeHandler) CheckNow(peer Peer, lock *read.SessionLock) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.checks = append(h.checks, peer.Account)
	h.checkLocks = append(h.checkLocks, lock)
	if h.refuseCheck {
		return errors.New("refused")
	}
	return nil
}

func startServer(t *testing.T, handler Handler) *fakeListener {
	t.Helper()
	ln := newFakeListener()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Serve(ctx, ServeInput{
			Listener: ln,
			Rules:    Rules{UserPartPath: "/user/part"},
			Handler:  handler,
			Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
		})
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("serve: %v", err)
		}
	})
	return ln
}

// exchange returns once the server has closed its end. Back-to-back exchanges on one server then
// leave at most the previous connection still holding its slot of MaxConnections.
func exchange(t *testing.T, conn *clientConn, line string) (Answer, string) {
	t.Helper()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(conn, line+"\n"); err != nil {
		t.Fatal(err)
	}
	raw, err := ReadLine(bufio.NewReader(conn))
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	select {
	case <-conn.serverClosed:
	case <-time.After(5 * time.Second):
		t.Fatal("the server did not close its end")
	}
	var answer Answer
	if err := json.Unmarshal(raw, &answer); err != nil {
		t.Fatal(err)
	}
	return answer, string(raw)
}

// No channel request returns the token or the private key.
func TestNoRequestReturnsTheTokenOrTheKey(t *testing.T) {
	handler := &fakeHandler{}
	ln := startServer(t, handler)
	token, _ := json.Marshal(Request{Kind: KindToken, Token: &TokenRequest{DeviceToken: secretToken, OrganizationID: "org"}})
	sign, _ := json.Marshal(Request{Kind: KindSign, Sign: &SignRequest{OrganizationID: "org", SessionHash: "h"}})
	for _, line := range []string{string(token), `{"kind":"status"}`, string(sign), `{"kind":"token"}`, `{"kind":"key"}`} {
		answer, raw := exchange(t, ln.dial(admitted), line)
		if strings.Contains(raw, "SECRET") || strings.Contains(raw, "privateKey") || strings.Contains(raw, "deviceToken") {
			t.Errorf("answer to %s holds a secret: %s", line, raw)
		}
		if line == string(token) && !answer.Stored {
			t.Errorf("token request answered %s", raw)
		}
	}
	if len(handler.stored) != 1 || handler.stored[0].DeviceToken != secretToken {
		t.Errorf("stored %v", handler.stored)
	}
}

// The status is for the account that the system names, and a peer that is not at the console gets
// none.
func TestStatusIsForTheAccountOfThePeer(t *testing.T) {
	handler := &fakeHandler{}
	ln := startServer(t, handler)
	second := admitted
	second.Account, second.ConsoleAccount = "502", "502"
	away := admitted
	away.ConsoleAccount = "502"
	for _, peer := range []Peer{admitted, second} {
		if answer, raw := exchange(t, ln.dial(peer), `{"kind":"status"}`); answer.Status == nil {
			t.Errorf("answer to account %s: %s", peer.Account, raw)
		}
	}
	if answer, _ := exchange(t, ln.dial(away), `{"kind":"status"}`); answer.Error != ErrorPeerRejected || answer.Status != nil {
		t.Errorf("answer to a peer that is not at the console: %+v", answer)
	}
	if want := []string{"501", "502"}; !reflect.DeepEqual(handler.statuses, want) {
		t.Errorf("status asked for accounts %v, want %v", handler.statuses, want)
	}
}

func TestRejectedPeerReachesNoHandler(t *testing.T) {
	handler := &fakeHandler{}
	ln := startServer(t, handler)
	other := admitted
	other.Account = "502"
	token, _ := json.Marshal(Request{Kind: KindToken, Token: &TokenRequest{DeviceToken: secretToken}})
	answer, _ := exchange(t, ln.dial(other), string(token))
	if answer.Error != ErrorPeerRejected || answer.Status != nil {
		t.Errorf("answer to a rejected peer: %+v", answer)
	}
	if len(handler.stored) != 0 || len(handler.signed) != 0 {
		t.Error("a rejected peer reached the handler")
	}
}

type lockedLog struct {
	mu   sync.Mutex
	text strings.Builder
}

func (l *lockedLog) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.text.Write(b)
}

func (l *lockedLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.text.String()
}

func (l *lockedLog) count(s string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Count(l.text.String(), s)
}

// A tray of an account that is not at the console asks each minute. Its refusal logs once, at
// information level, and again only for another process or another cause. A refusal of the path
// logs a warning, once.
func TestRejectedPeerThatRetriesLogsOnce(t *testing.T) {
	log := &lockedLog{}
	ln := newFakeListener()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Serve(ctx, ServeInput{
			Listener: ln,
			Rules:    Rules{UserPartPath: "/user/part"},
			Handler:  &fakeHandler{},
			Logger:   slog.New(slog.NewTextHandler(log, nil)),
		})
	}()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("serve: %v", err)
		}
	}()
	other := admitted
	other.Account, other.Process = "502", 7
	rejectedLines := func() int { return log.count(`level=INFO msg="channel peer rejected"`) }
	for range 3 {
		if answer, _ := exchange(t, ln.dial(other), `{"kind":"status"}`); answer.Error != ErrorPeerRejected {
			t.Fatalf("answer to a rejected peer: %+v", answer)
		}
	}
	if got := rejectedLines(); got != 1 {
		t.Fatalf("three refusals of one tray logged %d lines:\n%s", got, log)
	}
	restarted := other
	restarted.Process = 8
	exchange(t, ln.dial(restarted), `{"kind":"status"}`)
	if got := rejectedLines(); got != 2 {
		t.Errorf("a new tray process logged %d lines in all, want 2", got)
	}
	moved := other
	moved.Path = "/elsewhere"
	exchange(t, ln.dial(moved), `{"kind":"status"}`)
	exchange(t, ln.dial(moved), `{"kind":"status"}`)
	warnings := func() int { return log.count(`level=WARN msg="channel peer rejected"`) }
	if got := warnings(); got != 1 {
		t.Errorf("a refusal of the path logged %d warnings, want 1", got)
	}
	admittedLater := other
	admittedLater.ConsoleAccount = other.Account
	exchange(t, ln.dial(admittedLater), `{"kind":"status"}`)
	exchange(t, ln.dial(moved), `{"kind":"status"}`)
	if got := warnings(); got != 2 {
		t.Errorf("a refusal after an admit logged %d warnings in all, want 2", got)
	}
	if got := rejectedLines(); got != 2 {
		t.Errorf("the console refusals logged %d information lines, want 2", got)
	}
	if got := log.count("level="); got != 4 {
		t.Errorf("the refusals logged %d lines, want 4:\n%s", got, log)
	}
}

func TestBadRequests(t *testing.T) {
	ln := startServer(t, &fakeHandler{})
	for _, line := range []string{
		`{"kind":"status","extra":1}`,
		`{"kind":"sign"}`,
		`{"kind":"status","token":{"deviceToken":"x"}}`,
		`{"kind":"sessionLock"}`,
		`{"kind":"sessionLock","sessionLock":{"idleSeconds":60},"sign":{"organizationId":"o","sessionHash":"h"}}`,
		`{"kind":"token","sessionLock":{"idleSeconds":60}}`,
		`{"kind":"sessionLock","sessionLock":{"idleSeconds":60,"screen":1}}`,
		`{"kind":"status"} {"kind":"status"}`,
		`not json`,
		`{"kind":"status","pad":"` + strings.Repeat("x", MaxLine) + `"}`,
	} {
		if answer, _ := exchange(t, ln.dial(admitted), line); answer.Error != ErrorBadRequest {
			t.Errorf("%.40s: answer %+v", line, answer)
		}
	}
}

// A 9th connection is closed at once, while 8 stay open.
func TestNinthConnectionIsClosed(t *testing.T) {
	handler := &fakeHandler{block: make(chan struct{})}
	ln := startServer(t, handler)
	var open []net.Conn
	for range MaxConnections {
		conn := ln.dial(admitted)
		if _, err := io.WriteString(conn, `{"kind":"status"}`+"\n"); err != nil {
			t.Fatal(err)
		}
		open = append(open, conn)
	}
	ninth := ln.dial(admitted)
	if err := ninth.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := ninth.Read(make([]byte, 1)); !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrClosedPipe) {
		t.Errorf("9th connection read %v, want closed", err)
	}
	close(handler.block)
	for _, conn := range open {
		answer, _ := readAnswer(t, conn)
		if answer.Status == nil {
			t.Errorf("an open connection got %+v", answer)
		}
	}
}

func readAnswer(t *testing.T, conn net.Conn) (Answer, error) {
	t.Helper()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	raw, err := ReadLine(bufio.NewReader(conn))
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	var answer Answer
	return answer, json.Unmarshal(raw, &answer)
}

func TestExchange(t *testing.T) {
	ln := startServer(t, &fakeHandler{})
	conn := ln.dial(admitted)
	defer conn.Close()
	answer, err := Exchange(conn, Request{Kind: KindStatus})
	if err != nil || answer.Status == nil || answer.Status.State != StateReporting {
		t.Errorf("exchange: %+v %v", answer, err)
	}
}

// The session lock reaches the handler with the account of the admitted peer, which the system
// read, never one that the request names.
func TestSessionLockCarriesThePeerAccount(t *testing.T) {
	handler := &fakeHandler{}
	ln := startServer(t, handler)
	answer, raw := exchange(t, ln.dial(admitted), `{"kind":"sessionLock","sessionLock":{"askForPassword":true,"delaySeconds":300,"idleSeconds":null}}`)
	if !answer.Kept || answer.Error != "" {
		t.Fatalf("answer %s", raw)
	}
	if len(handler.locks) != 1 || handler.locks[0].account != admitted.Account {
		t.Fatalf("kept %+v", handler.locks)
	}
	got := handler.locks[0].lock
	if got.AskForPassword == nil || !*got.AskForPassword || got.DelaySeconds == nil || *got.DelaySeconds != 300 || got.IdleSeconds != nil {
		t.Errorf("lock %+v", got)
	}
	other := admitted
	other.Account = "502"
	if answer, _ := exchange(t, ln.dial(other), `{"kind":"sessionLock","sessionLock":{"askForPassword":false}}`); answer.Error != ErrorPeerRejected {
		t.Errorf("a peer of another account got %+v", answer)
	}
	if len(handler.locks) != 1 {
		t.Error("a rejected peer reached the handler")
	}
}

// A sign-out reaches the handler with the account of the admitted peer, so the service can refuse
// anyone but the person who signed the device in. A peer of another account reaches no handler.
func TestSignOutCarriesThePeerAccount(t *testing.T) {
	handler := &fakeHandler{}
	ln := startServer(t, handler)
	if answer, raw := exchange(t, ln.dial(admitted), `{"kind":"signOut"}`); !answer.SigningOut || answer.Error != "" {
		t.Fatalf("answer %s", raw)
	}
	other := admitted
	other.Account = "502"
	if answer, _ := exchange(t, ln.dial(other), `{"kind":"signOut"}`); answer.Error != ErrorPeerRejected || answer.SigningOut {
		t.Errorf("a peer of another account got %+v", answer)
	}
	if answer, _ := exchange(t, ln.dial(admitted), `{"kind":"signOut","token":{"deviceToken":"x"}}`); answer.Error != ErrorBadRequest {
		t.Errorf("a sign-out with a body got %+v", answer)
	}
	if len(handler.signOuts) != 1 || handler.signOuts[0] != admitted.Account {
		t.Errorf("sign-outs %v", handler.signOuts)
	}
}

// Only a refusal of the peer counts as rejected. A failed dial or exchange, or another refusal,
// means the service did not answer.
func TestRejected(t *testing.T) {
	cases := []struct {
		err  error
		want bool
	}{
		{&Refusal{Code: ErrorPeerRejected}, true},
		{fmt.Errorf("status: %w", &Refusal{Code: ErrorPeerRejected}), true},
		{&Refusal{Code: ErrorBadRequest}, false},
		{&Refusal{Code: ErrorFailed}, false},
		{errors.New("dial: no such file or directory"), false},
		{os.ErrDeadlineExceeded, false},
		{nil, false},
	}
	for _, c := range cases {
		if got := Rejected(c.err); got != c.want {
			t.Errorf("Rejected(%v) = %v, want %v", c.err, got, c.want)
		}
	}
}

// A Check now reaches the handler with the account of the admitted peer, so the service can refuse
// anyone but the person who signed the device in. A peer of another account, or of another session,
// reaches no handler, and a Check now with a body is refused.
func TestCheckNowCarriesThePeerAccount(t *testing.T) {
	handler := &fakeHandler{}
	ln := startServer(t, handler)
	if answer, raw := exchange(t, ln.dial(admitted), `{"kind":"checkNow"}`); !answer.Checking || answer.Error != "" {
		t.Fatalf("answer %s", raw)
	}
	other := admitted
	other.Account = "502"
	remote := admitted
	remote.Session = 3
	for _, peer := range []Peer{other, remote} {
		if answer, _ := exchange(t, ln.dial(peer), `{"kind":"checkNow"}`); answer.Error != ErrorPeerRejected || answer.Checking {
			t.Errorf("peer %+v got %+v", peer, answer)
		}
	}
	for _, line := range []string{
		`{"kind":"checkNow","token":{"deviceToken":"x"}}`,
		`{"kind":"checkNow","force":true}`,
	} {
		if answer, _ := exchange(t, ln.dial(admitted), line); answer.Error != ErrorBadRequest || answer.Checking {
			t.Errorf("%s got %+v", line, answer)
		}
	}
	if answer, raw := exchange(t, ln.dial(admitted), `{"kind":"checkNow","sessionLock":{"askForPassword":true}}`); !answer.Checking {
		t.Fatalf("a Check now with a session lock got %s", raw)
	}
	if len(handler.checks) != 2 || handler.checks[0] != admitted.Account || handler.checkLocks[0] != nil ||
		handler.checkLocks[1] == nil || handler.checkLocks[1].AskForPassword == nil || !*handler.checkLocks[1].AskForPassword {
		t.Errorf("checks %v, locks %v", handler.checks, handler.checkLocks)
	}
	handler.mu.Lock()
	handler.refuseCheck = true
	handler.mu.Unlock()
	if answer, _ := exchange(t, ln.dial(admitted), `{"kind":"checkNow"}`); answer.Error != ErrorBadRequest || answer.Checking {
		t.Errorf("a refused Check now got %+v", answer)
	}
}
