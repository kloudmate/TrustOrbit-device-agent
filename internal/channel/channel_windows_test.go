package channel

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The pipe tests serve a pipe of their own, owned by the account that runs them, since only
// LocalSystem can name SYSTEM as owner. The service serves PipeName owned by SYSTEM.

var pipeCount atomic.Int32

func testPipeName() string {
	return fmt.Sprintf(`\\.\pipe\TrustOrbitAgentTest-%d-%d`, os.Getpid(), pipeCount.Add(1))
}

func ownFacts(t *testing.T) (string, uint32) {
	t.Helper()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	var session uint32
	if err := windows.ProcessIdToSessionId(uint32(os.Getpid()), &session); err != nil {
		t.Fatal(err)
	}
	return user.User.Sid.String(), session
}

func testInput(t *testing.T, name string, logs io.Writer) pipeInput {
	account, session := ownFacts(t)
	if logs == nil {
		logs = io.Discard
	}
	return pipeInput{
		Name:    name,
		Owner:   account,
		Signer:  "subject=TrustOrbit Test;issuer=TrustOrbit Test",
		Console: func() (string, uint32, error) { return account, session, nil },
		Logger:  slog.New(slog.NewTextHandler(logs, nil)),
	}
}

func ownImage(t *testing.T) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	path, err := filepath.EvalSymlinks(exe)
	if err != nil {
		t.Fatal(err)
	}
	return path
}

func TestPipeSecurity(t *testing.T) {
	sd, err := windows.SecurityDescriptorFromString(pipeSecurity(sidSystem))
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := sd.Owner()
	if err != nil || owner.String() != sidSystem {
		t.Errorf("owner %v %v", owner, err)
	}
	control, _, err := sd.Control()
	if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
		t.Errorf("the ACL is not protected: %v", err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	const fileCreatePipeInstance = 0x4
	grants := map[string]uint32{}
	deniedNetwork := false
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			t.Fatal(err)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()
		switch ace.Header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE:
			deniedNetwork = deniedNetwork || (sid == "S-1-5-2" && ace.Mask&windows.GENERIC_ALL != 0)
		case windows.ACCESS_ALLOWED_ACE_TYPE:
			grants[sid] |= uint32(ace.Mask)
		}
	}
	if !deniedNetwork {
		t.Error("network logons are not denied")
	}
	if grants[sidSystem]&windows.GENERIC_ALL == 0 {
		t.Error("SYSTEM lacks full access")
	}
	for sid, mask := range grants {
		if sid == sidSystem {
			continue
		}
		if sid != "S-1-5-32-544" && sid != "S-1-5-4" {
			t.Errorf("%s holds access %#x", sid, mask)
		}
		// FILE_GENERIC_READ | FILE_WRITE_DATA, without FILE_CREATE_PIPE_INSTANCE.
		if mask != 0x12008b || mask&fileCreatePipeInstance != 0 {
			t.Errorf("%s holds %#x, want the client mask 0x12008b", sid, mask)
		}
	}
	if pipeClientAccess != 0x12008b {
		t.Errorf("the user part opens the pipe with %#x", pipeClientAccess)
	}
	if pipeMode&windows.PIPE_REJECT_REMOTE_CLIENTS == 0 {
		t.Error("the pipe takes clients of another machine")
	}
}

// accepted dials the listener and gives both ends.
func accepted(t *testing.T, l *pipeListener, name, owner string) (Conn, ClientConn) {
	t.Helper()
	type result struct {
		conn Conn
		err  error
	}
	done := make(chan result, 1)
	go func() {
		conn, err := l.Accept()
		done <- result{conn, err}
	}()
	client, err := dialPipe(name, owner)
	if err != nil {
		t.Fatal(err)
	}
	r := <-done
	if r.err != nil {
		client.Close()
		t.Fatal(r.err)
	}
	return r.conn, client
}

// The service reads the peer from the system: the account and the session of the pipe token, and
// the image path of the client. The test binary is unsigned, so it fails the signer rule.
func TestPipePeerFacts(t *testing.T) {
	name := testPipeName()
	in := testInput(t, name, nil)
	l, err := listenPipe(in)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	server, client := accepted(t, l, name, in.Owner)
	defer client.Close()
	defer server.Close()
	p, err := server.Peer()
	if err != nil {
		t.Fatal(err)
	}
	account, session := ownFacts(t)
	if p.Account != account || p.Session != session || p.ConsoleAccount != account || p.ConsoleSession != session {
		t.Errorf("peer %+v, want account %s session %d", p, account, session)
	}
	if !strings.EqualFold(p.Path, ownImage(t)) {
		t.Errorf("path %q, want %q", p.Path, ownImage(t))
	}
	if p.SignatureErr == nil {
		t.Error("an unsigned peer passed the signer rule")
	}
	if Admit(p, Rules{UserPartPath: p.Path}) == nil {
		t.Error("an unsigned peer was admitted")
	}
}

// The user part refuses a pipe that SYSTEM does not own, before it sends anything.
func TestDialRefusesAnotherOwner(t *testing.T) {
	name := testPipeName()
	l, err := listenPipe(testInput(t, name, nil))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go l.Accept()
	if conn, err := dialPipe(name, sidSystem); err == nil {
		conn.Close()
		t.Fatal("the user part trusted a pipe of another owner")
	}
}

func TestDialWithoutService(t *testing.T) {
	if _, err := dialPipe(testPipeName(), sidSystem); err == nil {
		t.Error("a dial without a service passed")
	}
}

// A real exchange over the pipe: the answer reaches the client before the service closes, and an
// unsigned peer gets peer_rejected and no status.
func TestServeOverPipe(t *testing.T) {
	name := testPipeName()
	in := testInput(t, name, nil)
	l, err := listenPipe(in)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() {
		served <- Serve(ctx, ServeInput{
			Listener: l,
			Rules:    Rules{UserPartPath: ownImage(t)},
			Handler:  &fakeHandler{},
			Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
		})
	}()
	for i := 0; i < 3; i++ {
		client, err := dialPipe(name, in.Owner)
		if err != nil {
			t.Fatal(err)
		}
		answer, err := Exchange(client, Request{Kind: KindStatus})
		client.Close()
		if err != nil {
			t.Fatal(err)
		}
		if answer.Error != ErrorPeerRejected || answer.Status != nil {
			t.Errorf("answer %+v", answer)
		}
	}
	cancel()
	if err := <-served; err != nil {
		t.Error(err)
	}
}

// A process that holds the pipe name does not stop the service: it logs the holder by PID and
// file name, tries again, and serves once the name is free (limit 23).
func TestHeldPipeName(t *testing.T) {
	saved := pipeRetry
	pipeRetry = 50 * time.Millisecond
	defer func() { pipeRetry = saved }()
	name := testPipeName()
	holder, err := listenPipe(testInput(t, name, nil))
	if err != nil {
		t.Fatal(err)
	}
	var logs lockedBuffer
	in := testInput(t, name, &logs)
	l, err := listenPipe(in)
	if err != nil {
		t.Fatalf("a held name failed the listener: %v", err)
	}
	defer l.Close()
	if l.next != 0 {
		t.Fatal("the listener added an instance to the pipe of another process")
	}
	got := make(chan Conn, 1)
	go func() {
		conn, err := l.Accept()
		if err != nil {
			t.Error(err)
		}
		got <- conn
	}()
	time.Sleep(3 * pipeRetry)
	line := logs.String()
	image := ownImage(t)
	want := fmt.Sprintf("pid=%d file=%s", os.Getpid(), filepath.Base(image))
	if !strings.Contains(line, "channel pipe held") || !strings.Contains(line, want) {
		t.Errorf("log %q, want %q", line, want)
	}
	if strings.Contains(strings.ToLower(line), strings.ToLower(filepath.Dir(image))) {
		t.Errorf("the log holds the full path: %q", line)
	}
	holder.Close()
	var client ClientConn
	for deadline := time.Now().Add(5 * time.Second); ; {
		if client, err = dialPipe(name, in.Owner); err == nil || time.Now().After(deadline) {
			break
		}
		time.Sleep(pipeRetry)
	}
	if err != nil {
		t.Fatalf("the listener did not take the free name: %v", err)
	}
	defer client.Close()
	select {
	case conn := <-got:
		if conn != nil {
			conn.Close()
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no connection accepted")
	}
}

func TestCloseEndsAccept(t *testing.T) {
	saved := pipeRetry
	pipeRetry = time.Hour
	defer func() { pipeRetry = saved }()
	for _, held := range []bool{false, true} {
		name := testPipeName()
		if held {
			holder, err := listenPipe(testInput(t, name, nil))
			if err != nil {
				t.Fatal(err)
			}
			defer holder.Close()
		}
		l, err := listenPipe(testInput(t, name, nil))
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			_, err := l.Accept()
			done <- err
		}()
		time.Sleep(50 * time.Millisecond)
		l.Close()
		select {
		case err := <-done:
			if !errors.Is(err, net.ErrClosed) {
				t.Errorf("held %v: %v", held, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("held %v: Close did not end Accept", held)
		}
	}
}

func TestPipeDeadline(t *testing.T) {
	name := testPipeName()
	in := testInput(t, name, nil)
	l, err := listenPipe(in)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	server, client := accepted(t, l, name, in.Owner)
	defer client.Close()
	defer server.Close()
	server.SetDeadline(time.Now().Add(100 * time.Millisecond))
	start := time.Now()
	if _, err := server.Read(make([]byte, 16)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("read %v, want the deadline", err)
	}
	if waited := time.Since(start); waited > 2*time.Second {
		t.Errorf("read waited %v", waited)
	}
	// The connection still works after a read that timed out.
	server.SetDeadline(time.Now().Add(ExchangeTimeout))
	client.SetDeadline(time.Now().Add(ExchangeTimeout))
	if _, err := client.Write([]byte("ping\n")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 5)
	if _, err := io.ReadFull(server, buf); err != nil || string(buf) != "ping\n" {
		t.Errorf("read %q %v", buf, err)
	}
	client.Close()
	if _, err := server.Read(buf); !errors.Is(err, io.EOF) {
		t.Errorf("read after the client closed: %v, want EOF", err)
	}
}

func TestParseSigner(t *testing.T) {
	r, err := parseSigner("subject=KloudMate Test;issuer=KloudMate Test Root")
	if err != nil || r.subject != "KloudMate Test" || r.issuer != "KloudMate Test Root" {
		t.Fatalf("rule %+v %v", r, err)
	}
	if r.match("KloudMate Test", "KloudMate Test Root") != nil {
		t.Error("the signer of the rule failed")
	}
	for name, c := range map[string][2]string{
		"another subject":           {"Other", "KloudMate Test Root"},
		"another issuer":            {"KloudMate Test", "Other Root"},
		"no names":                  {"", ""},
		"a subject in another case": {"kloudmate test", "KloudMate Test Root"},
	} {
		if r.match(c[0], c[1]) == nil {
			t.Errorf("%s: passed", name)
		}
	}
	for _, bad := range []string{"", "subject=A", "issuer=B", "subject=;issuer=B", "subject=A;issuer=B;thumb=C", `identifier "com.kloudmate.trustorbit.agent.user"`} {
		if _, err := parseSigner(bad); err == nil {
			t.Errorf("rule %q passed", bad)
		}
	}
}

func TestVerifySignerRefusesAnUnsignedFile(t *testing.T) {
	if err := verifySigner(ownImage(t), "subject=A;issuer=B"); err == nil {
		t.Error("an unsigned file passed")
	}
	if err := verifySigner(ownImage(t), ""); err == nil {
		t.Error("an empty rule passed")
	}
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
