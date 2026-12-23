// Package channel is the local channel between the service and the user part: JSON lines over a
// Unix socket on macOS and a named pipe on Windows. Each end checks the other before it trusts it.
package channel

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/kloudmate/trustorbit-device-agent/internal/read"
	"github.com/kloudmate/trustorbit-device-agent/internal/region"
)

const (
	// MaxLine bounds each request and answer.
	MaxLine = 16 << 10
	// ExchangeTimeout bounds each read and write on each end.
	ExchangeTimeout = 10 * time.Second
	// MaxConnections bounds the open connections of the service. Each extra one is closed at once.
	MaxConnections = 8
)

const (
	KindStatus = "status"
	KindSign   = "sign"
	KindToken  = "token"
	// KindSessionLock hands the screen lock that the user part read in the person's session to the
	// service. Only macOS sends it.
	KindSessionLock = "sessionLock"
	// KindSignOut asks the service to sign the device out. Only the person who signed it in can.
	KindSignOut = "signOut"
	// KindCheckNow asks the service to read the device and report at once. Only the person who
	// signed it in can, and the service ignores one past its bounds. On macOS it carries the screen
	// lock of the session, read at the click.
	KindCheckNow = "checkNow"
)

// The refusals of the service. None of them says why a peer was rejected.
const (
	ErrorPeerRejected = "peer_rejected"
	ErrorBadRequest   = "bad_request"
	ErrorFailed       = "failed"
)

// The states of the device in a status answer.
const (
	StateNeedsSignIn = "needs_sign_in"
	StateReporting   = "reporting"
	StatePaused      = "paused"
	StateOffline     = "offline"
	StateClock       = "clock"
	// StateSigningOut holds from the request to sign out until the region confirms it.
	StateSigningOut = "signing_out"
	// StateOtherAccount answers an account that is not the one that signed the device in, whatever
	// the service does with the reports. That account can sign the device in and so move it.
	StateOtherAccount = "other_account"
)

// Refusal is an answer of the service with an error: the service answered, and refused.
type Refusal struct {
	Code string
}

func (r *Refusal) Error() string {
	return "the service refused: " + r.Code
}

// Rejected tells whether the service answered and refused the peer, as it refuses each user part
// that is not of the person at the console. Any other failure means the service did not answer.
func Rejected(err error) bool {
	var refusal *Refusal
	return errors.As(err, &refusal) && refusal.Code == ErrorPeerRejected
}

type Request struct {
	Kind  string        `json:"kind"`
	Sign  *SignRequest  `json:"sign,omitempty"`
	Token *TokenRequest `json:"token,omitempty"`
	// SessionLock goes with KindSessionLock, and may go with KindCheckNow.
	SessionLock *read.SessionLock `json:"sessionLock,omitempty"`
}

// SignRequest asks the service to sign the enrollment text of one sign-in with the device key.
type SignRequest struct {
	OrganizationID string `json:"organizationId"`
	// SessionHash is the SHA-256 of the session token of host agent, in lowercase hex.
	SessionHash string `json:"sessionHash"`
}

// TokenRequest hands the device token of a new enrollment to the service.
type TokenRequest struct {
	DeviceToken      string `json:"deviceToken"`
	OrganizationID   string `json:"organizationId"`
	OrganizationName string `json:"organizationName"`
	DeviceID         string `json:"deviceId"`
	DeviceName       string `json:"deviceName"`
	IntervalHours    int    `json:"intervalHours"`
	LatestVersion    string `json:"latestVersion"`
	// SessionLock is the screen lock that the user part read in its session at the hand-off, on
	// macOS, so the first report already holds it.
	SessionLock *read.SessionLock `json:"sessionLock,omitempty"`
}

// Status is the device as the asking account may see it. The names, the organization, the version
// and the failing checks are only for the account that signed the device in.
type Status struct {
	State               string `json:"state"`
	HardwareFingerprint string `json:"hardwareFingerprint"`
	PublicKey           string `json:"publicKey"`
	DefaultName         string `json:"defaultName"`
	DeviceName          string `json:"deviceName"`
	OrganizationID      string `json:"organizationId"`
	OrganizationName    string `json:"organizationName"`
	UpdateAvailable     bool   `json:"updateAvailable"`
	LatestVersion       string `json:"latestVersion"`
	// FailingChecks are those of the last report answer: null when it named none, empty when all
	// checks pass.
	FailingChecks []region.FailingCheck `json:"failingChecks"`
}

// Answer is the one answer to a request. It never holds the device token or the private key.
type Answer struct {
	Error     string  `json:"error,omitempty"`
	Status    *Status `json:"status,omitempty"`
	Signature string  `json:"signature,omitempty"`
	Stored    bool    `json:"stored,omitempty"`
	Kept      bool    `json:"kept,omitempty"`
	// SigningOut says that the service took the request to sign out. The region confirms it later.
	SigningOut bool `json:"signingOut,omitempty"`
	// Checking says that the service answered the Check now. It reports only when it was ready.
	Checking bool `json:"checking,omitempty"`
}

// Peer is what the system says about the process at the other end of a connection. The process
// itself supplies none of it.
type Peer struct {
	// Account is a uid on macOS and the SID of the pipe token on Windows.
	Account string
	// ConsoleAccount is the account of the person at the screen, empty when nobody is signed in there.
	ConsoleAccount string
	// Path is the resolved image path of the peer process, empty when it cannot be read.
	Path string
	// SignatureErr is the failure of the code signature of the peer against the signer rule.
	SignatureErr error
	// Session and ConsoleSession are logon sessions on Windows. macOS leaves both 0, because there
	// the console uid already rules out other sessions.
	Session        uint32
	ConsoleSession uint32
	// Process is the process ID of the peer on Windows. macOS leaves it 0.
	Process uint32
}

type Rules struct {
	// UserPartPath is the resolved path of the installed user part.
	UserPartPath string
}

// The refusals of the console rule. They are expected while a second account is signed in, so they
// log at information level. Each other refusal is a binary at the channel that is not the installed
// user part, and logs a warning.
var (
	errNobodyAtConsole   = errors.New("nobody is signed in at the console")
	errNotConsoleUser    = errors.New("the peer account is not the console account")
	errNotConsoleSession = errors.New("the peer session is not the console session")
)

// Admit lets a peer talk to the service. Each check holds together: the signature proves the code,
// the path pins the install, and the console checks keep background, remote and run-as sessions
// out. So only the person at the console signs a device in.
func Admit(p Peer, r Rules) error {
	switch {
	case r.UserPartPath == "":
		return errors.New("no user part path to admit")
	case p.Path == "":
		return errors.New("the image path of the peer cannot be read")
	case p.SignatureErr != nil:
		return fmt.Errorf("code signature fails the signer rule: %w", p.SignatureErr)
	case p.Path != r.UserPartPath:
		return errors.New("the peer is not the installed user part")
	case p.ConsoleAccount == "":
		return errNobodyAtConsole
	case p.Account != p.ConsoleAccount:
		return errNotConsoleUser
	case p.Session != p.ConsoleSession:
		return errNotConsoleSession
	}
	return nil
}

// Conn is one connection that the service accepted.
type Conn interface {
	io.ReadWriteCloser
	SetDeadline(t time.Time) error
	// Peer reads the facts of the peer from the system.
	Peer() (Peer, error)
}

type Listener interface {
	Accept() (Conn, error)
	Close() error
}

// Handler serves the requests of an admitted peer.
type Handler interface {
	Status(peer Peer) Status
	Sign(SignRequest) (string, error)
	StoreToken(peer Peer, token TokenRequest) error
	// KeepSessionLock keeps the screen lock of the session of the peer. It refuses a peer that is not
	// the person who signed the device in.
	KeepSessionLock(peer Peer, lock read.SessionLock) error
	// SignOut starts the sign-out of the device. It refuses a peer that is not the person who signed
	// the device in.
	SignOut(peer Peer) error
	// CheckNow wakes the service to read the device and report, even with no changed value, with the
	// screen lock of the session when the peer sent one. It refuses a peer that is not the person who
	// signed the device in.
	CheckNow(peer Peer, lock *read.SessionLock) error
}

type ServeInput struct {
	Listener Listener
	Rules    Rules
	Handler  Handler
	Logger   *slog.Logger
}

// Serve accepts connections until the context ends. Each connection carries one request and one
// answer.
func Serve(ctx context.Context, in ServeInput) error {
	stop := context.AfterFunc(ctx, func() { in.Listener.Close() })
	defer stop()
	open := make(chan struct{}, MaxConnections)
	rejected := &rejections{}
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		conn, err := in.Listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		select {
		case open <- struct{}{}:
		default:
			conn.Close()
			in.Logger.Warn("channel connection closed", "cause", "too_many_connections")
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-open }()
			serveConn(conn, in, rejected)
		}()
	}
}

func serveConn(conn Conn, in ServeInput, rejected *rejections) {
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(ExchangeTimeout)); err != nil {
		in.Logger.Warn("channel connection closed", "cause", "deadline")
		return
	}
	reader := bufio.NewReaderSize(conn, 4096)
	answer := answerOf(conn, reader, in, rejected)
	line, err := json.Marshal(answer)
	if err != nil {
		in.Logger.Error("channel answer not written", "cause", "encode")
		return
	}
	if _, err := conn.Write(append(line, '\n')); err != nil {
		in.Logger.Warn("channel answer not written", "cause", "write")
		return
	}
	// A pipe whose server end closes first drops the answer that the client has not read yet. So the
	// service waits for the client to close, bounded by the exchange deadline and by one line.
	if _, err := io.Copy(io.Discard, io.LimitReader(reader, MaxLine)); err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
		in.Logger.Warn("channel connection closed", "cause", "drain")
	}
}

// answerOf reads the request before the peer check, so neither end waits on a full pipe. The peer
// check still comes before any use of the request.
func answerOf(conn Conn, reader *bufio.Reader, in ServeInput, rejected *rejections) Answer {
	req, readErr := readRequest(reader)
	peer, err := conn.Peer()
	if err != nil {
		in.Logger.Warn("channel peer rejected", "cause", "peer_unreadable")
		return Answer{Error: ErrorPeerRejected}
	}
	if err := Admit(peer, in.Rules); err != nil {
		if rejected.first(peer, err.Error()) {
			level := slog.LevelWarn
			if errors.Is(err, errNobodyAtConsole) || errors.Is(err, errNotConsoleUser) || errors.Is(err, errNotConsoleSession) {
				level = slog.LevelInfo
			}
			in.Logger.Log(context.Background(), level, "channel peer rejected", "cause", err.Error())
		}
		return Answer{Error: ErrorPeerRejected}
	}
	rejected.admitted(peer)
	if readErr != nil || !req.wellFormed() {
		return Answer{Error: ErrorBadRequest}
	}
	switch req.Kind {
	case KindStatus:
		status := in.Handler.Status(peer)
		return Answer{Status: &status}
	case KindSign:
		signature, err := in.Handler.Sign(*req.Sign)
		if err != nil {
			return Answer{Error: ErrorBadRequest}
		}
		return Answer{Signature: signature}
	case KindToken:
		if err := in.Handler.StoreToken(peer, *req.Token); err != nil {
			return Answer{Error: ErrorFailed}
		}
		return Answer{Stored: true}
	case KindSessionLock:
		if err := in.Handler.KeepSessionLock(peer, *req.SessionLock); err != nil {
			return Answer{Error: ErrorBadRequest}
		}
		return Answer{Kept: true}
	case KindSignOut:
		if err := in.Handler.SignOut(peer); err != nil {
			return Answer{Error: ErrorBadRequest}
		}
		return Answer{SigningOut: true}
	case KindCheckNow:
		if err := in.Handler.CheckNow(peer, req.SessionLock); err != nil {
			return Answer{Error: ErrorBadRequest}
		}
		return Answer{Checking: true}
	}
	return Answer{Error: ErrorBadRequest}
}

// maxRejectedPeers bounds the peers whose last refusal the service remembers.
const maxRejectedPeers = 64

// rejections keeps the last refusal of each peer, so a peer that retries the same refused request
// each minute logs once, and again only when its cause changes. The refusal itself never changes.
// A peer is one process on Windows. On macOS, which gives no process ID, it is one account.
type rejections struct {
	mu    sync.Mutex
	cause map[rejectedPeer]string
}

type rejectedPeer struct {
	account string
	session uint32
	process uint32
}

func keyOf(p Peer) rejectedPeer {
	return rejectedPeer{account: p.Account, session: p.Session, process: p.Process}
}

// first tells whether this refusal is new for the peer.
func (r *rejections) first(p Peer, cause string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	key := keyOf(p)
	if last, ok := r.cause[key]; ok && last == cause {
		return false
	}
	if r.cause == nil || len(r.cause) >= maxRejectedPeers {
		r.cause = map[rejectedPeer]string{}
	}
	r.cause[key] = cause
	return true
}

// admitted forgets the refusal of a peer, so a later refusal logs again.
func (r *rejections) admitted(p Peer) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.cause, keyOf(p))
}

// ReadLine reads one line of at most MaxLine bytes, without its newline.
func ReadLine(reader *bufio.Reader) ([]byte, error) {
	var line []byte
	for {
		chunk, err := reader.ReadSlice('\n')
		line = append(line, chunk...)
		if len(line) > MaxLine+1 {
			return nil, errors.New("line passes its bound")
		}
		if err == nil {
			return bytes.TrimSuffix(line, []byte("\n")), nil
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return nil, err
		}
	}
}

// wellFormed tells whether the request carries the one body of its kind and no other. A Check now
// may carry a session lock.
func (r Request) wellFormed() bool {
	bodies := map[string]bool{KindSign: r.Sign != nil, KindToken: r.Token != nil, KindSessionLock: r.SessionLock != nil}
	for kind, set := range bodies {
		if kind == KindSessionLock && r.Kind == KindCheckNow {
			continue
		}
		if set != (kind == r.Kind) {
			return false
		}
	}
	return true
}

func readRequest(reader *bufio.Reader) (Request, error) {
	line, err := ReadLine(reader)
	if err != nil {
		return Request{}, err
	}
	var req Request
	decoder := json.NewDecoder(bytes.NewReader(line))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		return Request{}, err
	}
	if decoder.More() {
		return Request{}, errors.New("more than one value on the line")
	}
	return req, nil
}

// ClientConn is a connection of the user part, which Dial opened after its check of the server end.
type ClientConn interface {
	io.ReadWriteCloser
	SetDeadline(t time.Time) error
}

// Exchange sends one request and reads its answer.
func Exchange(conn ClientConn, req Request) (Answer, error) {
	if err := conn.SetDeadline(time.Now().Add(ExchangeTimeout)); err != nil {
		return Answer{}, err
	}
	line, err := json.Marshal(req)
	if err != nil {
		return Answer{}, err
	}
	if _, err := conn.Write(append(line, '\n')); err != nil {
		return Answer{}, err
	}
	answerLine, err := ReadLine(bufio.NewReaderSize(conn, 4096))
	if err != nil {
		return Answer{}, err
	}
	var answer Answer
	if err := json.Unmarshal(answerLine, &answer); err != nil {
		return Answer{}, err
	}
	return answer, nil
}
