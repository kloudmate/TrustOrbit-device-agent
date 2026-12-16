package channel

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	PipeName  = `\\.\pipe\TrustOrbitAgent`
	sidSystem = "S-1-5-18"
	// pipeClientAccess is FILE_GENERIC_READ | FILE_WRITE_DATA. GENERIC_WRITE adds
	// FILE_CREATE_PIPE_INSTANCE, which would let a client serve an instance of its own under the
	// name of the service.
	pipeClientAccess = 0x12008b
	pipeBuffer       = 4096
	// noConsoleSession is what WTSGetActiveConsoleSessionId gives while the console is detached.
	noConsoleSession = 0xFFFFFFFF
	waitPipeTries    = 3
	waitPipeEach     = 5 * time.Second
)

// pipeMode is a byte pipe that refuses clients of another machine.
const pipeMode = windows.PIPE_TYPE_BYTE | windows.PIPE_READMODE_BYTE | windows.PIPE_WAIT | windows.PIPE_REJECT_REMOTE_CLIENTS

// pipeRetry is how often the service tries again for a pipe name that another process holds.
var pipeRetry = time.Minute

var (
	advapi32                       = windows.NewLazySystemDLL("advapi32.dll")
	kernel32                       = windows.NewLazySystemDLL("kernel32.dll")
	wintrust                       = windows.NewLazySystemDLL("wintrust.dll")
	procImpersonateNamedPipeClient = advapi32.NewProc("ImpersonateNamedPipeClient")
	procWaitNamedPipe              = kernel32.NewProc("WaitNamedPipeW")
	procProvDataFromStateData      = wintrust.NewProc("WTHelperProvDataFromStateData")
	procProvSignerFromChain        = wintrust.NewProc("WTHelperGetProvSignerFromChain")
)

// InstalledRules gives the rules of the installed user part, as a resolved path, the form in
// which the service reads the path of each peer.
func InstalledRules() Rules {
	programFiles, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		programFiles = `C:\Program Files`
	}
	path := filepath.Join(programFiles, "TrustOrbit", "agent.exe")
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		path = resolved
	}
	return Rules{UserPartPath: path}
}

// pipeSecurity is the descriptor of the pipe (limit 14). The owner is named, because objects that
// LocalSystem makes get Administrators as owner by default, and the user part trusts only the
// owner SYSTEM. Network logons are denied. Administrators and interactive users get the client
// mask only, so neither can add an instance to the pipe.
func pipeSecurity(owner string) string {
	client := fmt.Sprintf("%#x", pipeClientAccess)
	return "O:" + owner + "G:" + owner + "D:P(D;;GA;;;NU)(A;;GA;;;" + owner + ")(A;;" + client + ";;;BA)(A;;" + client + ";;;IU)"
}

type pipeInput struct {
	Name string
	// Owner is the SID that owns the pipe: SYSTEM for the service.
	Owner string
	// Signer is the signer rule of the peer.
	Signer string
	// Console gives the account and the session of the person at the console.
	Console func() (account string, session uint32, err error)
	Logger  *slog.Logger
}

// Listen serves the pipe of the service. A name that another process holds does not fail it: the
// listener tries again each minute and logs the holder, while the service keeps reporting
// (limit 23).
func Listen() (Listener, error) {
	return listenPipe(pipeInput{
		Name:    PipeName,
		Owner:   sidSystem,
		Signer:  userPartSigner,
		Console: consoleFacts,
		Logger:  slog.Default(),
	})
}

type pipeListener struct {
	in   pipeInput
	name *uint16
	sa   *windows.SecurityAttributes
	// stop is a manual-reset event that Close sets, so a blocked Accept returns.
	stop windows.Handle

	mu        sync.Mutex
	closed    bool
	accepting bool
	// next is the instance that waits for the next client. Only Accept touches it while it runs.
	next windows.Handle
}

func listenPipe(in pipeInput) (*pipeListener, error) {
	name, err := windows.UTF16PtrFromString(in.Name)
	if err != nil {
		return nil, err
	}
	sd, err := windows.SecurityDescriptorFromString(pipeSecurity(in.Owner))
	if err != nil {
		return nil, err
	}
	stop, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return nil, err
	}
	l := &pipeListener{
		in:   in,
		name: name,
		sa:   &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd},
		stop: stop,
	}
	if err := l.first(); err != nil && !errors.Is(err, errPipeHeld) {
		windows.CloseHandle(stop)
		return nil, err
	}
	return l, nil
}

var errPipeHeld = errors.New("another process holds the pipe name")

// first makes the first instance. FILE_FLAG_FIRST_PIPE_INSTANCE fails when any other process
// serves the name, so the service never adds an instance to the pipe of another process.
func (l *pipeListener) first() error {
	h, err := l.instance(windows.FILE_FLAG_FIRST_PIPE_INSTANCE)
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, windows.ERROR_PIPE_BUSY) {
		l.logHolder()
		return errPipeHeld
	}
	if err != nil {
		return err
	}
	l.next = h
	return nil
}

func (l *pipeListener) instance(extra uint32) (windows.Handle, error) {
	return windows.CreateNamedPipe(l.name,
		windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_OVERLAPPED|extra,
		pipeMode, windows.PIPE_UNLIMITED_INSTANCES, pipeBuffer, pipeBuffer, 0, l.sa)
}

// logHolder logs the PID and the file name of the process that serves the name. The full path
// can hold a user name, so it never goes into the log.
func (l *pipeListener) logHolder() {
	pid, file := pipeHolder(l.name)
	l.in.Logger.Warn("channel pipe held", "pid", pid, "file", file)
}

func pipeHolder(name *uint16) (uint32, string) {
	h, err := windows.CreateFile(name, windows.FILE_READ_ATTRIBUTES, 0, nil, windows.OPEN_EXISTING,
		windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION, 0)
	if err != nil {
		return 0, "unknown"
	}
	defer windows.CloseHandle(h)
	var pid uint32
	if err := windows.GetNamedPipeServerProcessId(h, &pid); err != nil {
		return 0, "unknown"
	}
	proc, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return pid, "unknown"
	}
	defer windows.CloseHandle(proc)
	path, err := processImage(proc)
	if err != nil {
		return pid, "unknown"
	}
	return pid, filepath.Base(path)
}

func (l *pipeListener) Accept() (Conn, error) {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil, net.ErrClosed
	}
	l.accepting = true
	l.mu.Unlock()
	defer func() {
		l.mu.Lock()
		l.accepting = false
		if l.closed && l.next != 0 {
			windows.CloseHandle(l.next)
			l.next = 0
		}
		l.mu.Unlock()
	}()
	for l.next == 0 {
		event, err := windows.WaitForSingleObject(l.stop, uint32(pipeRetry.Milliseconds()))
		if err != nil {
			return nil, err
		}
		if event == windows.WAIT_OBJECT_0 {
			return nil, net.ErrClosed
		}
		if err := l.first(); err != nil && !errors.Is(err, errPipeHeld) {
			return nil, err
		}
	}
	if err := l.connect(); err != nil {
		return nil, err
	}
	conn := &serverConn{pipeConn: pipeConn{h: l.next}, in: l.in}
	next, err := l.instance(0)
	if err != nil {
		// Without a waiting instance the service would leave the name free. The process stops, and
		// the service manager starts it again.
		l.next = 0
		conn.Close()
		return nil, fmt.Errorf("next pipe instance: %w", err)
	}
	l.next = next
	return conn, nil
}

// connect waits for a client on the waiting instance, or for Close.
func (l *pipeListener) connect() error {
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(ev)
	for {
		ov := windows.Overlapped{HEvent: ev}
		err := windows.ConnectNamedPipe(l.next, &ov)
		if errors.Is(err, windows.ERROR_IO_PENDING) {
			event, waitErr := windows.WaitForMultipleObjects([]windows.Handle{ev, l.stop}, false, windows.INFINITE)
			if waitErr != nil {
				return waitErr
			}
			if event == windows.WAIT_OBJECT_0+1 {
				windows.CancelIoEx(l.next, &ov)
				var n uint32
				// Wait for the cancelled connect, so the kernel no longer writes to ov.
				windows.GetOverlappedResult(l.next, &ov, &n, true)
				return net.ErrClosed
			}
			var n uint32
			err = windows.GetOverlappedResult(l.next, &ov, &n, false)
		}
		switch {
		case err == nil, errors.Is(err, windows.ERROR_PIPE_CONNECTED):
			return nil
		case errors.Is(err, windows.ERROR_NO_DATA):
			// A client opened and closed the instance before the connect. Any person can cause it,
			// so it never stops the service.
			if err := windows.DisconnectNamedPipe(l.next); err != nil {
				return err
			}
		default:
			return fmt.Errorf("connect pipe: %w", err)
		}
	}
}

func (l *pipeListener) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil
	}
	l.closed = true
	err := windows.SetEvent(l.stop)
	if !l.accepting && l.next != 0 {
		windows.CloseHandle(l.next)
		l.next = 0
	}
	return err
}

// pipeConn is one end of a pipe opened for overlapped I/O, with a deadline for each read and
// write. Each end reads and writes from one goroutine at a time.
type pipeConn struct {
	h windows.Handle

	mu       sync.Mutex
	deadline time.Time
}

func (c *pipeConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.deadline = t
	return nil
}

func (c *pipeConn) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	n, err := c.io(func(ov *windows.Overlapped) error { return windows.ReadFile(c.h, b, nil, ov) })
	if errors.Is(err, windows.ERROR_BROKEN_PIPE) || errors.Is(err, windows.ERROR_PIPE_NOT_CONNECTED) {
		return n, io.EOF
	}
	return n, err
}

func (c *pipeConn) Write(b []byte) (int, error) {
	written := 0
	for written < len(b) {
		n, err := c.io(func(ov *windows.Overlapped) error { return windows.WriteFile(c.h, b[written:], nil, ov) })
		written += n
		if err != nil {
			return written, err
		}
		if n == 0 {
			return written, io.ErrShortWrite
		}
	}
	return written, nil
}

func (c *pipeConn) io(start func(*windows.Overlapped) error) (int, error) {
	c.mu.Lock()
	deadline := c.deadline
	c.mu.Unlock()
	wait := uint32(windows.INFINITE)
	if !deadline.IsZero() {
		left := time.Until(deadline)
		if left <= 0 {
			return 0, os.ErrDeadlineExceeded
		}
		wait = uint32(left.Milliseconds()) + 1
	}
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(ev)
	ov := windows.Overlapped{HEvent: ev}
	if err := start(&ov); err != nil && !errors.Is(err, windows.ERROR_IO_PENDING) {
		return 0, err
	}
	var n uint32
	event, err := windows.WaitForSingleObject(ev, wait)
	if err != nil {
		return 0, err
	}
	if event == uint32(windows.WAIT_TIMEOUT) {
		windows.CancelIoEx(c.h, &ov)
		// Wait for the cancelled operation, so the kernel no longer writes to ov or the buffer.
		if err := windows.GetOverlappedResult(c.h, &ov, &n, true); err == nil {
			return int(n), nil
		}
		return int(n), os.ErrDeadlineExceeded
	}
	err = windows.GetOverlappedResult(c.h, &ov, &n, false)
	return int(n), err
}

func (c *pipeConn) Close() error {
	return windows.CloseHandle(c.h)
}

// serverConn is a connection that the service accepted. Once Peer opens the client process, the
// handle keeps its PID from reuse until the connection closes (limit 9).
type serverConn struct {
	pipeConn
	in   pipeInput
	proc windows.Handle
}

func (c *serverConn) Close() error {
	if c.proc != 0 {
		windows.CloseHandle(c.proc)
		c.proc = 0
	}
	return c.pipeConn.Close()
}

func (c *serverConn) Peer() (Peer, error) {
	var pid uint32
	if err := windows.GetNamedPipeClientProcessId(c.h, &pid); err != nil {
		return Peer{}, fmt.Errorf("client pid: %w", err)
	}
	if c.proc == 0 {
		proc, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
		if err != nil {
			return Peer{}, fmt.Errorf("open client process: %w", err)
		}
		c.proc = proc
	}
	var p Peer
	var err error
	if p.Account, p.Session, err = c.clientIdentity(); err != nil {
		return Peer{}, err
	}
	if p.ConsoleAccount, p.ConsoleSession, err = c.in.Console(); err != nil {
		return Peer{}, err
	}
	// A path that cannot be read stays empty, and Admit refuses the peer.
	if path, err := processImage(c.proc); err == nil {
		p.Path = path
		p.SignatureErr = verifySigner(path, c.in.Signer)
	} else {
		p.SignatureErr = errors.New("no image path to verify")
	}
	return p, nil
}

// processImage gives the image path of a process, resolved as the rules are.
func processImage(proc windows.Handle) (string, error) {
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(proc, 0, &buf[0], &n); err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(windows.UTF16ToString(buf[:n]))
}

// clientIdentity reads the account and the logon session from the token of the pipe client, not
// from its process: the token is what made the connection. Identification level is enough to read
// it.
func (c *serverConn) clientIdentity() (string, uint32, error) {
	runtime.LockOSThread()
	if r, _, err := procImpersonateNamedPipeClient.Call(uintptr(c.h)); r == 0 {
		runtime.UnlockOSThread()
		return "", 0, fmt.Errorf("impersonate pipe client: %w", err)
	}
	var tok windows.Token
	openErr := windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_QUERY, true, &tok)
	if err := windows.RevertToSelf(); err != nil {
		// The thread keeps the identity of the client. It stays locked, so the runtime ends it
		// with this goroutine and no other code runs on it.
		if openErr == nil {
			tok.Close()
		}
		return "", 0, fmt.Errorf("revert to self: %w", err)
	}
	runtime.UnlockOSThread()
	if openErr != nil {
		return "", 0, fmt.Errorf("client token: %w", openErr)
	}
	defer tok.Close()
	return tokenFacts(tok)
}

func tokenFacts(tok windows.Token) (string, uint32, error) {
	user, err := tok.GetTokenUser()
	if err != nil {
		return "", 0, err
	}
	var session, n uint32
	if err := windows.GetTokenInformation(tok, windows.TokenSessionId, (*byte)(unsafe.Pointer(&session)), 4, &n); err != nil {
		return "", 0, err
	}
	return user.User.Sid.String(), session, nil
}

// consoleFacts gives the person at the console from the token of the console session, which
// LocalSystem may read. The sign-in screen has no token, and gives no account.
func consoleFacts() (string, uint32, error) {
	session := windows.WTSGetActiveConsoleSessionId()
	if session == noConsoleSession {
		return "", session, nil
	}
	var tok windows.Token
	err := windows.WTSQueryUserToken(session, &tok)
	if errors.Is(err, windows.ERROR_NO_TOKEN) {
		return "", session, nil
	}
	if err != nil {
		return "", 0, fmt.Errorf("console session token: %w", err)
	}
	defer tok.Close()
	user, err := tok.GetTokenUser()
	if err != nil {
		return "", 0, err
	}
	return user.User.Sid.String(), session, nil
}

// signerRule is the Windows form of the signer rule: the subject and the issuer of the signing
// certificate, as `subject=<name>;issuer=<name>`.
type signerRule struct {
	subject, issuer string
}

func parseSigner(rule string) (signerRule, error) {
	var r signerRule
	for _, part := range strings.Split(rule, ";") {
		key, value, ok := strings.Cut(part, "=")
		switch {
		case !ok:
			return signerRule{}, errors.New("the signer rule is not subject=<name>;issuer=<name>")
		case key == "subject":
			r.subject = value
		case key == "issuer":
			r.issuer = value
		default:
			return signerRule{}, fmt.Errorf("the signer rule names %q", key)
		}
	}
	if r.subject == "" || r.issuer == "" {
		return signerRule{}, errors.New("the signer rule needs a subject and an issuer")
	}
	return r, nil
}

func (r signerRule) match(subject, issuer string) error {
	if subject != r.subject || issuer != r.issuer {
		return fmt.Errorf("signer %q of %q is not the rule", subject, issuer)
	}
	return nil
}

func verifySigner(path, rule string) error {
	r, err := parseSigner(rule)
	if err != nil {
		return err
	}
	subject, issuer, err := trustedSigner(path)
	if err != nil {
		return err
	}
	return r.match(subject, issuer)
}

// cryptProviderSgnr and cryptProviderCert hold the leading fields of CRYPT_PROVIDER_SGNR and
// CRYPT_PROVIDER_CERT of wintrust.h, up to the ones read here.
type cryptProviderSgnr struct {
	size       uint32
	verifyAsOf windows.Filetime
	certCount  uint32
	certChain  *cryptProviderCert
}

type cryptProviderCert struct {
	size uint32
	cert *windows.CertContext
}

// trustedSigner verifies the Authenticode signature of the file against the trusted roots of the
// machine, and reads its signer from the state of that same verify, not from a second parse of
// the file (limit 15). It fetches nothing from the network: the agent calls only its region.
func trustedSigner(path string) (string, string, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", "", err
	}
	file := &windows.WinTrustFileInfo{Size: uint32(unsafe.Sizeof(windows.WinTrustFileInfo{})), FilePath: p}
	data := &windows.WinTrustData{
		Size:                            uint32(unsafe.Sizeof(windows.WinTrustData{})),
		UIChoice:                        windows.WTD_UI_NONE,
		RevocationChecks:                windows.WTD_REVOKE_NONE,
		UnionChoice:                     windows.WTD_CHOICE_FILE,
		StateAction:                     windows.WTD_STATEACTION_VERIFY,
		FileOrCatalogOrBlobOrSgnrOrCert: unsafe.Pointer(file),
		ProvFlags:                       windows.WTD_REVOCATION_CHECK_NONE | windows.WTD_CACHE_ONLY_URL_RETRIEVAL,
	}
	verifyErr := windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, data)
	defer func() {
		data.StateAction = windows.WTD_STATEACTION_CLOSE
		windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, data)
	}()
	if verifyErr != nil {
		return "", "", fmt.Errorf("WinVerifyTrust: %w", verifyErr)
	}
	provData, _, _ := procProvDataFromStateData.Call(uintptr(data.StateData))
	if provData == 0 {
		return "", "", errors.New("no provider data in the trust state")
	}
	signerPtr, _, _ := procProvSignerFromChain.Call(provData, 0, 0, 0)
	if signerPtr == 0 {
		return "", "", errors.New("no signer in the trust state")
	}
	signer := *(**cryptProviderSgnr)(unsafe.Pointer(&signerPtr))
	if signer.certCount == 0 || signer.certChain == nil || signer.certChain.cert == nil {
		return "", "", errors.New("no signer certificate in the trust state")
	}
	cert := signer.certChain.cert
	return certName(cert, 0), certName(cert, windows.CERT_NAME_ISSUER_FLAG), nil
}

func certName(cert *windows.CertContext, flags uint32) string {
	buf := make([]uint16, 256)
	n := windows.CertGetNameString(cert, windows.CERT_NAME_SIMPLE_DISPLAY_TYPE, flags, nil, &buf[0], uint32(len(buf)))
	if n == 0 {
		return ""
	}
	return windows.UTF16ToString(buf[:n])
}

// Dial connects the user part to the service. It trusts the server end only when SYSTEM owns the
// pipe (D384): without administrator or restore rights no process can name SYSTEM as owner. The
// user part opens the pipe at Identification level, so a server that is not the service cannot act
// as the person.
func Dial() (ClientConn, error) {
	return dialPipe(PipeName, sidSystem)
}

func dialPipe(pipe, owner string) (ClientConn, error) {
	name, err := windows.UTF16PtrFromString(pipe)
	if err != nil {
		return nil, err
	}
	var h windows.Handle
	for try := 0; ; try++ {
		h, err = windows.CreateFile(name, pipeClientAccess, 0, nil, windows.OPEN_EXISTING,
			windows.FILE_FLAG_OVERLAPPED|windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION, 0)
		if err == nil {
			break
		}
		if !errors.Is(err, windows.ERROR_PIPE_BUSY) || try == waitPipeTries {
			return nil, err
		}
		// A busy pipe frees an instance within the exchange timeout of another client.
		if r, _, err := procWaitNamedPipe.Call(uintptr(unsafe.Pointer(name)), uintptr(waitPipeEach.Milliseconds())); r == 0 &&
			!errors.Is(err, windows.ERROR_SEM_TIMEOUT) {
			return nil, err
		}
	}
	if err := checkPipeOwner(h, owner); err != nil {
		windows.CloseHandle(h)
		return nil, err
	}
	return &pipeConn{h: h}, nil
}

func checkPipeOwner(h windows.Handle, want string) error {
	sd, err := windows.GetSecurityInfo(h, windows.SE_KERNEL_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("pipe owner: %w", err)
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	if owner == nil || owner.String() != want {
		return errors.New("the server end is not the service")
	}
	return nil
}
