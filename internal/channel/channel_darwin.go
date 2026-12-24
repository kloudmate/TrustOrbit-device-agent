package channel

/*
#cgo LDFLAGS: -framework Security -framework CoreFoundation
#include <stdlib.h>
#include <stdint.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <libproc.h>
#include <bsm/libbsm.h>
#include <Security/Security.h>

// The hardened runtime flag of the dynamic code signing status (CS_RUNTIME of cs_blobs.h).
#define AGENT_CS_RUNTIME 0x00010000

static int peer_uid(int fd, uid_t *uid) {
	gid_t gid;
	return getpeereid(fd, uid, &gid);
}

static int peer_audit(int fd, audit_token_t *tok) {
	socklen_t n = sizeof(*tok);
	return getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, tok, &n);
}

static int audit_path(audit_token_t *tok, char *buf, uint32_t n) {
	return proc_pidpath_audittoken(tok, buf, n);
}

// check_code checks the process of the audit token against the requirement, and reads whether it
// runs with the hardened runtime. The audit token names one process instance, so a pid that a new
// process reuses cannot pass in place of the old one.
static OSStatus check_code(audit_token_t *tok, const char *req, int *runtime) {
	*runtime = 0;
	CFDataRef data = CFDataCreate(NULL, (const UInt8 *)tok, sizeof(*tok));
	if (data == NULL) return errSecAllocate;
	const void *keys[] = { kSecGuestAttributeAudit };
	const void *vals[] = { data };
	CFDictionaryRef attrs = CFDictionaryCreate(NULL, keys, vals, 1,
		&kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	if (attrs == NULL) {
		CFRelease(data);
		return errSecAllocate;
	}
	SecCodeRef code = NULL;
	OSStatus st = SecCodeCopyGuestWithAttributes(NULL, attrs, kSecCSDefaultFlags, &code);
	CFRelease(attrs);
	CFRelease(data);
	if (st != errSecSuccess) return st;

	CFStringRef text = CFStringCreateWithCString(NULL, req, kCFStringEncodingUTF8);
	if (text == NULL) {
		CFRelease(code);
		return errSecAllocate;
	}
	SecRequirementRef r = NULL;
	st = SecRequirementCreateWithString(text, kSecCSDefaultFlags, &r);
	CFRelease(text);
	if (st == errSecSuccess) {
		st = SecCodeCheckValidity(code, kSecCSDefaultFlags, r);
		CFRelease(r);
	}
	if (st == errSecSuccess) {
		CFDictionaryRef info = NULL;
		st = SecCodeCopySigningInformation((SecStaticCodeRef)code, kSecCSDynamicInformation, &info);
		if (st == errSecSuccess) {
			CFNumberRef status = CFDictionaryGetValue(info, kSecCodeInfoStatus);
			uint32_t flags = 0;
			if (status != NULL && CFNumberGetValue(status, kCFNumberSInt32Type, &flags)) {
				*runtime = (flags & AGENT_CS_RUNTIME) != 0;
			}
			CFRelease(info);
		}
	}
	CFRelease(code);
	return st;
}
*/
import "C"

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
	"unsafe"
)

const (
	SocketPath = "/var/run/com.kloudmate.trustorbit.agent/agent.sock"
	// UserPartPath is the user part inside the app, which root owns with mode 0755.
	UserPartPath = "/Applications/TrustOrbit Agent.app/Contents/MacOS/TrustOrbit Agent"
	dialTimeout  = 5 * time.Second
)

// serviceSigner is the signer rule that the user part applies to the server end. The release sets
// it at link time, and a test build names its test identity.
var serviceSigner string

// InstalledRules gives the rules of the installed user part. The kernel reports resolved paths, so
// the rule holds the resolved path too.
func InstalledRules() Rules {
	path, err := filepath.EvalSymlinks(UserPartPath)
	if err != nil {
		return Rules{UserPartPath: UserPartPath}
	}
	return Rules{UserPartPath: path}
}

type unixListener struct {
	ln *net.UnixListener
}

// Listen serves the socket in a folder that root owns with mode 0755, so no other account can
// replace the socket. The socket itself takes any local account: the peer check decides.
func Listen() (Listener, error) {
	dir := filepath.Dir(SocketPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, errors.New("the socket folder is not a folder")
	}
	if err := os.Chown(dir, 0, 0); err != nil {
		return nil, err
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		return nil, err
	}
	if err := os.Remove(SocketPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: SocketPath, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(SocketPath, 0o666); err != nil {
		ln.Close()
		return nil, err
	}
	return &unixListener{ln: ln}, nil
}

func (l *unixListener) Accept() (Conn, error) {
	conn, err := l.ln.AcceptUnix()
	if err != nil {
		return nil, err
	}
	return &serverConn{UnixConn: conn}, nil
}

func (l *unixListener) Close() error { return l.ln.Close() }

type serverConn struct {
	*net.UnixConn
}

func (c *serverConn) Peer() (Peer, error) {
	f, err := readFacts(c.UnixConn, userPartSigner)
	if err != nil {
		return Peer{}, err
	}
	console, err := consoleAccount()
	if err != nil {
		return Peer{}, err
	}
	return Peer{
		Account:        strconv.FormatUint(uint64(f.uid), 10),
		ConsoleAccount: console,
		Path:           f.path,
		SignatureErr:   f.signatureErr,
	}, nil
}

// Dial connects the user part to the service. It trusts the server end only when it runs as root
// and its signature meets the rule of the service.
func Dial() (ClientConn, error) {
	conn, err := net.DialTimeout("unix", SocketPath, dialTimeout)
	if err != nil {
		return nil, err
	}
	unixConn := conn.(*net.UnixConn)
	f, err := readFacts(unixConn, serviceSigner)
	if err != nil {
		conn.Close()
		return nil, err
	}
	if f.uid != 0 {
		conn.Close()
		return nil, errors.New("the server end does not run as root")
	}
	if f.signatureErr != nil {
		conn.Close()
		return nil, fmt.Errorf("the server end fails the signer rule: %w", f.signatureErr)
	}
	return unixConn, nil
}

type facts struct {
	uid          uint32
	path         string
	signatureErr error
}

// readFacts reads the peer of a socket from the kernel and the code signing service.
func readFacts(conn *net.UnixConn, requirement string) (facts, error) {
	if requirement == "" {
		return facts{}, errors.New("the signer rule is empty")
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return facts{}, err
	}
	var f facts
	var inner error
	err = raw.Control(func(fd uintptr) {
		var uid C.uid_t
		if C.peer_uid(C.int(fd), &uid) != 0 {
			inner = errors.New("getpeereid failed")
			return
		}
		var tok C.audit_token_t
		if C.peer_audit(C.int(fd), &tok) != 0 {
			inner = errors.New("LOCAL_PEERTOKEN failed")
			return
		}
		buf := make([]byte, C.PROC_PIDPATHINFO_MAXSIZE)
		if n := C.audit_path(&tok, (*C.char)(unsafe.Pointer(&buf[0])), C.uint32_t(len(buf))); n > 0 {
			f.path = string(buf[:n])
		}
		req := C.CString(requirement)
		defer C.free(unsafe.Pointer(req))
		var runtime C.int
		switch st := C.check_code(&tok, req, &runtime); {
		case st != C.errSecSuccess:
			f.signatureErr = fmt.Errorf("OSStatus %d", int32(st))
		case runtime == 0:
			// Without the hardened runtime, a process of the same account can inject code into the
			// genuine binary.
			f.signatureErr = errors.New("no hardened runtime")
		}
		f.uid = uint32(uid)
	})
	if err != nil {
		return facts{}, err
	}
	return f, inner
}

// consoleAccount is the owner of /dev/console: the person at the screen. Root owns it at the login
// window, when nobody is at the console.
func consoleAccount() (string, error) {
	info, err := os.Stat("/dev/console")
	if err != nil {
		return "", err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return "", errors.New("no owner of the console")
	}
	if stat.Uid == 0 {
		return "", nil
	}
	return strconv.FormatUint(uint64(stat.Uid), 10), nil
}
