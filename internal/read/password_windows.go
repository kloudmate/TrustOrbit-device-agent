package read

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/kloudmate/trustorbit-device-agent/internal/report"
)

// deviceLockKey holds the DeviceLock policies that an MDM server sets.
const deviceLockKey = `HKLM\SOFTWARE\Microsoft\PolicyManager\current\device\DeviceLock`

// accountsTimeout bounds the read of the local account policy.
const accountsTimeout = 10 * time.Second

// accountsView reads the account policy of the local security database.
type accountsView interface {
	// minPasswordLength gives usrmod0_min_passwd_len of NetUserModalsGet at level 0.
	minPasswordLength(ctx context.Context) (uint64, error)
}

// passwordPolicy reads the minimum password length that Windows enforces for local sign-in: the
// effective local policy, which holds a domain policy that applies, and the DeviceLock policy of
// an MDM server. The longer one wins, and no policy is 0. One source that cannot be read makes
// the value null, as the other alone could be shorter than what the device enforces.
func passwordPolicy(ctx context.Context, sys systemView) lengthRead {
	local, err := sys.accounts.minPasswordLength(ctx)
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return lengthRead{cause: "netapi_timeout"}
	case err != nil:
		return lengthRead{cause: "netapi_call"}
	case local > report.MaxPasswordMinLength:
		return lengthRead{cause: "netapi_value"}
	}
	mdm, cause := deviceLockLength(sys.registry)
	if cause != "" {
		return lengthRead{cause: cause}
	}
	n := max(int(local), mdm)
	return lengthRead{length: &n}
}

// deviceLockLength reads MinDevicePasswordLength. It applies only while DevicePasswordEnabled is
// 0, which turns the device lock on; its absence is 1, off.
func deviceLockLength(reg registryView) (int, string) {
	enabled, err := reg.integerValue(deviceLockKey, "DevicePasswordEnabled")
	if errors.Is(err, registry.ErrNotExist) {
		return 0, ""
	}
	if err != nil {
		return 0, "devicelock_read"
	}
	if enabled != 0 {
		return 0, ""
	}
	n, err := reg.integerValue(deviceLockKey, "MinDevicePasswordLength")
	if errors.Is(err, registry.ErrNotExist) {
		return 0, ""
	}
	if err != nil {
		return 0, "devicelock_read"
	}
	if n > report.MaxPasswordMinLength {
		return 0, "devicelock_value"
	}
	return int(n), ""
}

var procNetUserModalsGet = windows.NewLazySystemDLL("netapi32.dll").NewProc("NetUserModalsGet")

// userModalsInfo0 is USER_MODALS_INFO_0: the minimum length, then four values that are not read.
type userModalsInfo0 struct {
	minPasswdLen uint32
	_            [4]uint32
}

// liveAccounts reads the policy with call, which is userModalsMinLength on a device.
type liveAccounts struct {
	call    func() (uint64, error)
	timeout time.Duration
	// busy holds while a call runs, so a call that hangs past its bound is never joined by more.
	busy *atomic.Bool
}

func newLiveAccounts(call func() (uint64, error), timeout time.Duration) liveAccounts {
	return liveAccounts{call: call, timeout: timeout, busy: new(atomic.Bool)}
}

// errCallBusy is an earlier call that still runs past its bound.
var errCallBusy = fmt.Errorf("an earlier call still runs: %w", context.DeadlineExceeded)

// minPasswordLength runs the call on its own goroutine, as it takes no deadline. A call past the
// bound is left to end by itself, and its answer is dropped.
func (a liveAccounts) minPasswordLength(ctx context.Context) (uint64, error) {
	if !a.busy.CompareAndSwap(false, true) {
		return 0, errCallBusy
	}
	ctx, cancel := context.WithTimeout(ctx, a.timeout)
	defer cancel()
	type answer struct {
		n   uint64
		err error
	}
	done := make(chan answer, 1)
	go func() {
		defer a.busy.Store(false)
		n, err := a.call()
		done <- answer{n, err}
	}()
	select {
	case got := <-done:
		return got.n, got.err
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}

// userModalsMinLength reads the policy of the local computer: a null server name.
func userModalsMinLength() (uint64, error) {
	// Call panics on a missing DLL or procedure, so Find turns that into an error first.
	if err := procNetUserModalsGet.Find(); err != nil {
		return 0, err
	}
	var buf *byte
	status, _, _ := procNetUserModalsGet.Call(0, 0, uintptr(unsafe.Pointer(&buf)))
	if status != 0 {
		return 0, fmt.Errorf("NetUserModalsGet status %d", status)
	}
	if buf == nil {
		return 0, errors.New("NetUserModalsGet gave no buffer")
	}
	info := *(*userModalsInfo0)(unsafe.Pointer(buf))
	if err := windows.NetApiBufferFree(buf); err != nil {
		return 0, err
	}
	return uint64(info.minPasswdLen), nil
}
