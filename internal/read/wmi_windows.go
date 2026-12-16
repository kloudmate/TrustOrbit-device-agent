package read

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"runtime"
	"time"

	ole "github.com/go-ole/go-ole"
	"github.com/go-ole/go-ole/oleutil"
	"golang.org/x/sys/windows"
)

const (
	volumeEncryptionNamespace = `root\CIMV2\Security\MicrosoftVolumeEncryption`
	securityCenterNamespace   = `root\SecurityCenter2`
	// wmiTimeout bounds one WMI read. A hung provider leaves its field null, not the whole report.
	wmiTimeout = 30 * time.Second
	// maxAntivirusProducts bounds the products that Security Center lists.
	maxAntivirusProducts = 64
	// authenticationPacketPrivacy is the level that the volume encryption provider asks for.
	authenticationPacketPrivacy = 6
	sFalse                      = 1
)

// errNoVolume says that WMI lists no encryptable volume for the system drive.
var errNoVolume = errors.New("no encryptable volume for the system drive")

// wmiView reads the WMI answers of the published list.
type wmiView interface {
	// protectionStatus gives ProtectionStatus of GetProtectionStatus for the system drive.
	protectionStatus(ctx context.Context) (uint32, error)
	// antivirusStates gives productState of each AntiVirusProduct of Security Center.
	antivirusStates(ctx context.Context) ([]uint32, error)
}

// diskEncryptionOf maps the protection status of the system drive: 1 is on, 0 is off, and 2 says
// that the status is unknown, for example while the volume is locked.
func diskEncryptionOf(status uint32) *bool {
	switch status {
	case 0:
		return boolOf(false)
	case 1:
		return boolOf(true)
	default:
		return nil
	}
}

// antivirusOf is true when one product is on and up to date. In productState, bits 12 to 15 hold
// the state of the scanner (1 is on) and bits 4 to 7 the state of the signatures (0 is up to
// date). No product is a value: false.
func antivirusOf(states []uint32) bool {
	for _, state := range states {
		if (state>>12)&0xF == 1 && (state>>4)&0xF == 0 {
			return true
		}
	}
	return false
}

func readWMI(ctx context.Context, wmi wmiView) (diskEncryption, antivirus *bool) {
	if status, err := wmi.protectionStatus(ctx); err == nil {
		diskEncryption = diskEncryptionOf(status)
	}
	if states, err := wmi.antivirusStates(ctx); err == nil {
		antivirus = boolOf(antivirusOf(states))
	}
	return diskEncryption, antivirus
}

type liveWMI struct{}

var driveLetterPattern = regexp.MustCompile(`^[A-Z]:$`)

func systemDrive() (string, error) {
	dir, err := windows.GetSystemWindowsDirectory()
	if err != nil {
		return "", err
	}
	if len(dir) < 2 || !driveLetterPattern.MatchString(dir[:2]) {
		return "", errors.New("the system folder is not on a drive letter")
	}
	return dir[:2], nil
}

func (liveWMI) protectionStatus(ctx context.Context) (uint32, error) {
	drive, err := systemDrive()
	if err != nil {
		return 0, err
	}
	var status uint32
	err = withWMI(ctx, volumeEncryptionNamespace, authenticationPacketPrivacy, func(services *ole.IDispatch) error {
		found := false
		err := query(services, fmt.Sprintf("SELECT DeviceID FROM Win32_EncryptableVolume WHERE DriveLetter = '%s'", drive), 1,
			func(volume *ole.IDispatch) error {
				out, err := oleutil.CallMethod(volume, "ExecMethod_", "GetProtectionStatus")
				if err != nil {
					return err
				}
				defer out.Clear()
				params := out.ToIDispatch()
				result, err := uint32Property(params, "ReturnValue")
				if err != nil {
					return err
				}
				if result != 0 {
					return fmt.Errorf("GetProtectionStatus gave %#x", result)
				}
				status, err = uint32Property(params, "ProtectionStatus")
				found = err == nil
				return err
			})
		if err == nil && !found {
			return errNoVolume
		}
		return err
	})
	return status, err
}

func (liveWMI) antivirusStates(ctx context.Context) ([]uint32, error) {
	var states []uint32
	err := withWMI(ctx, securityCenterNamespace, 0, func(services *ole.IDispatch) error {
		return query(services, "SELECT productState FROM AntiVirusProduct", maxAntivirusProducts,
			func(product *ole.IDispatch) error {
				state, err := uint32Property(product, "productState")
				if err != nil {
					return err
				}
				states = append(states, state)
				return nil
			})
	})
	return states, err
}

// withWMI connects to a namespace of the local machine on a thread of its own, and gives up after
// wmiTimeout. The thread then finishes on its own and releases its objects.
func withWMI(ctx context.Context, namespace string, authentication int, use func(services *ole.IDispatch) error) error {
	ctx, cancel := context.WithTimeout(ctx, wmiTimeout)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		done <- connectWMI(namespace, authentication, use)
	}()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func connectWMI(namespace string, authentication int, use func(services *ole.IDispatch) error) error {
	if err := ole.CoInitializeEx(0, ole.COINIT_MULTITHREADED); err != nil {
		var oleErr *ole.OleError
		if !errors.As(err, &oleErr) || oleErr.Code() != sFalse {
			return err
		}
	}
	defer ole.CoUninitialize()
	unknown, err := oleutil.CreateObject("WbemScripting.SWbemLocator")
	if err != nil {
		return err
	}
	defer unknown.Release()
	locator, err := unknown.QueryInterface(ole.IID_IDispatch)
	if err != nil {
		return err
	}
	defer locator.Release()
	if authentication != 0 {
		if err := setAuthentication(locator, authentication); err != nil {
			return err
		}
	}
	connected, err := oleutil.CallMethod(locator, "ConnectServer", ".", namespace)
	if err != nil {
		return err
	}
	defer connected.Clear()
	services := connected.ToIDispatch()
	if authentication != 0 {
		if err := setAuthentication(services, authentication); err != nil {
			return err
		}
	}
	return use(services)
}

func setAuthentication(object *ole.IDispatch, level int) error {
	security, err := oleutil.GetProperty(object, "Security_")
	if err != nil {
		return err
	}
	defer security.Clear()
	set, err := oleutil.PutProperty(security.ToIDispatch(), "AuthenticationLevel", level)
	if err != nil {
		return err
	}
	return set.Clear()
}

// query runs a WQL query and calls each for each object, up to max objects.
func query(services *ole.IDispatch, wql string, max int, each func(object *ole.IDispatch) error) error {
	result, err := oleutil.CallMethod(services, "ExecQuery", wql)
	if err != nil {
		return err
	}
	defer result.Clear()
	set := result.ToIDispatch()
	count, err := uint32Property(set, "Count")
	if err != nil {
		return err
	}
	if int(count) > max {
		return fmt.Errorf("WMI gave %d objects, more than %d", count, max)
	}
	for i := 0; i < int(count); i++ {
		item, err := oleutil.CallMethod(set, "ItemIndex", i)
		if err != nil {
			return err
		}
		err = each(item.ToIDispatch())
		item.Clear()
		if err != nil {
			return err
		}
	}
	return nil
}

func uint32Property(object *ole.IDispatch, name string) (uint32, error) {
	v, err := oleutil.GetProperty(object, name)
	if err != nil {
		return 0, err
	}
	defer v.Clear()
	switch n := v.Value().(type) {
	case int32:
		if n >= 0 {
			return uint32(n), nil
		}
	case uint32:
		return n, nil
	case int64:
		if n >= 0 && n <= 1<<32-1 {
			return uint32(n), nil
		}
	case uint64:
		if n <= 1<<32-1 {
			return uint32(n), nil
		}
	case int16:
		if n >= 0 {
			return uint32(n), nil
		}
	case uint16:
		return uint32(n), nil
	case uint8:
		return uint32(n), nil
	}
	return 0, fmt.Errorf("WMI property %s is not a number", name)
}
