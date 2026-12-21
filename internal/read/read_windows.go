package read

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/kloudmate/trustorbit-device-agent/internal/report"
)

// accounts is shared by every read, so its bound on calls in flight holds across reads.
var accounts = newLiveAccounts(userModalsMinLength, accountsTimeout)

// FallbackIDPath keeps the random seed of the hardware fingerprint of a device with a
// placeholder UUID.
const FallbackIDPath = `C:\ProgramData\TrustOrbit\device-id`

const (
	// rawSMBIOS is the provider signature 'RSMB' of GetSystemFirmwareTable.
	rawSMBIOS = 0x52534D42
	// maxSMBIOSBytes bounds the firmware table. Real tables are a few KiB.
	maxSMBIOSBytes = 1 << 20
)

var procGetSystemFirmwareTable = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetSystemFirmwareTable")

// PlatformUUID reads the UUID of the System Information structure of SMBIOS, the value that
// Win32_ComputerSystemProduct shows. It gives an empty UUID when the firmware holds none, and an
// error when the table cannot be read.
func PlatformUUID(context.Context) (string, error) {
	table, err := firmwareTable()
	if err != nil {
		return "", err
	}
	return smbiosUUID(table)
}

func firmwareTable() ([]byte, error) {
	size, _, err := procGetSystemFirmwareTable.Call(rawSMBIOS, 0, 0, 0)
	if size == 0 {
		return nil, fmt.Errorf("SMBIOS table size: %w", err)
	}
	if size > maxSMBIOSBytes {
		return nil, errors.New("SMBIOS table passes its bound")
	}
	buf := make([]byte, size)
	n, _, err := procGetSystemFirmwareTable.Call(rawSMBIOS, 0, uintptr(unsafe.Pointer(&buf[0])), size)
	if n == 0 || n > size {
		return nil, fmt.Errorf("SMBIOS table: %w", err)
	}
	return buf[:n], nil
}

// smbiosUUID finds the UUID in the RawSMBIOSData that GetSystemFirmwareTable gives: a header of
// 8 bytes, then the structures, each a formatted part followed by strings that end in two NULs.
func smbiosUUID(raw []byte) (string, error) {
	if len(raw) < 8 {
		return "", errors.New("SMBIOS header is short")
	}
	major, minor := raw[1], raw[2]
	length := binary.LittleEndian.Uint32(raw[4:8])
	if uint64(length) > uint64(len(raw)-8) {
		return "", errors.New("SMBIOS table is shorter than its header says")
	}
	data := raw[8 : 8+length]
	for len(data) >= 4 {
		kind, formatted := data[0], int(data[1])
		if formatted < 4 || formatted > len(data) {
			return "", errors.New("SMBIOS structure passes the table")
		}
		if kind == 127 {
			break
		}
		if kind == 1 {
			if formatted < 0x18 {
				return "", nil
			}
			return formatUUID(data[8:24], major > 2 || (major == 2 && minor >= 6)), nil
		}
		end := stringsEnd(data[formatted:])
		if end < 0 {
			return "", errors.New("SMBIOS strings do not end")
		}
		data = data[formatted+end:]
	}
	return "", nil
}

// stringsEnd gives the length of the string set of a structure with its two closing NULs.
func stringsEnd(b []byte) int {
	for i := 0; i+1 < len(b); i++ {
		if b[i] == 0 && b[i+1] == 0 {
			return i + 2
		}
	}
	return -1
}

// formatUUID writes the UUID as Windows shows it. From SMBIOS 2.6 the first three fields are
// little-endian. All FF says the UUID is not present, and all 00 that it is not set: both give no
// UUID.
func formatUUID(b []byte, littleEndian bool) string {
	allZero, allOnes := true, true
	for _, c := range b {
		allZero = allZero && c == 0
		allOnes = allOnes && c == 0xFF
	}
	if allZero || allOnes {
		return ""
	}
	u := append([]byte{}, b...)
	if littleEndian {
		u[0], u[1], u[2], u[3] = u[3], u[2], u[1], u[0]
		u[4], u[5] = u[5], u[4]
		u[6], u[7] = u[7], u[6]
	}
	return fmt.Sprintf("%X-%X-%X-%X-%X", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])
}

// Read reads the values of the published list. A value that cannot be read stays null, so it goes
// on notRead. Only a failed read of the system fails the whole read.
func Read(ctx context.Context, in Input) (Output, error) {
	osValue, err := SystemOS()
	if err != nil {
		return Output{}, err
	}
	out := readOutput(ctx, systemView{registry: liveRegistry{}, wmi: liveWMI{}, accounts: accounts}, in)
	out.Reads.OS = osValue
	return out, nil
}

// readOutput maps the person values of the shared contract to the reads of the person logic and
// back. It leaves the OS to Read.
func readOutput(ctx context.Context, sys systemView, in Input) Output {
	person := personInput{
		person: in.Person,
		kept:   personValues{read: in.Kept.Read, screenLock: in.Kept.ScreenLock},
	}
	reads, kept := readValues(ctx, sys, person)
	policy := passwordPolicy(ctx, sys)
	reads.PasswordMinLength = policy.length
	return Output{
		Reads:  reads,
		Person: PersonValues{Read: kept.read, ScreenLock: kept.screenLock},
		Unread: policy.unread(),
	}
}

// systemView holds the sources of the reads, so tests run over recorded answers.
type systemView struct {
	registry registryView
	wmi      wmiView
	accounts accountsView
}

// readValues reads each value of the published list but the system and the password policy, and
// gives the values of the person to keep.
func readValues(ctx context.Context, sys systemView, in personInput) (report.Reads, personValues) {
	settings := readSettings(sys.registry, in)
	diskEncryption, antivirus := readWMI(ctx, sys.wmi)
	return report.Reads{
		DiskEncryption: diskEncryption,
		ScreenLock:     settings.screenLock,
		AutoUpdates:    settings.autoUpdates,
		Antivirus:      antivirus,
	}, settings.person
}

// versionValues are the values of HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion that make
// the OS of a report, and the native machine of IsWow64Process2.
type versionValues struct {
	Major, Minor uint64
	Build        string
	UBR          uint64
	// Edition is empty when EditionID cannot be read.
	Edition       string
	NativeMachine uint16
}

// SystemOS reads the name, version, build and architecture of the system.
func SystemOS() (report.OS, error) {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE)
	if err != nil {
		return report.OS{}, err
	}
	defer key.Close()
	var v versionValues
	if v.Major, _, err = key.GetIntegerValue("CurrentMajorVersionNumber"); err != nil {
		return report.OS{}, err
	}
	if v.Minor, _, err = key.GetIntegerValue("CurrentMinorVersionNumber"); err != nil {
		return report.OS{}, err
	}
	if v.Build, _, err = key.GetStringValue("CurrentBuildNumber"); err != nil {
		return report.OS{}, err
	}
	if v.UBR, _, err = key.GetIntegerValue("UBR"); err != nil {
		return report.OS{}, err
	}
	// A missing edition is a value that cannot be read: it goes on notRead, and the rest still
	// reports.
	if edition, _, err := key.GetStringValue("EditionID"); err == nil {
		v.Edition = edition
	} else if !errors.Is(err, registry.ErrNotExist) {
		return report.OS{}, err
	}
	// GetNativeSystemInfo gives x64 to an x64 process under emulation on ARM64. IsWow64Process2
	// gives the machine itself.
	var process uint16
	if err := windows.IsWow64Process2(windows.CurrentProcess(), &process, &v.NativeMachine); err != nil {
		return report.OS{}, err
	}
	return osOf(v)
}

const (
	machineAMD64 = 0x8664
	machineARM64 = 0xAA64
)

func osOf(v versionValues) (report.OS, error) {
	if _, err := strconv.ParseUint(v.Build, 10, 32); err != nil {
		return report.OS{}, errors.New("the build number is not a number")
	}
	o := report.OS{
		Family:  report.Windows,
		Version: fmt.Sprintf("%d.%d", v.Major, v.Minor),
		Build:   fmt.Sprintf("%s.%d", v.Build, v.UBR),
	}
	switch v.NativeMachine {
	case machineAMD64:
		o.Arch = report.X64
	case machineARM64:
		o.Arch = report.ARM64
	default:
		return report.OS{}, fmt.Errorf("machine %#x is not on the published list", v.NativeMachine)
	}
	if v.Edition != "" {
		edition := v.Edition
		o.Edition = &edition
	}
	return o, nil
}
