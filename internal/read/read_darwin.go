package read

import (
	"context"
	"errors"
	"os/exec"
	"regexp"
	"time"

	"golang.org/x/sys/unix"

	"github.com/kloudmate/trustorbit-device-agent/internal/report"
)

// FallbackIDPath keeps the random device ID of a laptop with a placeholder UUID.
const FallbackIDPath = "/Library/Application Support/TrustOrbit/device-id"

const commandTimeout = 10 * time.Second

var ioregDevicePattern = regexp.MustCompile(`<class IOPlatformExpertDevice\b`)

var ioregUUIDPattern = regexp.MustCompile(`"IOPlatformUUID" = "([0-9A-Fa-f-]{36})"`)

// PlatformUUID reads IOPlatformUUID, the hardware UUID of the Mac. It gives an empty UUID when
// the Mac holds none, and an error when ioreg fails.
func PlatformUUID(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice").Output()
	if err != nil {
		return "", err
	}
	return ioregUUID(out)
}

func ioregUUID(out []byte) (string, error) {
	if !ioregDevicePattern.Match(out) {
		return "", errors.New("ioreg gave no platform device")
	}
	m := ioregUUIDPattern.FindSubmatch(out)
	if m == nil {
		return "", nil
	}
	return string(m[1]), nil
}

// Read reads the values of the published list. A value that this build does not read stays null,
// so it goes on notRead.
func Read(_ context.Context, _ Input) (Output, error) {
	osValue, err := readOS()
	if err != nil {
		return Output{}, err
	}
	return Output{Reads: report.Reads{OS: osValue}}, nil
}

func readOS() (report.OS, error) {
	version, err := unix.Sysctl("kern.osproductversion")
	if err != nil {
		return report.OS{}, err
	}
	build, err := unix.Sysctl("kern.osversion")
	if err != nil {
		return report.OS{}, err
	}
	// hw.optional.arm64 holds on Apple silicon, also for a process under Rosetta.
	arch := report.X64
	if arm, err := unix.SysctlUint32("hw.optional.arm64"); err == nil && arm == 1 {
		arch = report.ARM64
	}
	return report.OS{Family: report.MacOS, Version: version, Build: build, Arch: arch}, nil
}
