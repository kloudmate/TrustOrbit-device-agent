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

var ioregUUIDPattern = regexp.MustCompile(`"IOPlatformUUID" = "([0-9A-Fa-f-]{36})"`)

// PlatformUUID reads IOPlatformUUID, the hardware UUID of the Mac.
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
	m := ioregUUIDPattern.FindSubmatch(out)
	if m == nil {
		return "", errors.New("ioreg gave no IOPlatformUUID")
	}
	return string(m[1]), nil
}

// Read reads the values of the published list. A value that this build does not read stays null,
// so it goes on notRead.
func Read(_ context.Context) (report.Reads, error) {
	osValue, err := readOS()
	if err != nil {
		return report.Reads{}, err
	}
	return report.Reads{OS: osValue}, nil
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
