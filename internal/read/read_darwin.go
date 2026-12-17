package read

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"time"

	"golang.org/x/sys/unix"

	"github.com/kloudmate/trustorbit-device-agent/internal/report"
)

// FallbackIDPath keeps the random hardware fingerprint of a device with a placeholder UUID.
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

// Read reads the values of the published list. A value that cannot be read stays null, so it goes
// on notRead. Only a failed read of the system fails the whole read. Root reads the person's own
// files at any time, so the Mac keeps no person values.
func Read(ctx context.Context, in Input) (Output, error) {
	osValue, err := readOS()
	if err != nil {
		return Output{}, err
	}
	reads := readValues(ctx, liveMac{}, in.Person)
	reads.OS = osValue
	return Output{Reads: reads}, nil
}

// liveMac reads the Mac itself.
type liveMac struct{}

// maxCommandOutput bounds what a program may print. The reads expect a few KiB.
const maxCommandOutput = 1 << 20

func (liveMac) command(ctx context.Context, path string, args ...string) (commandResult, error) {
	ctx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	var out boundedBuffer
	cmd.Stdout = &out
	err := cmd.Run()
	var exit *exec.ExitError
	switch {
	case out.over:
		return commandResult{}, errors.New("program output passes its bound")
	case errors.As(err, &exit) && ctx.Err() == nil:
		return commandResult{stdout: out.buf.Bytes(), exit: exit.ExitCode()}, nil
	case err != nil:
		return commandResult{}, err
	}
	return commandResult{stdout: out.buf.Bytes()}, nil
}

type boundedBuffer struct {
	buf  bytes.Buffer
	over bool
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	if b.buf.Len()+len(p) > maxCommandOutput {
		b.over = true
		return 0, errors.New("program output passes its bound")
	}
	return b.buf.Write(p)
}

// readFile opens without blocking and reads only a regular file, so a pipe that a person puts in
// their own preferences never holds the service.
func (liveMac) readFile(path string, limit int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", filepath.Base(path))
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s passes its bound", filepath.Base(path))
	}
	return data, nil
}

func (liveMac) readDir(path string) ([]fs.DirEntry, error) {
	return os.ReadDir(path)
}

func (liveMac) account(uid string) (macAccount, error) {
	u, err := user.LookupId(uid)
	if err != nil {
		return macAccount{}, err
	}
	return macAccount{name: u.Username, home: u.HomeDir}, nil
}

func (liveMac) hardwareUUID(ctx context.Context) (string, error) {
	return PlatformUUID(ctx)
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
