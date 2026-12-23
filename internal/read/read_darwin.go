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

// FallbackIDPath keeps the random seed of the hardware fingerprint of a device with a
// placeholder UUID.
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
	osValue, err := SystemOS()
	if err != nil {
		return Output{}, err
	}
	out := readOutput(ctx, liveMac{}, in)
	out.Reads.OS = osValue
	return out, nil
}

// readOutput reads each value of the published list but the system.
func readOutput(ctx context.Context, sys macSystem, in Input) Output {
	reads := readValues(ctx, sys, in)
	policy := passwordPolicy(ctx, sys)
	reads.PasswordMinLength = policy.length
	return Output{Reads: reads, Unread: policy.unread()}
}

// liveMac reads the Mac itself.
type liveMac struct{}

// maxCommandOutput bounds what a program may print. The reads expect a few KiB.
const maxCommandOutput = 1 << 20

func (m liveMac) command(ctx context.Context, path string, args ...string) (commandResult, error) {
	return m.run(ctx, program{path: path, args: args})
}

// program is one run of a program by its absolute path, with its standard input.
type program struct {
	path  string
	args  []string
	stdin []byte
	// combined takes standard error into the output too.
	combined bool
}

func (liveMac) run(ctx context.Context, p program) (commandResult, error) {
	ctx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, p.path, p.args...)
	cmd.Stdin = bytes.NewReader(p.stdin)
	var out boundedBuffer
	cmd.Stdout = &out
	if p.combined {
		cmd.Stderr = &out
	}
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

// convertPlist runs plutil over the bytes on its standard input.
func (m liveMac) convertPlist(ctx context.Context, data []byte) ([]byte, error) {
	out, err := m.run(ctx, program{path: "/usr/bin/plutil", args: []string{"-convert", "xml1", "-o", "-", "-"}, stdin: data})
	if err != nil {
		return nil, err
	}
	if out.exit != 0 {
		return nil, fmt.Errorf("plutil exited %d", out.exit)
	}
	return out.stdout, nil
}

// readFile opens without blocking and reads only a regular file, so a pipe that a person puts in
// their own preferences never holds the service.
func (liveMac) readFile(path string, limit int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	return readRegular(f, limit)
}

// readPersonFile opens each folder from the home down, then the file, with O_NOFOLLOW. So the read
// as root never follows a link that the person placed, at any level below the home.
func (liveMac) readPersonFile(file personFile, limit int64) ([]byte, error) {
	if len(file.rel) == 0 {
		return nil, errors.New("no file below the home")
	}
	dir, err := unix.Open(file.home, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, pathError(file.home, err)
	}
	for _, name := range file.rel[:len(file.rel)-1] {
		next, err := unix.Openat(dir, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		unix.Close(dir)
		if err != nil {
			return nil, pathError(name, err)
		}
		dir = next
	}
	name := file.rel[len(file.rel)-1]
	fd, err := unix.Openat(dir, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	unix.Close(dir)
	if err != nil {
		return nil, pathError(name, err)
	}
	return readRegular(os.NewFile(uintptr(fd), name), limit)
}

// pathError keeps fs.ErrNotExist visible to the caller, and names only the last part of the path.
func pathError(path string, err error) error {
	return &fs.PathError{Op: "open", Path: filepath.Base(path), Err: err}
}

func readRegular(f *os.File, limit int64) ([]byte, error) {
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", filepath.Base(f.Name()))
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s passes its bound", filepath.Base(f.Name()))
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

// SystemOS reads the name, version, build and architecture of the system.
func SystemOS() (report.OS, error) {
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
