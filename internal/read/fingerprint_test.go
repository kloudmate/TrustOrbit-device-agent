package read

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"testing"
)

const realUUID = "4a1b2c3d-5e6f-4a7b-8c9d-0e1f2a3b4c5d"

var idPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

func TestHardwareFingerprintOfAHardwareUUID(t *testing.T) {
	dir := t.TempDir()
	a, err := HardwareFingerprint(HardwareFingerprintInput{UUID: realUUID, FallbackPath: filepath.Join(dir, "device-id")})
	if err != nil {
		t.Fatal(err)
	}
	b, err := HardwareFingerprint(HardwareFingerprintInput{UUID: "  4A1B2C3D-5E6F-4A7B-8C9D-0E1F2A3B4C5D\n", FallbackPath: filepath.Join(dir, "device-id")})
	if err != nil {
		t.Fatal(err)
	}
	if !idPattern.MatchString(a) || a != b {
		t.Errorf("ids %s and %s, want one SHA-256 for one UUID", a, b)
	}
	if a == hashID(realUUID) || bytes.Contains([]byte(a), []byte("4a1b2c3d")) {
		t.Error("the ID is not the hash of the prefix and the upper-case UUID")
	}
	if _, err := os.Stat(filepath.Join(dir, "device-id")); !errors.Is(err, os.ErrNotExist) {
		t.Error("a real UUID wrote a fallback file")
	}
}

// A placeholder UUID and two cloned UUIDs give devices of their own, and a reinstall keeps the
// fallback ID.
func TestPlaceholderAndClonedUUIDs(t *testing.T) {
	ids := map[string]bool{}
	for _, uuid := range []string{
		"03000200-0400-0500-0006-000700080009",
		"03000200-0400-0500-0006-000700080009",
		"00000000-0000-0000-0000-000000000000",
		"FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF",
		"not settable",
		"",
	} {
		path := filepath.Join(t.TempDir(), "TrustOrbit", "device-id")
		id, err := HardwareFingerprint(HardwareFingerprintInput{UUID: uuid, FallbackPath: path})
		if err != nil {
			t.Fatal(err)
		}
		if ids[id] {
			t.Errorf("uuid %q gave the ID of another device", uuid)
		}
		ids[id] = true
		again, err := HardwareFingerprint(HardwareFingerprintInput{UUID: uuid, FallbackPath: path})
		if err != nil || again != id {
			t.Errorf("uuid %q: a reinstall gave %s, want %s (%v)", uuid, again, id, err)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Errorf("uuid %q: fallback file: %v", uuid, err)
			continue
		}
		// Windows has no mode bits: the ACL of the store folder guards the file there.
		if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
			t.Errorf("uuid %q: fallback file mode %v", uuid, info.Mode().Perm())
		}
	}
}

func TestBrokenFallbackFileFails(t *testing.T) {
	path := filepath.Join(t.TempDir(), "device-id")
	if err := os.WriteFile(path, []byte("short\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := HardwareFingerprint(HardwareFingerprintInput{UUID: "", FallbackPath: path}); err == nil {
		t.Error("a broken fallback file gave an ID")
	}
}
