// Package read holds the reads of the device that the service makes: the hardware fingerprint and the values
// of the published list.
package read

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const fingerprintPrefix = "trustorbit-device:v1:"

var uuidPattern = regexp.MustCompile(`^[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}$`)

type HardwareFingerprintInput struct {
	// UUID is the hardware UUID of the device, empty when the system holds none. A failed read
	// never reaches here: the service stops, so one failed read never gives the device a second ID.
	UUID string
	// FallbackPath keeps the random ID of a device whose UUID is a placeholder. The uninstall
	// leaves it, so a reinstall keeps the ID.
	FallbackPath string
	Random       io.Reader
}

// HardwareFingerprint gives the fingerprint of the device: a SHA-256 of a fixed prefix and the hardware UUID, so a
// reinstall keeps the device and the raw UUID never leaves it. A missing or placeholder UUID gets
// 32 random bytes, drawn once and kept, so machines with a shared placeholder get IDs of their own.
func HardwareFingerprint(in HardwareFingerprintInput) (string, error) {
	uuid := strings.ToUpper(strings.TrimSpace(in.UUID))
	if uuidPattern.MatchString(uuid) && !placeholderUUID(uuid) {
		return hashID(uuid), nil
	}
	seed, err := fallbackSeed(in.FallbackPath, in.Random)
	if err != nil {
		return "", err
	}
	return hashID(seed), nil
}

func hashID(source string) string {
	sum := sha256.Sum256([]byte(fingerprintPrefix + source))
	return hex.EncodeToString(sum[:])
}

var seedPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// fallbackSeed reads the kept random bytes, or draws and keeps them. A kept file that is not 32
// bytes of hex fails: drawing again would give the device a second ID.
func fallbackSeed(path string, random io.Reader) (string, error) {
	text, err := os.ReadFile(path)
	if err == nil {
		seed := strings.TrimSpace(string(text))
		if !seedPattern.MatchString(seed) {
			return "", errors.New("the kept hardware fingerprint file is not 32 bytes of hex")
		}
		return seed, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	if random == nil {
		random = rand.Reader
	}
	raw := make([]byte, 32)
	if _, err := io.ReadFull(random, raw); err != nil {
		return "", err
	}
	seed := hex.EncodeToString(raw)
	if err := writeOnce(path, seed); err != nil {
		return "", err
	}
	return seed, nil
}

// writeOnce writes the file under a temporary name and moves it into place, so a crash never
// leaves half a seed.
func writeOnce(path, seed string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".device-id-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.WriteString(seed + "\n"); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
