// Package store keeps the secrets of the service: the device token with its enrollment, and the
// device key. Only the service reads them. No call of the local channel returns them.
package store

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"time"

	"github.com/kloudmate/trustorbit-device-agent/internal/read"
	"github.com/kloudmate/trustorbit-device-agent/internal/region"
)

// Item names one secret of the store.
type Item string

const (
	ItemDeviceToken Item = "device-token"
	ItemDeviceKey   Item = "device-key"
)

var (
	// ErrNotFound is the answer of a vault that holds no such item.
	ErrNotFound = errors.New("item not found")
	// ErrUnreadable is the answer of a vault whose item exists but cannot be read, such as a
	// keychain item after an unsigned rebuild.
	ErrUnreadable = errors.New("item unreadable")
)

// Vault is the secret store of the system: the System keychain on macOS, DPAPI as LocalSystem on
// Windows.
type Vault interface {
	Read(item Item) ([]byte, error)
	Write(item Item, secret []byte) error
	Remove(item Item) error
}

const maxItemBytes = 16 << 10

// Enrollment is what the service keeps from the sign-in of the device, with the progress of its
// reports.
type Enrollment struct {
	DeviceToken      string `json:"deviceToken"`
	Region           string `json:"region"`
	OrganizationID   string `json:"organizationId"`
	OrganizationName string `json:"organizationName"`
	DeviceID         string `json:"deviceId"`
	DeviceName       string `json:"deviceName"`
	// LocalAccount is the local account that signed the device in: a uid on macOS, a SID on Windows.
	LocalAccount string `json:"localAccount"`
	// PersonValues are the last values read from the settings of that account. They belong to the
	// enrollment, so a new sign-in never carries the values of another person.
	PersonValues read.PersonValues `json:"personValues"`
	// SessionLock is the screen lock that the user part last read in the session of that account.
	SessionLock   *read.SessionLock `json:"sessionLock,omitempty"`
	IntervalHours int               `json:"intervalHours"`
	LatestVersion string            `json:"latestVersion"`
	LastReportAt  time.Time         `json:"lastReportAt"`
	LastReadsKey  string            `json:"lastReadsKey"`
	// FailingChecks are those of the last report answer, nil when it named none.
	FailingChecks []region.FailingCheck `json:"failingChecks"`
	// SigningOut says that the person asked to sign out and the region has not confirmed it yet. The
	// token stays until it does, also over a restart.
	SigningOut bool `json:"signingOut,omitempty"`
	// HoldUntil is the end of the last wait that the region asked for, so a restart keeps it.
	HoldUntil time.Time `json:"holdUntil"`
	// RecentReports are the times of the reports sent within the last hour, so a restart keeps the
	// budget of Check now.
	RecentReports []time.Time `json:"recentReports,omitempty"`
}

// Identity is what the service keeps for the life of the install.
type Identity struct {
	PrivateKey ed25519.PrivateKey `json:"privateKey"`
	// TickSecond is the second of the hour at which the service reads, drawn once.
	TickSecond int `json:"tickSecond"`
}

type Store struct {
	vault Vault
}

func New(vault Vault) *Store {
	return &Store{vault: vault}
}

// Enrollment gives the enrollment, or nil when the device is not signed in. An unreadable item
// counts as no token: the store removes it, so the next sign-in can store a new one.
func (s *Store) Enrollment() (*Enrollment, error) {
	var e Enrollment
	found, err := s.load(ItemDeviceToken, &e)
	if err != nil || !found {
		return nil, err
	}
	if e.DeviceToken == "" {
		return nil, s.remove(ItemDeviceToken)
	}
	return &e, nil
}

func (s *Store) SaveEnrollment(e Enrollment) error {
	return s.save(ItemDeviceToken, e)
}

// DropEnrollment removes the device token with the values of its person, after the region refused
// it or confirmed its sign-out.
func (s *Store) DropEnrollment() error {
	return s.remove(ItemDeviceToken)
}

// Identity gives the device key and the tick second, and makes both at the first start. An
// unreadable identity is replaced: the region accepts a new key from the person of the device.
func (s *Store) Identity(random io.Reader) (Identity, error) {
	var id Identity
	found, err := s.load(ItemDeviceKey, &id)
	if err != nil {
		return Identity{}, err
	}
	if found && len(id.PrivateKey) == ed25519.PrivateKeySize && id.TickSecond >= 0 && id.TickSecond < 3600 {
		return id, nil
	}
	_, key, err := ed25519.GenerateKey(random)
	if err != nil {
		return Identity{}, err
	}
	second, err := rand.Int(random, big.NewInt(3600))
	if err != nil {
		return Identity{}, err
	}
	id = Identity{PrivateKey: key, TickSecond: int(second.Int64())}
	if err := s.save(ItemDeviceKey, id); err != nil {
		return Identity{}, err
	}
	return id, nil
}

func (s *Store) load(item Item, into any) (bool, error) {
	secret, err := s.vault.Read(item)
	switch {
	case errors.Is(err, ErrNotFound):
		return false, nil
	case errors.Is(err, ErrUnreadable):
		// The item counts as none even when the system refuses to remove it, so the service still
		// starts. The next write of that item then fails, and the caller logs it.
		_ = s.remove(item)
		return false, nil
	case err != nil:
		return false, err
	}
	if len(secret) > maxItemBytes || json.Unmarshal(secret, into) != nil {
		return false, s.remove(item)
	}
	return true, nil
}

func (s *Store) save(item Item, value any) error {
	secret, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if len(secret) > maxItemBytes {
		return fmt.Errorf("item %s passes its size bound", item)
	}
	return s.vault.Write(item, secret)
}

func (s *Store) remove(item Item) error {
	if err := s.vault.Remove(item); err != nil && !errors.Is(err, ErrNotFound) {
		return err
	}
	return nil
}
