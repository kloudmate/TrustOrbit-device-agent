package store

import (
	"crypto/rand"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/kloudmate/trustorbit-device-agent/internal/read"
	"github.com/kloudmate/trustorbit-device-agent/internal/region"
	"github.com/kloudmate/trustorbit-device-agent/internal/report"
)

type memVault struct {
	items      map[Item][]byte
	unreadable map[Item]bool
}

func newMemVault() *memVault {
	return &memVault{items: map[Item][]byte{}, unreadable: map[Item]bool{}}
}

func (v *memVault) Read(item Item) ([]byte, error) {
	if v.unreadable[item] {
		return nil, ErrUnreadable
	}
	secret, ok := v.items[item]
	if !ok {
		return nil, ErrNotFound
	}
	return secret, nil
}

func (v *memVault) Write(item Item, secret []byte) error {
	v.items[item] = append([]byte{}, secret...)
	v.unreadable[item] = false
	return nil
}

func (v *memVault) Remove(item Item) error {
	if _, ok := v.items[item]; !ok {
		return ErrNotFound
	}
	delete(v.items, item)
	delete(v.unreadable, item)
	return nil
}

func TestEnrollment(t *testing.T) {
	vault := newMemVault()
	s := New(vault)
	if e, err := s.Enrollment(); e != nil || err != nil {
		t.Fatalf("a fresh store gave %v %v", e, err)
	}
	// Failing checks that the last answer did not name stay apart from none failing, and a sign-out
	// that the region has not confirmed outlives a restart.
	for _, want := range []Enrollment{
		{DeviceToken: "us.token", OrganizationID: "org", DeviceID: "itm", LocalAccount: "501", IntervalHours: 24},
		{DeviceToken: "us.token", FailingChecks: []region.FailingCheck{}},
		{DeviceToken: "us.token", FailingChecks: []region.FailingCheck{{CheckID: "chk_2a3b4c5d6e7f8g", Name: "Screen lock"}}, SigningOut: true},
	} {
		if err := s.SaveEnrollment(want); err != nil {
			t.Fatal(err)
		}
		got, err := s.Enrollment()
		if err != nil || got == nil || !reflect.DeepEqual(*got, want) {
			t.Fatalf("enrollment %#v %v, want %#v", got, err, want)
		}
	}
	if err := s.DropEnrollment(); err != nil {
		t.Fatal(err)
	}
	if e, _ := s.Enrollment(); e != nil {
		t.Error("a dropped token came back")
	}
	if err := s.DropEnrollment(); err != nil {
		t.Errorf("dropping no token failed: %v", err)
	}
}

// An unreadable item, as after an unsigned rebuild, counts as no token and is removed, so the next
// sign-in can store a new one.
func TestUnreadableTokenCountsAsNone(t *testing.T) {
	vault := newMemVault()
	s := New(vault)
	if err := s.SaveEnrollment(Enrollment{DeviceToken: "us.token"}); err != nil {
		t.Fatal(err)
	}
	vault.unreadable[ItemDeviceToken] = true
	e, err := s.Enrollment()
	if e != nil || err != nil {
		t.Fatalf("unreadable item gave %v %v", e, err)
	}
	if _, ok := vault.items[ItemDeviceToken]; ok {
		t.Error("the unreadable item stayed")
	}
	vault.items[ItemDeviceToken] = []byte("{broken")
	if e, err := s.Enrollment(); e != nil || err != nil {
		t.Errorf("a broken item gave %v %v", e, err)
	}
}

func TestIdentityIsMadeOnceAndKept(t *testing.T) {
	vault := newMemVault()
	s := New(vault)
	first, err := s.Identity(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if first.TickSecond < 0 || first.TickSecond >= 3600 || len(first.PrivateKey) != 64 {
		t.Fatalf("identity %d %d", first.TickSecond, len(first.PrivateKey))
	}
	again, err := s.Identity(rand.Reader)
	if err != nil || !again.PrivateKey.Equal(first.PrivateKey) || again.TickSecond != first.TickSecond {
		t.Error("a second start drew a new key or tick")
	}
	vault.unreadable[ItemDeviceKey] = true
	renewed, err := s.Identity(rand.Reader)
	if err != nil || renewed.PrivateKey.Equal(first.PrivateKey) {
		t.Errorf("an unreadable key was not replaced: %v", err)
	}
}

type failingVault struct{ memVault }

func (failingVault) Read(Item) ([]byte, error) { return nil, errors.New("keychain read: OSStatus -1") }

func TestVaultFailureIsAnError(t *testing.T) {
	s := New(&failingVault{})
	if _, err := s.Enrollment(); err == nil {
		t.Error("a failed read counted as no token")
	}
}

// The person values are kept with the enrollment, so a reboot keeps them, and a dropped token
// drops them.
func TestPersonValuesAreKeptWithTheEnrollment(t *testing.T) {
	s := New(newMemVault())
	minutes := 10
	want := read.PersonValues{Read: true, ScreenLock: &report.ScreenLock{On: true, Minutes: &minutes}}
	if err := s.SaveEnrollment(Enrollment{DeviceToken: "us.token", LocalAccount: "S-1-5-21-1-2-3-1001", PersonValues: want}); err != nil {
		t.Fatal(err)
	}
	got, err := New(s.vault).Enrollment()
	if err != nil || got == nil || !reflect.DeepEqual(got.PersonValues, want) {
		t.Fatalf("person values after a restart %+v %v", got, err)
	}
	if err := s.DropEnrollment(); err != nil {
		t.Fatal(err)
	}
	if e, _ := s.Enrollment(); e != nil {
		t.Errorf("the person values outlived the token: %+v", e)
	}
}

// The stored names of the person values are part of the store, so a rename in the code never
// loses the kept values of a device.
func TestPersonValuesKeepTheirStoredNames(t *testing.T) {
	vault := newMemVault()
	minutes := 5
	err := New(vault).SaveEnrollment(Enrollment{DeviceToken: "us.token", PersonValues: read.PersonValues{Read: true, ScreenLock: &report.ScreenLock{On: true, Minutes: &minutes}}})
	if err != nil {
		t.Fatal(err)
	}
	want := `"personValues":{"read":true,"screenLock":{"on":true,"minutes":5}}`
	if got := string(vault.items[ItemDeviceToken]); !strings.Contains(got, want) {
		t.Errorf("stored %s, want it to hold %s", got, want)
	}
}

// An enrollment stored by a version that kept whether a password manager was installed still
// loads with its token and its screen lock, so an update signs no device out.
func TestAnEnrollmentWithThePasswordManagerOfAnOlderVersionLoads(t *testing.T) {
	vault := newMemVault()
	vault.items[ItemDeviceToken] = []byte(`{"deviceToken":"us.token","personValues":{"read":true,"screenLock":{"on":true,"minutes":5},"passwordManager":true}}`)
	got, err := New(vault).Enrollment()
	minutes := 5
	want := read.PersonValues{Read: true, ScreenLock: &report.ScreenLock{On: true, Minutes: &minutes}}
	if err != nil || got == nil || got.DeviceToken != "us.token" || !reflect.DeepEqual(got.PersonValues, want) {
		t.Errorf("enrollment %+v %v, want the token and the screen lock", got, err)
	}
}
