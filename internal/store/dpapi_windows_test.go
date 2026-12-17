package store

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

// The tests run the vault under DPAPI of the account that runs them. The service runs it as
// LocalSystem, which Open requires.
func TestDPAPIVaultRoundTrip(t *testing.T) {
	v := dpapiVault{dir: t.TempDir()}
	secret := []byte(`{"deviceToken":"us.SECRETSECRETSECRETSECRETSECRETSECRETSECRE"}`)
	if _, err := v.Read(ItemDeviceToken); !errors.Is(err, ErrNotFound) {
		t.Fatalf("empty store: %v", err)
	}
	if err := v.Write(ItemDeviceToken, secret); err != nil {
		t.Fatal(err)
	}
	got, err := v.Read(ItemDeviceToken)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("read %q %v", got, err)
	}
	if err := v.Write(ItemDeviceToken, []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	if got, err := v.Read(ItemDeviceToken); err != nil || string(got) != `{}` {
		t.Errorf("after an update: %q %v", got, err)
	}
	if _, err := os.Stat(v.path(ItemDeviceToken) + ".tmp"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a temporary file stays: %v", err)
	}
	if err := v.Remove(ItemDeviceToken); err != nil {
		t.Fatal(err)
	}
	if err := v.Remove(ItemDeviceToken); !errors.Is(err, ErrNotFound) {
		t.Errorf("second remove: %v", err)
	}
}

// The file holds a DPAPI blob for the account only: no plain secret, and no machine scope, which
// would let each account of the laptop decrypt it.
func TestDPAPIBlobIsForTheAccountOnly(t *testing.T) {
	v := dpapiVault{dir: t.TempDir()}
	secret := []byte("us.SECRETSECRETSECRETSECRETSECRETSECRETSECRE")
	if err := v.Write(ItemDeviceToken, secret); err != nil {
		t.Fatal(err)
	}
	blob, err := os.ReadFile(v.path(ItemDeviceToken))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(blob, secret) {
		t.Error("the file holds the plain token")
	}
	// DPAPI_BLOB: dwVersion, guidProvider, dwMasterKeyVersion, guidMasterKey, then dwFlags.
	if len(blob) < 44 {
		t.Fatalf("blob of %d bytes", len(blob))
	}
	const cryptprotectLocalMachine = 0x4
	if flags := binary.LittleEndian.Uint32(blob[40:44]); flags&cryptprotectLocalMachine != 0 {
		t.Errorf("the blob has machine scope: flags %#x", flags)
	}
}

func TestDPAPIUnreadableItems(t *testing.T) {
	v := dpapiVault{dir: t.TempDir()}
	if err := v.Write(ItemDeviceKey, []byte(`{"tickSecond":1}`)); err != nil {
		t.Fatal(err)
	}
	key, err := os.ReadFile(v.path(ItemDeviceKey))
	if err != nil {
		t.Fatal(err)
	}
	broken := append([]byte{}, key...)
	broken[len(broken)-1] ^= 0xFF
	cases := map[string][]byte{
		"the blob of another item": key,
		"a changed blob":           broken,
		"an empty file":            {},
		"a file past its bound":    make([]byte, maxBlobBytes+1),
	}
	for name, content := range cases {
		if err := os.WriteFile(v.path(ItemDeviceToken), content, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := v.Read(ItemDeviceToken); !errors.Is(err, ErrUnreadable) {
			t.Errorf("%s: %v, want unreadable", name, err)
		}
	}
	// The store counts an unreadable token as none and removes it.
	s := New(v)
	if e, err := s.Enrollment(); e != nil || err != nil {
		t.Errorf("enrollment %v %v", e, err)
	}
	if _, err := os.Stat(v.path(ItemDeviceToken)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the unreadable item stays: %v", err)
	}
}

func TestCheckFolderSecurity(t *testing.T) {
	cases := map[string]struct {
		sddl string
		ok   bool
	}{
		"the folder of the installer":         {folderSecurity, true},
		"with a deny entry":                   {"O:SYD:P(D;OICI;FA;;;NU)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", true},
		"users may read":                      {"O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FR;;;BU)", true},
		"Administrators own it":               {"O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", false},
		"a person owns it":                    {"O:S-1-5-21-1-2-3-1001D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", false},
		"the ACL inherits from ProgramData":   {"O:SYD:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", false},
		"users may add files":                 {"O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x2;;;BU)", false},
		"users may add folders":               {"O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x4;;;BU)", false},
		"a person may change the ACL":         {"O:SYD:P(A;OICI;FA;;;SY)(A;OICI;WD;;;S-1-5-21-1-2-3-1001)", false},
		"a person may take ownership":         {"O:SYD:P(A;OICI;FA;;;SY)(A;OICI;WO;;;S-1-5-21-1-2-3-1001)", false},
		"a person may delete children":        {"O:SYD:P(A;OICI;FA;;;SY)(A;OICI;0x40;;;S-1-5-21-1-2-3-1001)", false},
		"everyone holds generic write":        {"O:SYD:P(A;OICI;FA;;;SY)(A;OICI;GW;;;WD)", false},
		"the creator owner holds generic all": {"O:SYD:P(A;OICI;FA;;;SY)(A;OICIIO;GA;;;CO)", false},
		"a null ACL":                          {"O:SYD:NO_ACCESS_CONTROL", false},
		"an object entry":                     {"O:SYD:P(A;OICI;FA;;;SY)(OA;;RP;bf967aba-0de6-11d0-a285-00aa003049e2;;BU)", false},
	}
	for name, c := range cases {
		sd, err := windows.SecurityDescriptorFromString(c.sddl)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := checkFolderSecurity(sd) == nil; got != c.ok {
			t.Errorf("%s: passed %v, want %v", name, got, c.ok)
		}
	}
}

// A folder that a person made before the install fails, and the service makes no store in it.
func TestEnsureFolderRefusesAFolderOfAPerson(t *testing.T) {
	dir := t.TempDir()
	if err := ensureFolder(dir); err == nil {
		t.Error("a folder of the account that runs the test passed")
	}
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ensureFolder(file); err == nil {
		t.Error("a file passed as the store folder")
	}
}

func TestOpenNeedsLocalSystem(t *testing.T) {
	account, err := processAccount()
	if err != nil {
		t.Fatal(err)
	}
	if account == sidSystem {
		t.Skip("the test runs as LocalSystem")
	}
	if _, err := Open(); !errors.Is(err, errNotLocalSystem) {
		t.Errorf("the store opened for another account: %v", err)
	}
}

func TestPrepareNeedsLocalSystem(t *testing.T) {
	account, err := processAccount()
	if err != nil {
		t.Fatal(err)
	}
	if account == sidSystem {
		t.Skip("the test runs as LocalSystem")
	}
	if err := Prepare(); !errors.Is(err, errNotLocalSystem) {
		t.Errorf("the store folders were prepared for another account: %v", err)
	}
}
