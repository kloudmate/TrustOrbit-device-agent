package store

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	sidSystem         = "S-1-5-18"
	sidAdministrators = "S-1-5-32-544"
	// folderSecurity is the owner and the protected ACL of the folders of the store: SYSTEM owns
	// them, and only SYSTEM and Administrators get any access. Children inherit the ACL.
	folderSecurity = "O:SYG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
	// maxBlobBytes bounds a file of the store: an item of maxItemBytes with the DPAPI header.
	maxBlobBytes = maxItemBytes + 4<<10
)

// Open opens the store of the service, DPAPI as LocalSystem in %ProgramData%\TrustOrbit\agent. It
// fails unless the service runs as LocalSystem, and unless SYSTEM owns each folder of the store
// with a protected ACL that gives no other account a write. The service then stops.
func Open() (*Store, error) {
	dir, err := prepare()
	if err != nil {
		return nil, err
	}
	return New(dpapiVault{dir: dir}), nil
}

// Prepare makes the folders of the store, or checks the ones that exist, under the same rule as
// Open. The installer runs it as LocalSystem, so a folder that a person made first, or a reparse
// point in its place, fails the install rather than the first start of the service.
func Prepare() error {
	_, err := prepare()
	return err
}

func prepare() (string, error) {
	account, err := processAccount()
	if err != nil {
		return "", err
	}
	if account != sidSystem {
		return "", errNotLocalSystem
	}
	programData, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil {
		return "", err
	}
	dir := programData
	for _, name := range []string{"TrustOrbit", "agent"} {
		dir = filepath.Join(dir, name)
		if err := ensureFolder(dir); err != nil {
			return "", err
		}
	}
	return dir, nil
}

var errNotLocalSystem = errors.New("the token store needs LocalSystem")

func processAccount() (string, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", err
	}
	return user.User.Sid.String(), nil
}

// ensureFolder makes the folder with its owner and ACL when it is missing, and checks a folder
// that exists. It never repairs one: a person who made the folder first could still hold a handle
// to it, so the install must make it again.
func ensureFolder(path string) error {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	attrs, err := windows.GetFileAttributes(name)
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		if err := makeFolder(name); err != nil {
			return err
		}
		attrs, err = windows.GetFileAttributes(name)
	}
	if err != nil {
		return fmt.Errorf("store folder not read: %w", err)
	}
	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || attrs&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return errors.New("the store folder is not a plain folder")
	}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("store folder security not read: %w", err)
	}
	return checkFolderSecurity(sd)
}

func makeFolder(name *uint16) error {
	sd, err := windows.SecurityDescriptorFromString(folderSecurity)
	if err != nil {
		return err
	}
	sa := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	if err := windows.CreateDirectory(name, sa); err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return fmt.Errorf("store folder not made: %w", err)
	}
	return nil
}

// fileDeleteChild is FILE_DELETE_CHILD, which x/sys/windows does not name.
const fileDeleteChild = 0x40

// writeRights are the rights that change a folder, its children or its ACL.
const writeRights = windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA | windows.FILE_WRITE_EA |
	fileDeleteChild | windows.FILE_WRITE_ATTRIBUTES | windows.DELETE | windows.WRITE_DAC |
	windows.WRITE_OWNER | windows.GENERIC_ALL | windows.GENERIC_WRITE

// checkFolderSecurity holds the rule of the store folder: owner SYSTEM, a protected ACL, and no allow
// entry that gives write to an account other than SYSTEM and Administrators.
func checkFolderSecurity(sd *windows.SECURITY_DESCRIPTOR) error {
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	if owner == nil || owner.String() != sidSystem {
		return errors.New("SYSTEM does not own the store folder")
	}
	control, _, err := sd.Control()
	if err != nil {
		return err
	}
	if control&windows.SE_DACL_PROTECTED == 0 {
		return errors.New("the ACL of the store folder inherits from its parent")
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	if dacl == nil {
		return errors.New("the store folder has a null ACL")
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return err
		}
		switch ace.Header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE:
			continue
		case windows.ACCESS_ALLOWED_ACE_TYPE:
		default:
			return fmt.Errorf("the ACL of the store folder holds an entry of type %d", ace.Header.AceType)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()
		if sid != sidSystem && sid != sidAdministrators && ace.Mask&writeRights != 0 {
			return errors.New("the ACL of the store folder lets another account write")
		}
	}
	return nil
}

type dpapiVault struct {
	dir string
}

func (v dpapiVault) path(item Item) string {
	return filepath.Join(v.dir, string(item)+".dpapi")
}

// entropyOf is public. It only keeps each item apart from other DPAPI uses of the account.
func entropyOf(item Item) []byte {
	return []byte("trustorbit-store:v1:" + string(item))
}

func (v dpapiVault) Read(item Item) ([]byte, error) {
	f, err := os.Open(v.path(item))
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	blob, err := io.ReadAll(io.LimitReader(f, maxBlobBytes+1))
	if err != nil {
		return nil, err
	}
	if len(blob) == 0 || len(blob) > maxBlobBytes {
		return nil, ErrUnreadable
	}
	plain, err := unprotect(blob, entropyOf(item))
	if err != nil {
		// A blob of another account, another machine or another item counts as unreadable.
		return nil, ErrUnreadable
	}
	return plain, nil
}

// Write replaces the file in one move, so a crash leaves the old item or the new one.
func (v dpapiVault) Write(item Item, secret []byte) error {
	blob, err := protect(secret, entropyOf(item))
	if err != nil {
		return err
	}
	target := v.path(item)
	tmp := target + ".tmp"
	if err := writeSynced(tmp, blob); err != nil {
		os.Remove(tmp)
		return err
	}
	from, err := windows.UTF16PtrFromString(tmp)
	if err != nil {
		return err
	}
	to, err := windows.UTF16PtrFromString(target)
	if err != nil {
		return err
	}
	if err := windows.MoveFileEx(from, to, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

func writeSynced(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func (v dpapiVault) Remove(item Item) error {
	err := os.Remove(v.path(item))
	if errors.Is(err, os.ErrNotExist) {
		return ErrNotFound
	}
	return err
}

func blobOf(b []byte) *windows.DataBlob {
	if len(b) == 0 {
		return &windows.DataBlob{}
	}
	return &windows.DataBlob{Size: uint32(len(b)), Data: &b[0]}
}

// protect encrypts for the account of the process, without CRYPTPROTECT_LOCAL_MACHINE: as
// LocalSystem only SYSTEM can decrypt the blob, not each account of the device.
func protect(plain, entropy []byte) ([]byte, error) {
	var out windows.DataBlob
	if err := windows.CryptProtectData(blobOf(plain), nil, blobOf(entropy), 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return nil, fmt.Errorf("DPAPI protect: %w", err)
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	return append([]byte{}, unsafe.Slice(out.Data, out.Size)...), nil
}

func unprotect(blob, entropy []byte) ([]byte, error) {
	var out windows.DataBlob
	if err := windows.CryptUnprotectData(blobOf(blob), nil, blobOf(entropy), 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	if out.Size > maxItemBytes {
		return nil, errors.New("item passes its size bound")
	}
	return append([]byte{}, unsafe.Slice(out.Data, out.Size)...), nil
}
