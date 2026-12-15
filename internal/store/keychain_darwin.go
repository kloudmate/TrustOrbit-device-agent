package store

/*
#cgo LDFLAGS: -framework Security -framework CoreFoundation
#include <stdlib.h>
#include <Security/Security.h>

static CFMutableDictionaryRef item_query(const char *account) {
	CFMutableDictionaryRef q = CFDictionaryCreateMutable(NULL, 0,
		&kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	CFStringRef a = CFStringCreateWithCString(NULL, account, kCFStringEncodingUTF8);
	CFDictionarySetValue(q, kSecClass, kSecClassGenericPassword);
	CFDictionarySetValue(q, kSecAttrService, CFSTR("com.kloudmate.trustorbit.agent"));
	CFDictionarySetValue(q, kSecAttrAccount, a);
	CFRelease(a);
	return q;
}

static OSStatus item_delete(const char *account) {
	CFMutableDictionaryRef q = item_query(account);
	OSStatus st = SecItemDelete(q);
	CFRelease(q);
	return st;
}

static OSStatus item_add(const char *account, const void *secret, long n) {
	CFMutableDictionaryRef q = item_query(account);
	CFDataRef data = CFDataCreate(NULL, secret, n);
	CFDictionarySetValue(q, kSecValueData, data);
	OSStatus st = SecItemAdd(q, NULL);
	CFRelease(data);
	CFRelease(q);
	return st;
}

static OSStatus item_read(const char *account, void **out, long *n, long max) {
	CFMutableDictionaryRef q = item_query(account);
	CFDictionarySetValue(q, kSecReturnData, kCFBooleanTrue);
	CFDictionarySetValue(q, kSecMatchLimit, kSecMatchLimitOne);
	CFTypeRef result = NULL;
	OSStatus st = SecItemCopyMatching(q, &result);
	CFRelease(q);
	if (st != errSecSuccess) return st;
	if (CFGetTypeID(result) != CFDataGetTypeID() || CFDataGetLength(result) > max) {
		CFRelease(result);
		return errSecDecode;
	}
	*n = CFDataGetLength(result);
	*out = malloc(*n > 0 ? *n : 1);
	CFDataGetBytes(result, CFRangeMake(0, *n), *out);
	CFRelease(result);
	return st;
}
*/
import "C"

import (
	"errors"
	"fmt"
	"unsafe"
)

// Open opens the store of the service. As a root LaunchDaemon, the default keychain of the item
// calls is the System keychain, which opens at boot before any login.
func Open() (*Store, error) {
	return New(keychain{}), nil
}

type keychain struct{}

func (keychain) Read(item Item) ([]byte, error) {
	account := C.CString(string(item))
	defer C.free(unsafe.Pointer(account))
	var out unsafe.Pointer
	var n C.long
	st := C.item_read(account, &out, &n, C.long(maxItemBytes))
	switch st {
	case C.errSecSuccess:
		defer C.free(out)
		return C.GoBytes(out, C.int(n)), nil
	case C.errSecItemNotFound:
		return nil, ErrNotFound
	// An item made by another build fails its access list with no prompt to a daemon.
	case C.errSecInteractionNotAllowed, C.errSecAuthFailed, C.errSecDecode:
		return nil, ErrUnreadable
	}
	return nil, fmt.Errorf("keychain read: OSStatus %d", int32(st))
}

func (k keychain) Write(item Item, secret []byte) error {
	if err := k.Remove(item); err != nil && !errors.Is(err, ErrNotFound) {
		return err
	}
	account := C.CString(string(item))
	defer C.free(unsafe.Pointer(account))
	var data unsafe.Pointer
	if len(secret) > 0 {
		data = unsafe.Pointer(&secret[0])
	}
	if st := C.item_add(account, data, C.long(len(secret))); st != C.errSecSuccess {
		return fmt.Errorf("keychain add: OSStatus %d", int32(st))
	}
	return nil
}

func (keychain) Remove(item Item) error {
	account := C.CString(string(item))
	defer C.free(unsafe.Pointer(account))
	switch st := C.item_delete(account); st {
	case C.errSecSuccess:
		return nil
	case C.errSecItemNotFound:
		return ErrNotFound
	default:
		return fmt.Errorf("keychain delete: OSStatus %d", int32(st))
	}
}
