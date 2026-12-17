package read

import (
	"errors"
	"fmt"
	"strings"

	"golang.org/x/sys/windows/registry"
)

// readAccess opens each key for reading only, in the 64-bit view, so the agent never changes a
// setting of the device.
const readAccess = registry.QUERY_VALUE | registry.ENUMERATE_SUB_KEYS | registry.WOW64_64KEY

// maxStringValue bounds one text value, since a program of the person can write any size.
const maxStringValue = 64 << 10

type liveRegistry struct{}

func openKey(path string) (registry.Key, error) {
	root, rest, _ := strings.Cut(path, `\`)
	var base registry.Key
	switch root {
	case "HKLM":
		base = registry.LOCAL_MACHINE
	case "HKU":
		base = registry.USERS
	default:
		return 0, fmt.Errorf("registry root %q is not read", root)
	}
	return registry.OpenKey(base, rest, readAccess)
}

func (liveRegistry) keyExists(path string) (bool, error) {
	key, err := openKey(path)
	if errors.Is(err, registry.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, key.Close()
}

func (liveRegistry) stringValue(path, name string) (string, error) {
	key, err := openKey(path)
	if err != nil {
		return "", err
	}
	defer key.Close()
	size, kind, err := key.GetValue(name, nil)
	if err != nil {
		return "", err
	}
	if kind != registry.SZ && kind != registry.EXPAND_SZ {
		return "", registry.ErrUnexpectedType
	}
	if size > maxStringValue {
		return "", errors.New("registry text passes its bound")
	}
	value, _, err := key.GetStringValue(name)
	return value, err
}

func (liveRegistry) integerValue(path, name string) (uint64, error) {
	key, err := openKey(path)
	if err != nil {
		return 0, err
	}
	defer key.Close()
	value, _, err := key.GetIntegerValue(name)
	return value, err
}

func (liveRegistry) subkeyNames(path string, max int) ([]string, error) {
	key, err := openKey(path)
	if err != nil {
		return nil, err
	}
	defer key.Close()
	info, err := key.Stat()
	if err != nil {
		return nil, err
	}
	if int(info.SubKeyCount) > max {
		return nil, errors.New("registry key holds more subkeys than its bound")
	}
	names, err := key.ReadSubKeyNames(0)
	if err != nil {
		return nil, err
	}
	if len(names) > max {
		return nil, errors.New("registry key holds more subkeys than its bound")
	}
	return names, nil
}
