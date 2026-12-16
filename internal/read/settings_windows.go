package read

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"golang.org/x/sys/windows/registry"

	"github.com/kloudmate/trustorbit-device-agent/internal/report"
)

const (
	inactivityPolicyKey = `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`
	autoUpdatePolicyKey = `HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU`
	desktopKey          = `Control Panel\Desktop`
	desktopPolicyKey    = `Software\Policies\Microsoft\Windows\Control Panel\Desktop`
	personUninstallKey  = `Software\Microsoft\Windows\CurrentVersion\Uninstall`
)

// machineUninstallKeys hold the programs installed for every person, in the 64-bit and the
// 32-bit view of the registry.
var machineUninstallKeys = []string{
	`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`,
	`HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`,
}

const (
	// maxUninstallEntries bounds the programs of one Uninstall key. A laptop holds a few hundred.
	maxUninstallEntries = 10000
	// maxDisplayName bounds the name of a program that the list is matched against.
	maxDisplayName = 256
)

// registryView reads the registry. Paths start with HKLM or HKU. A missing key or value gives
// registry.ErrNotExist, and a value of another type registry.ErrUnexpectedType.
type registryView interface {
	keyExists(path string) (bool, error)
	stringValue(path, name string) (string, error)
	integerValue(path, name string) (uint64, error)
	subkeyNames(path string, max int) ([]string, error)
}

// personValues are the values read from the hive of the laptop's person. The hive is loaded only
// while the person is logged on, so the service keeps the last of them: a logoff and a reboot
// change no report.
type personValues struct {
	// read says that both values were read from the hive at least once.
	read            bool
	screenLock      *report.ScreenLock
	passwordManager bool
}

type personInput struct {
	// person is the SID of the local account that signed the laptop in, empty before the sign-in.
	person string
	kept   personValues
}

// settingsReads are the registry values of the published list, with the person values to keep.
type settingsReads struct {
	screenLock      *report.ScreenLock
	autoUpdates     *bool
	passwordManager *bool
	person          personValues
}

// hiveState says whether the values of the person can be read now.
type hiveState int

const (
	// hiveUnknown: no person signed the laptop in, or the hive cannot be looked up.
	hiveUnknown hiveState = iota
	hiveLoaded
	// hiveUnloaded: the person is logged off, so the kept values stand.
	hiveUnloaded
)

// sidPattern is the form of a SID, so the person names one hive and no other key.
var sidPattern = regexp.MustCompile(`^S-1-[0-9]+(-[0-9]+)+$`)

func hiveOf(reg registryView, person string) hiveState {
	if !sidPattern.MatchString(person) {
		return hiveUnknown
	}
	exists, err := reg.keyExists(`HKU\` + person)
	switch {
	case err != nil:
		return hiveUnknown
	case exists:
		return hiveLoaded
	default:
		return hiveUnloaded
	}
}

func readSettings(reg registryView, in personInput) settingsReads {
	out := settingsReads{autoUpdates: autoUpdatesOf(reg), person: in.kept}
	hive := hiveOf(reg, in.person)
	kept := hive == hiveUnloaded && in.kept.read

	var personLock *report.ScreenLock
	var personFound bool
	var personErr error
	if hive == hiveLoaded {
		personLock, personErr = personScreenLock(reg, `HKU\`+in.person)
		if personErr == nil {
			personFound, personErr = uninstallHasPasswordManager(reg, `HKU\`+in.person+`\`+personUninstallKey)
		}
		if personErr == nil {
			out.person = personValues{read: true, screenLock: personLock, passwordManager: personFound}
		}
	}
	fresh := hive == hiveLoaded && personErr == nil

	if lock, policy, err := machineLockPolicy(reg); err == nil {
		switch {
		case policy:
			out.screenLock = lock
		case fresh:
			out.screenLock = personLock
		case kept:
			out.screenLock = in.kept.screenLock
		}
	}

	// One install anywhere is a value. No install is a value only once each place was read.
	machineFound, machineErr := machinePasswordManager(reg)
	switch {
	case machineErr == nil && machineFound, fresh && personFound, kept && in.kept.passwordManager:
		out.passwordManager = boolOf(true)
	case machineErr == nil && (fresh || kept):
		out.passwordManager = boolOf(false)
	}
	return out
}

// autoUpdatesOf reads the Windows Update policy. With no NoAutoUpdate of 1 and no AUOptions of 2
// (notify only), updates install by themselves.
func autoUpdatesOf(reg registryView) *bool {
	noAuto, err := optionalInteger(reg, autoUpdatePolicyKey, "NoAutoUpdate")
	if err != nil {
		return nil
	}
	options, err := optionalInteger(reg, autoUpdatePolicyKey, "AUOptions")
	if err != nil {
		return nil
	}
	return boolOf(noAuto != 1 && options != 2)
}

// machineLockPolicy reads InactivityTimeoutSecs. A value above 0 locks the laptop for each person,
// so it wins over the screen saver of the person. 0 or no value sets no lock.
func machineLockPolicy(reg registryView) (*report.ScreenLock, bool, error) {
	seconds, err := optionalInteger(reg, inactivityPolicyKey, "InactivityTimeoutSecs")
	if err != nil || seconds == 0 {
		return nil, false, err
	}
	return lockAfter(seconds), true, nil
}

// personScreenLock reads the screen saver of a person. Each value of the group policy key wins over
// the value the person set. The lock is on when a screen saver is chosen, active and asks for the
// password. A lock that is on with no readable timeout has minutes null, which the report makes
// null.
func personScreenLock(reg registryView, hive string) (*report.ScreenLock, error) {
	value := func(name string) (string, error) {
		for _, key := range []string{desktopPolicyKey, desktopKey} {
			v, err := reg.stringValue(hive+`\`+key, name)
			if err == nil {
				return strings.TrimSpace(v), nil
			}
			if !errors.Is(err, registry.ErrNotExist) {
				return "", err
			}
		}
		return "", nil
	}
	saver, err := value("SCRNSAVE.EXE")
	if err != nil {
		return nil, err
	}
	active, err := value("ScreenSaveActive")
	if err != nil {
		return nil, err
	}
	secure, err := value("ScreenSaverIsSecure")
	if err != nil {
		return nil, err
	}
	timeout, err := value("ScreenSaveTimeOut")
	if err != nil {
		return nil, err
	}
	if saver == "" || active != "1" || secure != "1" {
		return &report.ScreenLock{On: false}, nil
	}
	seconds, err := strconv.ParseUint(timeout, 10, 32)
	if err != nil || seconds == 0 {
		return &report.ScreenLock{On: true}, nil
	}
	return lockAfter(seconds), nil
}

// lockAfter gives the lock after an idle time in seconds, in whole minutes rounded up, so a lock
// is never reported as sooner than it is.
func lockAfter(seconds uint64) *report.ScreenLock {
	if seconds > 1440*60 {
		return &report.ScreenLock{On: true}
	}
	minutes := int((seconds + 59) / 60)
	return &report.ScreenLock{On: true, Minutes: &minutes}
}

func machinePasswordManager(reg registryView) (bool, error) {
	for _, key := range machineUninstallKeys {
		found, err := uninstallHasPasswordManager(reg, key)
		if err != nil || found {
			return found, err
		}
	}
	return false, nil
}

// uninstallHasPasswordManager looks for a listed password manager among the DisplayName values of
// one Uninstall key. Nothing else of the program is read. A missing key holds no program.
func uninstallHasPasswordManager(reg registryView, key string) (bool, error) {
	names, err := reg.subkeyNames(key, maxUninstallEntries)
	if errors.Is(err, registry.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	for _, name := range names {
		displayName, err := reg.stringValue(key+`\`+name, "DisplayName")
		if errors.Is(err, registry.ErrNotExist) || errors.Is(err, registry.ErrUnexpectedType) {
			continue
		}
		if err != nil {
			return false, err
		}
		if isPasswordManager(displayName) {
			return true, nil
		}
	}
	return false, nil
}

// passwordManagerNames are the display names of the listed password managers on Windows.
var passwordManagerNames = []string{
	"1Password",
	"Bitwarden",
	"Dashlane",
	"KeePass Password Safe",
	"KeePassXC",
	"Keeper Password Manager",
	"LastPass",
	"NordPass",
	"Proton Pass",
	"RoboForm",
}

// isPasswordManager matches a display name that equals a listed name, or a listed name followed by a
// space and a version. So "KeePass Password Safe 2.57" matches, and "1Password CLI" does not.
func isPasswordManager(displayName string) bool {
	displayName = strings.TrimSpace(displayName)
	if len([]rune(displayName)) > maxDisplayName {
		return false
	}
	for _, name := range passwordManagerNames {
		if len(displayName) < len(name) || !strings.EqualFold(displayName[:len(name)], name) {
			continue
		}
		rest := displayName[len(name):]
		if rest == "" || (len(rest) >= 2 && rest[0] == ' ' && unicode.IsDigit(rune(rest[1]))) {
			return true
		}
	}
	return false
}

// optionalInteger gives 0 for a missing key or value.
func optionalInteger(reg registryView, key, name string) (uint64, error) {
	v, err := reg.integerValue(key, name)
	if errors.Is(err, registry.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("%s: %w", name, err)
	}
	return v, nil
}

func boolOf(b bool) *bool {
	return &b
}
