package read

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/sys/windows/registry"

	"github.com/kloudmate/trustorbit-device-agent/internal/report"
)

const (
	inactivityPolicyKey = `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`
	autoUpdatePolicyKey = `HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU`
	desktopKey          = `Control Panel\Desktop`
	desktopPolicyKey    = `Software\Policies\Microsoft\Windows\Control Panel\Desktop`
)

// registryView reads the registry. Paths start with HKLM or HKU. A missing key or value gives
// registry.ErrNotExist, and a value of another type registry.ErrUnexpectedType.
type registryView interface {
	keyExists(path string) (bool, error)
	stringValue(path, name string) (string, error)
	integerValue(path, name string) (uint64, error)
}

// personValues are the values read from the hive of the device's person. The hive is loaded only
// while the person is logged on, so the service keeps the last of them: a logoff and a reboot
// change no report.
type personValues struct {
	// read says that the screen lock was read from the hive at least once.
	read       bool
	screenLock *report.ScreenLock
}

type personInput struct {
	// person is the SID of the local account that signed the device in, empty before the sign-in.
	person string
	kept   personValues
}

// settingsReads are the registry values of the published list, with the person values to keep.
type settingsReads struct {
	screenLock  *report.ScreenLock
	autoUpdates *bool
	person      personValues
}

// hiveState says whether the values of the person can be read now.
type hiveState int

const (
	// hiveNone: no person signed the device in.
	hiveNone hiveState = iota
	// hiveUnreadable: the hive cannot be looked up.
	hiveUnreadable
	hiveLoaded
	// hiveUnloaded: the person is logged off, so the kept values stand.
	hiveUnloaded
)

// sidPattern is the form of a SID, so the person names one hive and no other key.
var sidPattern = regexp.MustCompile(`^S-1-[0-9]+(-[0-9]+)+$`)

func hiveOf(reg registryView, person string) hiveState {
	if !sidPattern.MatchString(person) {
		return hiveNone
	}
	exists, err := reg.keyExists(`HKU\` + person)
	switch {
	case err != nil:
		return hiveUnreadable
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
	var personErr error
	if hive == hiveLoaded {
		personLock, personErr = personScreenLock(reg, `HKU\`+in.person)
		if personErr == nil {
			out.person = personValues{read: true, screenLock: personLock}
		}
	}
	fresh := hive == hiveLoaded && personErr == nil
	// The person can have a lock sooner than the policy, so the policy alone would be a guess.
	personUnreadable := hive == hiveUnreadable || personErr != nil

	if lock, policy, err := machineLockPolicy(reg); err == nil && !personUnreadable {
		var person *report.ScreenLock
		switch {
		case fresh:
			person = personLock
		case kept:
			person = in.kept.screenLock
		}
		if policy {
			out.screenLock = sooner(lock, person)
		} else {
			out.screenLock = person
		}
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

// machineLockPolicy reads InactivityTimeoutSecs. A value above 0 locks the device for each person,
// whatever the screen saver of the person. 0 or no value sets no lock.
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

// sooner gives the machine policy lock, or the lock of the person when it is on with fewer
// minutes. Windows locks at whichever comes first, so the policy alone could fail a device that
// locks sooner.
func sooner(policy, person *report.ScreenLock) *report.ScreenLock {
	if person == nil || !person.On || person.Minutes == nil {
		return policy
	}
	if policy.Minutes == nil || *person.Minutes < *policy.Minutes {
		return person
	}
	return policy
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
