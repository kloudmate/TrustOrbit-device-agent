package read

import (
	"context"
	"errors"
	"sort"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/windows/registry"

	"github.com/kloudmate/trustorbit-device-agent/internal/report"
)

// recordedRegistry is a registry export: values by key path and name, string or uint64. A key in
// failing gives an access error, as a key with a refusing ACL does.
type recordedRegistry struct {
	values  map[string]map[string]any
	failing map[string]bool
}

var errAccessDenied = errors.New("access is denied")

func newRegistry(values map[string]map[string]any) *recordedRegistry {
	return &recordedRegistry{values: values, failing: map[string]bool{}}
}

func (r *recordedRegistry) keyExists(path string) (bool, error) {
	if r.failing[path] {
		return false, errAccessDenied
	}
	for key := range r.values {
		if strings.EqualFold(key, path) || strings.HasPrefix(strings.ToLower(key), strings.ToLower(path)+`\`) {
			return true, nil
		}
	}
	return false, nil
}

func (r *recordedRegistry) value(path, name string) (any, error) {
	if r.failing[path] {
		return nil, errAccessDenied
	}
	for key, values := range r.values {
		if strings.EqualFold(key, path) {
			if v, ok := values[name]; ok {
				return v, nil
			}
		}
	}
	return nil, registry.ErrNotExist
}

func (r *recordedRegistry) stringValue(path, name string) (string, error) {
	v, err := r.value(path, name)
	if err != nil {
		return "", err
	}
	s, ok := v.(string)
	if !ok {
		return "", registry.ErrUnexpectedType
	}
	return s, nil
}

func (r *recordedRegistry) integerValue(path, name string) (uint64, error) {
	v, err := r.value(path, name)
	if err != nil {
		return 0, err
	}
	n, ok := v.(uint64)
	if !ok {
		return 0, registry.ErrUnexpectedType
	}
	return n, nil
}

func (r *recordedRegistry) subkeyNames(path string, max int) ([]string, error) {
	if r.failing[path] {
		return nil, errAccessDenied
	}
	exists, _ := r.keyExists(path)
	if !exists {
		return nil, registry.ErrNotExist
	}
	seen := map[string]bool{}
	prefix := strings.ToLower(path) + `\`
	for key := range r.values {
		if rest, ok := strings.CutPrefix(strings.ToLower(key), prefix); ok {
			seen[strings.SplitN(key[len(prefix):], `\`, 2)[0]] = rest != ""
		}
	}
	var names []string
	for name := range seen {
		names = append(names, name)
	}
	sort.Strings(names)
	if len(names) > max {
		return nil, errors.New("too many subkeys")
	}
	return names, nil
}

// personSID is a made-up SID of the device's person.
const personSID = "S-1-5-21-1111111111-2222222222-3333333333-1001"

const personHive = `HKU\` + personSID

// windows11Home is the registry of a Windows 11 Home laptop as recorded on build 26300: no policy,
// a screen saver that is active and secure in name but not chosen, and Bitwarden installed for the
// person only. The keys are trimmed to the values that the reads look at.
func windows11Home() map[string]map[string]any {
	return map[string]map[string]any{
		`HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU`: {"NoAutoRebootWithLoggedOnUsers": uint64(0)},
		`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`: {
			"EnableLUA": uint64(1),
		},
		`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Microsoft Edge`: {"DisplayName": "Microsoft Edge"},
		`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{0D3E8C5B}`:     {"DisplayName": "Microsoft Update Health Tools"},
		`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\NoName`:         {"SystemComponent": uint64(1)},
		`HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\Steam`: {
			"DisplayName": "Steam",
		},
		personHive + `\Control Panel\Desktop`: {
			"ScreenSaveActive":    "1",
			"ScreenSaverIsSecure": "1",
			"ScreenSaveTimeOut":   "900",
		},
		personHive + `\Software\Microsoft\Windows\CurrentVersion\Uninstall\8a3f1c2e-bitwarden`: {
			"DisplayName": "Bitwarden 2024.6.4",
		},
	}
}

func set(values map[string]map[string]any, key, name string, value any) {
	if values[key] == nil {
		values[key] = map[string]any{}
	}
	values[key][name] = value
}

func minutes(n int) *int { return &n }

func lockText(l *report.ScreenLock) string {
	switch {
	case l == nil:
		return "null"
	case l.Minutes == nil:
		return map[bool]string{true: "on, minutes null", false: "off"}[l.On]
	default:
		return map[bool]string{true: "on", false: "off"}[l.On] + " after " + strconv.Itoa(*l.Minutes)
	}
}

func boolText(b *bool) string {
	if b == nil {
		return "null"
	}
	return map[bool]string{true: "true", false: "false"}[*b]
}

func TestScreenLock(t *testing.T) {
	desktop := personHive + `\Control Panel\Desktop`
	desktopPolicy := personHive + `\Software\Policies\Microsoft\Windows\Control Panel\Desktop`
	machinePolicy := `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`
	cases := []struct {
		name   string
		change func(map[string]map[string]any)
		want   string
	}{
		{"active and secure but no screen saver chosen", func(map[string]map[string]any) {}, "off"},
		{"a secure screen saver after 15 minutes", func(v map[string]map[string]any) {
			set(v, desktop, "SCRNSAVE.EXE", `C:\Windows\system32\scrnsave.scr`)
		}, "on after 15"},
		{"a screen saver that does not ask for the password", func(v map[string]map[string]any) {
			set(v, desktop, "SCRNSAVE.EXE", `C:\Windows\system32\Bubbles.scr`)
			set(v, desktop, "ScreenSaverIsSecure", "0")
		}, "off"},
		{"a screen saver that is not active", func(v map[string]map[string]any) {
			set(v, desktop, "SCRNSAVE.EXE", `C:\Windows\system32\Bubbles.scr`)
			set(v, desktop, "ScreenSaveActive", "0")
		}, "off"},
		{"a timeout of 61 seconds rounds up", func(v map[string]map[string]any) {
			set(v, desktop, "SCRNSAVE.EXE", `C:\Windows\system32\scrnsave.scr`)
			set(v, desktop, "ScreenSaveTimeOut", "61")
		}, "on after 2"},
		{"a lock with no readable timeout", func(v map[string]map[string]any) {
			set(v, desktop, "SCRNSAVE.EXE", `C:\Windows\system32\scrnsave.scr`)
			set(v, desktop, "ScreenSaveTimeOut", "soon")
		}, "on, minutes null"},
		{"the group policy of the person wins", func(v map[string]map[string]any) {
			set(v, desktopPolicy, "SCRNSAVE.EXE", `C:\Windows\system32\scrnsave.scr`)
			set(v, desktopPolicy, "ScreenSaveTimeOut", "300")
		}, "on after 5"},
		{"the machine inactivity policy wins over the person", func(v map[string]map[string]any) {
			set(v, machinePolicy, "InactivityTimeoutSecs", uint64(600))
		}, "on after 10"},
		{"a secure screen saver that locks before the inactivity policy", func(v map[string]map[string]any) {
			set(v, machinePolicy, "InactivityTimeoutSecs", uint64(1800))
			set(v, desktop, "SCRNSAVE.EXE", `C:\Windows\system32\scrnsave.scr`)
			set(v, desktop, "ScreenSaveTimeOut", "600")
		}, "on after 10"},
		{"an inactivity policy that locks before the screen saver", func(v map[string]map[string]any) {
			set(v, machinePolicy, "InactivityTimeoutSecs", uint64(300))
			set(v, desktop, "SCRNSAVE.EXE", `C:\Windows\system32\scrnsave.scr`)
		}, "on after 5"},
		{"an inactivity policy over a day with a secure screen saver", func(v map[string]map[string]any) {
			set(v, machinePolicy, "InactivityTimeoutSecs", uint64(2*86400))
			set(v, desktop, "SCRNSAVE.EXE", `C:\Windows\system32\scrnsave.scr`)
		}, "on after 15"},
		{"an inactivity policy with a secure screen saver of no readable timeout", func(v map[string]map[string]any) {
			set(v, machinePolicy, "InactivityTimeoutSecs", uint64(1800))
			set(v, desktop, "SCRNSAVE.EXE", `C:\Windows\system32\scrnsave.scr`)
			set(v, desktop, "ScreenSaveTimeOut", "soon")
		}, "on after 30"},
		{"an inactivity policy of 0 sets no lock", func(v map[string]map[string]any) {
			set(v, machinePolicy, "InactivityTimeoutSecs", uint64(0))
			set(v, desktop, "SCRNSAVE.EXE", `C:\Windows\system32\scrnsave.scr`)
		}, "on after 15"},
		{"an inactivity policy of the wrong type is not read", func(v map[string]map[string]any) {
			set(v, machinePolicy, "InactivityTimeoutSecs", "600")
		}, "null"},
	}
	for _, c := range cases {
		values := windows11Home()
		c.change(values)
		got := readSettings(newRegistry(values), personInput{person: personSID})
		if lockText(got.screenLock) != c.want {
			t.Errorf("%s: %s, want %s", c.name, lockText(got.screenLock), c.want)
		}
	}
}

func TestScreenLockWithoutAPersonIsNull(t *testing.T) {
	for _, person := range []string{"", personSID + `\Software`, "Administrator"} {
		got := readSettings(newRegistry(windows11Home()), personInput{person: person})
		if got.screenLock != nil {
			t.Errorf("screen lock %s with person %q, want null", lockText(got.screenLock), person)
		}
	}
	values := windows11Home()
	set(values, `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`, "InactivityTimeoutSecs", uint64(900))
	got := readSettings(newRegistry(values), personInput{})
	if lockText(got.screenLock) != "on after 15" {
		t.Errorf("the machine policy with no person gave %s", lockText(got.screenLock))
	}
}

func TestAutoUpdates(t *testing.T) {
	key := `HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU`
	cases := []struct {
		name   string
		change func(map[string]map[string]any)
		want   string
	}{
		{"no policy", func(map[string]map[string]any) {}, "true"},
		{"no policy key at all", func(v map[string]map[string]any) { delete(v, key) }, "true"},
		{"NoAutoUpdate 1", func(v map[string]map[string]any) { set(v, key, "NoAutoUpdate", uint64(1)) }, "false"},
		{"NoAutoUpdate 0", func(v map[string]map[string]any) { set(v, key, "NoAutoUpdate", uint64(0)) }, "true"},
		{"AUOptions 2, notify only", func(v map[string]map[string]any) { set(v, key, "AUOptions", uint64(2)) }, "false"},
		{"AUOptions 4, install on a schedule", func(v map[string]map[string]any) { set(v, key, "AUOptions", uint64(4)) }, "true"},
		{"NoAutoUpdate as text", func(v map[string]map[string]any) { set(v, key, "NoAutoUpdate", "1") }, "null"},
	}
	for _, c := range cases {
		values := windows11Home()
		c.change(values)
		got := readSettings(newRegistry(values), personInput{person: personSID})
		if boolText(got.autoUpdates) != c.want {
			t.Errorf("%s: %s, want %s", c.name, boolText(got.autoUpdates), c.want)
		}
	}
	reg := newRegistry(windows11Home())
	reg.failing[key] = true
	if got := readSettings(reg, personInput{person: personSID}); got.autoUpdates != nil {
		t.Errorf("an unreadable policy key gave %s, want null", boolText(got.autoUpdates))
	}
}

func TestPasswordManager(t *testing.T) {
	personUninstall := personHive + `\Software\Microsoft\Windows\CurrentVersion\Uninstall`
	cases := []struct {
		name   string
		change func(map[string]map[string]any)
		person string
		want   string
	}{
		{"installed for the person", func(map[string]map[string]any) {}, personSID, "true"},
		{"installed for the person, read with no person", func(map[string]map[string]any) {}, "", "null"},
		{"installed for every person", func(v map[string]map[string]any) {
			set(v, `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\KeePassPasswordSafe2_is1`, "DisplayName", "KeePass Password Safe 2.57")
		}, "", "true"},
		{"installed as a 32-bit program", func(v map[string]map[string]any) {
			set(v, `HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\RoboForm`, "DisplayName", "RoboForm")
		}, "", "true"},
		{"none installed", func(v map[string]map[string]any) {
			delete(v, personUninstall+`\8a3f1c2e-bitwarden`)
		}, personSID, "false"},
		{"a name that only starts like a listed one", func(v map[string]map[string]any) {
			set(v, personUninstall+`\8a3f1c2e-bitwarden`, "DisplayName", "1Password CLI")
		}, personSID, "false"},
		{"a display name of the wrong type is skipped", func(v map[string]map[string]any) {
			set(v, personUninstall+`\8a3f1c2e-bitwarden`, "DisplayName", uint64(1))
		}, personSID, "false"},
	}
	for _, c := range cases {
		values := windows11Home()
		c.change(values)
		got := readSettings(newRegistry(values), personInput{person: c.person})
		if boolText(got.passwordManager) != c.want {
			t.Errorf("%s: %s, want %s", c.name, boolText(got.passwordManager), c.want)
		}
	}
	reg := newRegistry(windows11Home())
	reg.failing[machineUninstallKeys[0]] = true
	if got := readSettings(reg, personInput{person: personSID}); boolText(got.passwordManager) != "true" {
		t.Errorf("a find of the person with HKLM unreadable gave %s, want true", boolText(got.passwordManager))
	}
	values := windows11Home()
	delete(values, personUninstall+`\8a3f1c2e-bitwarden`)
	reg = newRegistry(values)
	reg.failing[machineUninstallKeys[1]] = true
	if got := readSettings(reg, personInput{person: personSID}); got.passwordManager != nil {
		t.Errorf("no find with the 32-bit key unreadable gave %s, want null", boolText(got.passwordManager))
	}
}

func TestIsPasswordManager(t *testing.T) {
	for name, want := range map[string]bool{
		"1Password":                      true,
		"Bitwarden 2024.6.4":             true,
		"bitwarden 2024.6.4":             true,
		"KeePassXC":                      true,
		"KeePass Password Safe 2.57":     true,
		"  LastPass ":                    true,
		"1Password CLI":                  false,
		"Bitwardenish":                   false,
		"KeePassXC-Browser Helper":       false,
		"":                               false,
		strings.Repeat("1Password ", 40): false,
	} {
		if got := isPasswordManager(name); got != want {
			t.Errorf("isPasswordManager(%q) = %v, want %v", name, got, want)
		}
	}
}

// A Windows logoff unloads the hive of the person. The last values read from it stand, so a logoff
// and a reboot change no report.
func TestLogoffKeepsTheLastPersonValues(t *testing.T) {
	values := windows11Home()
	set(values, personHive+`\Control Panel\Desktop`, "SCRNSAVE.EXE", `C:\Windows\system32\scrnsave.scr`)
	loggedOn := readSettings(newRegistry(values), personInput{person: personSID})
	if !loggedOn.person.read || lockText(loggedOn.person.screenLock) != "on after 15" || !loggedOn.person.passwordManager {
		t.Fatalf("logged on: kept %+v", loggedOn.person)
	}

	for key := range values {
		if strings.HasPrefix(key, personHive) {
			delete(values, key)
		}
	}
	loggedOff := readSettings(newRegistry(values), personInput{person: personSID, kept: loggedOn.person})
	if lockText(loggedOff.screenLock) != "on after 15" || boolText(loggedOff.passwordManager) != "true" {
		t.Errorf("logged off: screen lock %s, password manager %s, want the kept values",
			lockText(loggedOff.screenLock), boolText(loggedOff.passwordManager))
	}
	if loggedOff.person != loggedOn.person {
		t.Errorf("logged off changed the kept values to %+v", loggedOff.person)
	}

	never := readSettings(newRegistry(values), personInput{person: personSID})
	if never.screenLock != nil || never.passwordManager != nil || never.person.read {
		t.Errorf("a person never read while logged off gave %s, %s, %+v, want null",
			lockText(never.screenLock), boolText(never.passwordManager), never.person)
	}
}

func TestUnreadableHiveIsNullAndKeepsTheKeptValues(t *testing.T) {
	kept := personValues{read: true, screenLock: &report.ScreenLock{On: true, Minutes: minutes(5)}, passwordManager: true}
	reg := newRegistry(windows11Home())
	reg.failing[personHive+`\Control Panel\Desktop`] = true
	got := readSettings(reg, personInput{person: personSID, kept: kept})
	if got.screenLock != nil {
		t.Errorf("an unreadable desktop key gave %s, want null", lockText(got.screenLock))
	}
	if got.person != kept {
		t.Errorf("an unreadable hive changed the kept values to %+v", got.person)
	}
}

type recordedWMI struct {
	status       uint32
	statusErr    error
	antivirus    []uint32
	antivirusErr error
}

func (w recordedWMI) protectionStatus(context.Context) (uint32, error) { return w.status, w.statusErr }
func (w recordedWMI) antivirusStates(context.Context) ([]uint32, error) {
	return w.antivirus, w.antivirusErr
}

func TestDiskEncryption(t *testing.T) {
	cases := []struct {
		name string
		wmi  recordedWMI
		want string
	}{
		{"protection on", recordedWMI{status: 1}, "true"},
		{"protection off", recordedWMI{status: 0}, "false"},
		{"status unknown", recordedWMI{status: 2}, "null"},
		{"no volume for the system drive", recordedWMI{statusErr: errNoVolume}, "null"},
		{"the provider refuses", recordedWMI{statusErr: errAccessDenied}, "null"},
	}
	for _, c := range cases {
		got, _ := readWMI(context.Background(), c.wmi)
		if boolText(got) != c.want {
			t.Errorf("%s: %s, want %s", c.name, boolText(got), c.want)
		}
	}
}

func TestAntivirus(t *testing.T) {
	cases := []struct {
		name string
		wmi  recordedWMI
		want string
	}{
		// 397568 is the state of Microsoft Defender Antivirus on, up to date, on build 26300.
		{"Defender on and up to date", recordedWMI{antivirus: []uint32{397568}}, "true"},
		{"Defender off", recordedWMI{antivirus: []uint32{393472}}, "false"},
		{"Defender on, signatures out of date", recordedWMI{antivirus: []uint32{397584}}, "false"},
		{"Defender snoozed", recordedWMI{antivirus: []uint32{0x062100}}, "false"},
		{"Defender off beside another product on", recordedWMI{antivirus: []uint32{393472, 266240}}, "true"},
		{"no product", recordedWMI{antivirus: nil}, "false"},
		{"Security Center absent", recordedWMI{antivirusErr: errors.New("Invalid namespace")}, "null"},
	}
	for _, c := range cases {
		_, got := readWMI(context.Background(), c.wmi)
		if boolText(got) != c.want {
			t.Errorf("%s: %s, want %s", c.name, boolText(got), c.want)
		}
	}
}

// Each value that cannot be read stays null, so the report puts it on notRead and never says false.
func TestUnreadValuesGoOnNotRead(t *testing.T) {
	reg := newRegistry(windows11Home())
	for _, key := range []string{autoUpdatePolicyKey, inactivityPolicyKey, machineUninstallKeys[0]} {
		reg.failing[key] = true
	}
	reg.failing[`HKU\`+personSID] = true
	wmi := recordedWMI{statusErr: errAccessDenied, antivirusErr: errAccessDenied}
	reads, kept := readValues(context.Background(), systemView{registry: reg, wmi: wmi}, personInput{person: personSID})
	edition := "Core"
	reads.OS = report.OS{Family: report.Windows, Version: "10.0", Build: "26300.7462", Arch: report.X64, Edition: &edition}
	built, err := report.Build(report.BuildInput{AgentVersion: "0.1.0", Reads: reads})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{report.FieldDiskEncryption, report.FieldScreenLock, report.FieldAutoUpdates, report.FieldAntivirus, report.FieldPasswordManager}
	if strings.Join(built.NotRead, ",") != strings.Join(want, ",") {
		t.Errorf("notRead %v, want %v", built.NotRead, want)
	}
	if kept.read {
		t.Errorf("an unreadable hive gave kept values %+v", kept)
	}
}

func TestReadsOfARecordedDevice(t *testing.T) {
	values := windows11Home()
	set(values, personHive+`\Control Panel\Desktop`, "SCRNSAVE.EXE", `C:\Windows\system32\scrnsave.scr`)
	reads, _ := readValues(context.Background(),
		systemView{registry: newRegistry(values), wmi: recordedWMI{status: 1, antivirus: []uint32{397568}}},
		personInput{person: personSID})
	got := []string{boolText(reads.DiskEncryption), lockText(reads.ScreenLock), boolText(reads.AutoUpdates), boolText(reads.Antivirus), boolText(reads.PasswordManager)}
	want := []string{"true", "on after 15", "true", "true", "true"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("reads %v, want %v", got, want)
	}
}

// The registry keys open for reading only, so the agent never changes a setting.
func TestRegistryOpensForReadingOnly(t *testing.T) {
	allowed := uint32(registry.QUERY_VALUE | registry.ENUMERATE_SUB_KEYS | registry.WOW64_64KEY)
	if readAccess&^allowed != 0 {
		t.Errorf("registry access %#x holds more than reading", readAccess)
	}
}

func TestEachListedWindowsNameIsAPasswordManager(t *testing.T) {
	for _, product := range PasswordManagers {
		if len(product.DisplayNames) == 0 {
			continue
		}
		if name := product.DisplayNames[0]; !isPasswordManager(name) {
			t.Errorf("%s: display name %q is not matched", product.Name, name)
		}
	}
}

// Read passes the person and the kept values to the reads and gives back the values to keep.
func TestReadOutputCarriesThePersonValues(t *testing.T) {
	values := windows11Home()
	set(values, personHive+`\Control Panel\Desktop`, "SCRNSAVE.EXE", `C:\Windows\system32\scrnsave.scr`)
	sys := systemView{registry: newRegistry(values), wmi: recordedWMI{status: 1, antivirus: []uint32{397568}}}

	out := readOutput(context.Background(), sys, Input{Person: personSID})
	if lockText(out.Reads.ScreenLock) != "on after 15" || boolText(out.Reads.PasswordManager) != "true" {
		t.Errorf("logged on: screen lock %s, password manager %s", lockText(out.Reads.ScreenLock), boolText(out.Reads.PasswordManager))
	}
	if !out.Person.Read || lockText(out.Person.ScreenLock) != "on after 15" || !out.Person.PasswordManager {
		t.Errorf("logged on: values to keep %+v", out.Person)
	}

	for key := range values {
		if strings.HasPrefix(key, personHive) {
			delete(values, key)
		}
	}
	sys.registry = newRegistry(values)
	off := readOutput(context.Background(), sys, Input{Person: personSID, Kept: out.Person})
	if lockText(off.Reads.ScreenLock) != "on after 15" || boolText(off.Reads.PasswordManager) != "true" {
		t.Errorf("logged off: screen lock %s, password manager %s, want the kept values", lockText(off.Reads.ScreenLock), boolText(off.Reads.PasswordManager))
	}
	if off.Person.Read != out.Person.Read || lockText(off.Person.ScreenLock) != lockText(out.Person.ScreenLock) || off.Person.PasswordManager != out.Person.PasswordManager {
		t.Errorf("logged off changed the values to keep: %+v", off.Person)
	}

	none := readOutput(context.Background(), sys, Input{Person: personSID})
	if none.Reads.ScreenLock != nil || none.Reads.PasswordManager != nil || none.Person.Read {
		t.Errorf("never read: %s, %s, %+v, want null", lockText(none.Reads.ScreenLock), boolText(none.Reads.PasswordManager), none.Person)
	}
	before := readOutput(context.Background(), sys, Input{})
	if before.Reads.ScreenLock != nil || before.Person.Read {
		t.Errorf("before the sign-in: %s, %+v, want null", lockText(before.Reads.ScreenLock), before.Person)
	}
}

func TestScreenLockKeptLockBeforeThePolicy(t *testing.T) {
	values := windows11Home()
	for key := range values {
		if strings.HasPrefix(key, personHive) {
			delete(values, key)
		}
	}
	set(values, `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`, "InactivityTimeoutSecs", uint64(1800))
	kept := personValues{read: true, screenLock: &report.ScreenLock{On: true, Minutes: minutes(5)}}
	got := readSettings(newRegistry(values), personInput{person: personSID, kept: kept})
	if lockText(got.screenLock) != "on after 5" {
		t.Errorf("logged off with a policy of 30 and a kept lock of 5 gave %s", lockText(got.screenLock))
	}
}
