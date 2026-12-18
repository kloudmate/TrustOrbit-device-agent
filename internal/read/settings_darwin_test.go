package read

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"reflect"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/kloudmate/trustorbit-device-agent/internal/report"
)

// askNow asks for the password at once when the screen saver starts or the display sleeps.
const askNow = `<key>askForPassword</key><true/><key>askForPasswordDelay</key><integer>0</integer>`

const (
	recordedUUID = "8E3C9B6A-2F41-5D7E-9A10-3B5C7D9E1F20"
	annaHome     = "/Users/anna"
	byHostPath   = annaHome + "/Library/Preferences/ByHost/com.apple.screensaver." + recordedUUID + ".plist"
	userLockPath = annaHome + "/Library/Preferences/com.apple.screensaver.plist"
	updatePath   = "/Library/Preferences/com.apple.SoftwareUpdate.plist"
)

// pmsetCustom is the form of pmset -g custom on a MacBook: each power source, then its settings.
const pmsetCustom = `Battery Power:
 lidwake              1
 standby              1
 hibernatemode        3
 powernap             0
 displaysleep         2
 sleep                1
 disksleep            10
AC Power:
 lidwake              1
 standby              1
 hibernatemode        3
 powernap             1
 displaysleep         10
 sleep                1
 disksleep            10
`

type recordedCommand struct {
	result commandResult
	err    error
}

// recordedMac answers each read from recorded files and program outputs. Paths of the files are
// absolute paths without the leading slash.
type recordedMac struct {
	files      fstest.MapFS
	unreadable map[string]bool
	commands   map[string]recordedCommand
	accounts   map[string]macAccount
	uuid       string
	uuidErr    error
	uuidReads  int
}

func plist(body string) *fstest.MapFile {
	return &fstest.MapFile{Data: []byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>` + body + `</dict>
</plist>
`)}
}

func app(bundleID string) *fstest.MapFile {
	return plist(`<key>CFBundleIdentifier</key><string>` + bundleID + `</string><key>CFBundleShortVersionString</key><string>1.0</string>`)
}

func newRecordedMac() *recordedMac {
	return &recordedMac{
		files: fstest.MapFS{
			strings.TrimPrefix(byHostPath, "/"):                                      plist(`<key>idleTime</key><integer>300</integer><key>askForPassword</key><integer>1</integer><key>askForPasswordDelay</key><real>0.0</real><key>moduleDict</key><dict><key>moduleName</key><string>Flurry</string></dict>`),
			strings.TrimPrefix(updatePath, "/"):                                      plist(`<key>AutomaticCheckEnabled</key><true/><key>AutomaticallyInstallMacOSUpdates</key><true/><key>LastSuccessfulDate</key><date>2026-12-01T09:00:00Z</date>`),
			"Applications/Safari.app/Contents/Info.plist":                            app("com.apple.Safari"),
			"Applications/Bitwarden.app/Contents/Info.plist":                         app("com.bitwarden.desktop"),
			"Applications/Utilities/Terminal.app/Contents/Info.plist":                app("com.apple.Terminal"),
			"Library/Application Support/Microsoft/Defender.app/Contents/Info.plist": app("com.microsoft.wdav"),
			fsPath(systemExtensions):                                                 systemExtensionsDB(exampleVPN),
		},
		unreadable: map[string]bool{},
		commands: map[string]recordedCommand{
			"/usr/bin/fdesetup isactive": {result: commandResult{stdout: []byte("true\n")}},
			"/usr/bin/pmset -g custom":   {result: commandResult{stdout: []byte(pmsetCustom)}},
		},
		accounts: map[string]macAccount{"501": {name: "anna", home: annaHome}},
		uuid:     recordedUUID,
	}
}

func fsPath(path string) string {
	return strings.TrimPrefix(path, "/")
}

func (m *recordedMac) command(_ context.Context, path string, args ...string) (commandResult, error) {
	line := strings.Join(append([]string{path}, args...), " ")
	if path == "/usr/bin/plutil" {
		return commandResult{}, fmt.Errorf("no conversion recorded for %s", line)
	}
	c, ok := m.commands[line]
	if !ok {
		return commandResult{}, fmt.Errorf("no answer recorded for %s", line)
	}
	return c.result, c.err
}

func (m *recordedMac) readFile(path string, limit int64) ([]byte, error) {
	if strings.HasPrefix(path, "/Users/") {
		return nil, errors.New("a file of a person read without the no-follow open")
	}
	return m.readRecorded(path, limit)
}

func (m *recordedMac) readPersonFile(file personFile, limit int64) ([]byte, error) {
	return m.readRecorded(file.path(), limit)
}

func (m *recordedMac) convertPlist(context.Context, []byte) ([]byte, error) {
	return nil, errors.New("no conversion recorded")
}

func (m *recordedMac) readRecorded(path string, limit int64) ([]byte, error) {
	if m.unreadable[path] {
		return nil, fs.ErrPermission
	}
	data, err := fs.ReadFile(m.files, fsPath(path))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errors.New("passes its bound")
	}
	return data, nil
}

func (m *recordedMac) readDir(path string) ([]fs.DirEntry, error) {
	if m.unreadable[path] {
		return nil, fs.ErrPermission
	}
	return fs.ReadDir(m.files, fsPath(path))
}

func (m *recordedMac) account(uid string) (macAccount, error) {
	a, ok := m.accounts[uid]
	if !ok {
		return macAccount{}, errors.New("unknown uid")
	}
	return a, nil
}

func (m *recordedMac) hardwareUUID(context.Context) (string, error) {
	m.uuidReads++
	return m.uuid, m.uuidErr
}

func lockAfter(minutes int) *report.ScreenLock {
	return &report.ScreenLock{On: true, Minutes: &minutes}
}

var lockOff = &report.ScreenLock{On: false}

func TestPlist(t *testing.T) {
	dict, err := parsePlist(plist(`<key>n</key><integer>-3</integer><key>r</key><real>1.5</real>` +
		`<key>t</key><true/><key>f</key><false/><key>s</key><string>a &amp; b</string>` +
		`<key>d</key><dict><key>n</key><integer>9</integer></dict><key>a</key><array><string>x</string></array>` +
		`<key>e</key><dict/><key>last</key><integer>1</integer>`).Data)
	if err != nil {
		t.Fatal(err)
	}
	if n, ok, err := dict.number("n"); n != -3 || !ok || err != nil {
		t.Errorf("integer %v %v %v", n, ok, err)
	}
	if n, ok, err := dict.number("r"); n != 1.5 || !ok || err != nil {
		t.Errorf("real %v %v %v", n, ok, err)
	}
	if b, ok, err := dict.boolean("t"); !b || !ok || err != nil {
		t.Errorf("true %v %v %v", b, ok, err)
	}
	if b, ok, err := dict.boolean("f"); b || !ok || err != nil {
		t.Errorf("false %v %v %v", b, ok, err)
	}
	if b, ok, err := dict.boolean("last"); !b || !ok || err != nil {
		t.Errorf("integer 1 as a boolean %v %v %v", b, ok, err)
	}
	if s, ok := dict.text("s"); s != "a & b" || !ok {
		t.Errorf("string %q %v", s, ok)
	}
	if _, ok, err := dict.number("missing"); ok || err != nil {
		t.Errorf("a missing key gave %v %v", ok, err)
	}
	if _, _, err := dict.number("s"); !errors.Is(err, errPlistType) {
		t.Errorf("a string read as a number gave %v", err)
	}
	if _, _, err := dict.boolean("n"); !errors.Is(err, errPlistType) {
		t.Errorf("-3 read as a boolean gave %v", err)
	}
	if _, ok := dict.text("d"); ok {
		t.Error("a dict read as text")
	}
	for _, bad := range []string{
		`<plist><array/></plist>`,
		`<plist><dict><key>a</key><key>b</key><true/></dict></plist>`,
		`<plist><dict><true/></dict></plist>`,
		`<plist><dict><key>a</key><integer>1</integer>`,
		``,
	} {
		if _, err := parsePlist([]byte(bad)); err == nil {
			t.Errorf("%q parsed", bad)
		}
	}
	if !xmlPlist([]byte("\xef\xbb\xbf\n<?xml version=\"1.0\"?>")) || xmlPlist([]byte("bplist00")) {
		t.Error("the kind of a property list is wrong")
	}
}

func TestNestedPlist(t *testing.T) {
	dict, err := parsePlist(plist(`<key>list</key><array><dict><key>s</key><string>v</string></dict><string>x</string><array/></array>` +
		`<key>d</key><dict><key>e</key><dict><key>n</key><integer>2</integer></dict></dict>`).Data)
	if err != nil {
		t.Fatal(err)
	}
	list, ok := dict.array("list")
	if !ok || len(list) != 3 || list[1].text != "x" || list[2].kind != "array" {
		t.Fatalf("array %+v %v", list, ok)
	}
	if s, ok := list[0].dict.text("s"); s != "v" || !ok {
		t.Errorf("dict in an array %q %v", s, ok)
	}
	d, _ := dict.dict("d")
	e, ok := d.dict("e")
	if n, held, err := e.number("n"); !ok || n != 2 || !held || err != nil {
		t.Errorf("dict in a dict %v %v %v %v", ok, n, held, err)
	}
	if _, ok := dict.dict("list"); ok {
		t.Error("an array read as a dict")
	}
	if _, ok := dict.array("missing"); ok {
		t.Error("a missing key read as an array")
	}
	for _, bad := range []string{
		`<plist><dict><key>a</key><array><string>x</string></dict></plist>`,
		`<plist><dict><key>a</key><dict><key>b</key></dict></dict></plist>`,
		`<plist><dict><key>a</key><array><dict><true/></dict></array></dict></plist>`,
	} {
		if _, err := parsePlist([]byte(bad)); err == nil {
			t.Errorf("%q parsed", bad)
		}
	}
}

// A nesting past the bound keeps only the kind of its deepest value, and the keys after it. The
// top-level dict counts.
func TestDeepPlistIsBounded(t *testing.T) {
	depth := 100000
	dict, err := parsePlist(plist(`<key>deep</key>` + strings.Repeat("<array>", depth) + strings.Repeat("</array>", depth) + `<key>after</key><string>a</string>`).Data)
	if err != nil {
		t.Fatal(err)
	}
	kept := 1
	value := dict["deep"]
	for len(value.array) > 0 {
		value = value.array[0]
		kept++
	}
	if kept != maxPlistDepth {
		t.Errorf("%d arrays kept, want %d", kept, maxPlistDepth)
	}
	if a, _ := dict.text("after"); a != "a" {
		t.Errorf("the key after the nesting %q", a)
	}

	dict, err = parsePlist(plist(`<key>deep</key>` + strings.Repeat("<dict><key>k</key>", depth) + "<true/>" + strings.Repeat("</dict>", depth) + `<key>after</key><string>a</string>`).Data)
	if err != nil {
		t.Fatal(err)
	}
	kept = 1
	for next, ok := dict.dict("deep"); ok; next, ok = next.dict("k") {
		kept++
	}
	if kept != maxPlistDepth {
		t.Errorf("%d dicts kept, want %d", kept, maxPlistDepth)
	}
	if a, _ := dict.text("after"); a != "a" {
		t.Errorf("the key after the nesting %q", a)
	}
}

// A binary property list is converted by plutil, and only an Info.plist that names a listed ID is.
func TestBinaryPlistIsConverted(t *testing.T) {
	m := newRecordedMac()
	m.files[fsPath(updatePath)] = &fstest.MapFile{Data: []byte("bplist00\x01\x02")}
	converted := &convertingMac{recordedMac: m, xml: map[string][]byte{
		"bplist00\x01\x02": plist(`<key>AutomaticCheckEnabled</key><true/><key>AutomaticallyInstallMacOSUpdates</key><false/>`).Data,
	}}
	if got := autoUpdates(context.Background(), converted); got == nil || *got {
		t.Errorf("auto updates of a binary list %v, want false", got)
	}
	m.files["Applications/Notes.app/Contents/Info.plist"] = &fstest.MapFile{Data: []byte("bplist00 com.apple.Notes")}
	if got := listedAppInstalled(context.Background(), converted, appSearch{roots: []string{"/Applications"}, products: PasswordManagers}); got == nil || !*got {
		t.Errorf("password manager %v, want true", got)
	}
	if len(converted.converted) != 1 {
		t.Errorf("plutil ran for %v, want only the update list", converted.converted)
	}
}

type convertingMac struct {
	*recordedMac
	// xml holds the XML of each binary list, by its bytes.
	xml       map[string][]byte
	converted []string
}

func (c *convertingMac) convertPlist(_ context.Context, data []byte) ([]byte, error) {
	c.converted = append(c.converted, string(data))
	converted, ok := c.xml[string(data)]
	if !ok {
		return nil, errors.New("plutil exited 1")
	}
	return converted, nil
}

// systemExtension is one entry of db.plist, with the keys that a Mac run showed.
type systemExtension struct {
	category, state, team, bundlePath, originPath string
}

var (
	exampleVPN = systemExtension{
		category:   "com.apple.system_extension.network_extension",
		state:      activatedEnabled,
		team:       "N4V7PQ2RX8",
		bundlePath: "/Applications/Example VPN.app",
		originPath: "/Applications/Example VPN.app/Contents/Library/SystemExtensions/com.example.vpn.tunnel.systemextension",
	}
	exampleSecurity = systemExtension{
		category:   endpointSecurityCategory,
		state:      activatedEnabled,
		team:       "K3S8LM5TQ2",
		bundlePath: "/Applications/Example Security.app",
		originPath: "/Applications/Example Security.app/Contents/Library/SystemExtensions/com.example.security.agent.systemextension",
	}
)

const exampleSecurityApp = "Applications/Example Security.app/Contents/Info.plist"

func systemExtensionsDB(extensions ...systemExtension) *fstest.MapFile {
	var entries strings.Builder
	for _, e := range extensions {
		container := ""
		if e.bundlePath != "" {
			container = `<key>container</key><dict><key>bundlePath</key><string>` + e.bundlePath + `</string><key>cdhash</key><data>ur7a3g==</data><key>teamID</key><string>` + e.team + `</string></dict>`
		}
		fmt.Fprintf(&entries, `<dict><key>additionalLaunchDaemonPaths</key><array/><key>categories</key><array><string>%s</string></array>%s`+
			`<key>identifier</key><string>com.example.extension</string><key>originPath</key><string>%s</string>`+
			`<key>references</key><array><dict><key>appIdentifier</key><string>com.example.app</string><key>teamID</key><string>%s</string></dict></array>`+
			`<key>state</key><string>%s</string><key>teamID</key><string>%s</string></dict>`,
			e.category, container, e.originPath, e.team, e.state, e.team)
	}
	return plist(`<key>bootUUID</key><string>5B0E1C2A-9D3F-4E6A-8B7C-1D2E3F4A5B6C</string><key>extensionPolicies</key><array><dict><key>allowedTeamIDs</key><array/></dict></array>` +
		`<key>extensions</key><array>` + entries.String() + `</array><key>version</key><integer>1</integer>`)
}

func TestEndpointSecurityActive(t *testing.T) {
	withHost := func(e systemExtension) func(m *recordedMac) {
		return func(m *recordedMac) {
			m.files[fsPath(systemExtensions)] = systemExtensionsDB(exampleVPN, e)
			m.files[exampleSecurityApp] = app("com.example.security")
		}
	}
	changed := func(change func(e *systemExtension)) systemExtension {
		e := exampleSecurity
		change(&e)
		return e
	}
	cases := []struct {
		name   string
		change func(m *recordedMac)
		want   *bool
	}{
		{"an active extension of a third party", withHost(exampleSecurity), boolOf(true)},
		{"the extension at originPath without a container", func(m *recordedMac) {
			m.files[fsPath(systemExtensions)] = systemExtensionsDB(changed(func(e *systemExtension) { e.bundlePath = "" }))
			m.files[fsPath(exampleSecurity.originPath)+"/Contents/Info.plist"] = app("com.example.security.agent")
		}, boolOf(true)},
		{"no extension at originPath without a container is not counted", withHost(changed(func(e *systemExtension) { e.bundlePath = "" })), boolOf(false)},
		{"an extension waiting for the user is not counted", withHost(changed(func(e *systemExtension) { e.state = "activated_waiting_for_user" })), boolOf(false)},
		{"an extension waiting to uninstall is not counted", withHost(changed(func(e *systemExtension) { e.state = "terminated_waiting_to_uninstall_on_reboot" })), boolOf(false)},
		{"an extension whose host app is gone is not counted", func(m *recordedMac) {
			m.files[fsPath(systemExtensions)] = systemExtensionsDB(exampleVPN, exampleSecurity)
		}, boolOf(false)},
		{"a network extension only is not counted", func(m *recordedMac) {
			m.files["Applications/Example VPN.app/Contents/Info.plist"] = app("com.example.vpn")
		}, boolOf(false)},
		{"an extension of Apple, with no team ID, is not counted", withHost(changed(func(e *systemExtension) { e.team = "" })), boolOf(false)},
		{"a host that is no absolute path is not counted", withHost(changed(func(e *systemExtension) {
			e.bundlePath = "Applications/Example Security.app"
			e.originPath = ""
		})), boolOf(false)},
		{"no extension at all", func(m *recordedMac) {
			m.files[fsPath(systemExtensions)] = systemExtensionsDB()
		}, boolOf(false)},
		{"an unreadable host app with no find is null", func(m *recordedMac) {
			withHost(exampleSecurity)(m)
			m.unreadable["/"+exampleSecurityApp] = true
		}, nil},
		{"an unreadable db.plist is null", func(m *recordedMac) {
			withHost(exampleSecurity)(m)
			m.unreadable[systemExtensions] = true
		}, nil},
		{"no db.plist is null", func(m *recordedMac) {
			delete(m.files, fsPath(systemExtensions))
		}, nil},
		{"a malformed db.plist is null", func(m *recordedMac) {
			m.files[fsPath(systemExtensions)] = &fstest.MapFile{Data: []byte(`<?xml version="1.0"?><plist><dict><key>extensions</key><array><dict>`)}
		}, nil},
		{"a db.plist without extensions is null", func(m *recordedMac) {
			m.files[fsPath(systemExtensions)] = plist(`<key>version</key><integer>1</integer>`)
		}, nil},
		{"a binary db.plist that plutil cannot convert is null", func(m *recordedMac) {
			m.files[fsPath(systemExtensions)] = &fstest.MapFile{Data: []byte("bplist00\x01")}
		}, nil},
	}
	for _, c := range cases {
		m := newRecordedMac()
		c.change(m)
		if got := endpointSecurityActive(context.Background(), m); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// The recorded db.plist, as XML and as binary, holds an active Endpoint Security extension beside a
// network extension.
func TestRecordedSystemExtensions(t *testing.T) {
	recordedXML, err := os.ReadFile("testdata/db.plist")
	if err != nil {
		t.Fatal(err)
	}
	recordedBinary, err := os.ReadFile("testdata/db.bplist")
	if err != nil {
		t.Fatal(err)
	}
	for _, data := range [][]byte{recordedXML, recordedBinary} {
		m := newRecordedMac()
		m.files[fsPath(systemExtensions)] = &fstest.MapFile{Data: data}
		m.files[exampleSecurityApp] = app("com.example.security")
		converted := &convertingMac{recordedMac: m, xml: map[string][]byte{string(recordedBinary): recordedXML}}
		if got := endpointSecurityActive(context.Background(), converted); !reflect.DeepEqual(got, boolOf(true)) {
			t.Errorf("%.8s: %v, want true", data, got)
		}
		delete(m.files, exampleSecurityApp)
		if got := endpointSecurityActive(context.Background(), converted); !reflect.DeepEqual(got, boolOf(false)) {
			t.Errorf("%.8s without the host app: %v, want false", data, got)
		}
	}
}

func TestDiskEncryption(t *testing.T) {
	cases := []struct {
		name   string
		answer recordedCommand
		want   *bool
	}{
		{"on", recordedCommand{result: commandResult{stdout: []byte("true\n")}}, boolOf(true)},
		{"off", recordedCommand{result: commandResult{stdout: []byte("false\n"), exit: 1}}, boolOf(false)},
		{"another exit", recordedCommand{result: commandResult{exit: 2}}, nil},
		{"did not run", recordedCommand{err: errors.New("signal: killed")}, nil},
	}
	for _, c := range cases {
		m := newRecordedMac()
		m.commands["/usr/bin/fdesetup isactive"] = c.answer
		if got := diskEncryption(context.Background(), m); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

func TestScreenLock(t *testing.T) {
	managedUser := "Library/Managed Preferences/anna/com.apple.screensaver.plist"
	managedMachine := "Library/Managed Preferences/com.apple.screensaver.plist"
	cases := []struct {
		name   string
		change func(m *recordedMac)
		want   *report.ScreenLock
	}{
		{"the shorter of idle time and the longest display sleep", func(*recordedMac) {}, lockAfter(5)},
		{"the delay is added and rounded up", func(m *recordedMac) {
			m.files[fsPath(byHostPath)] = plist(`<key>idleTime</key><integer>300</integer><key>askForPassword</key><true/><key>askForPasswordDelay</key><integer>5</integer>`)
		}, lockAfter(6)},
		{"the display sleep when it is shorter", func(m *recordedMac) {
			m.files[fsPath(byHostPath)] = plist(`<key>idleTime</key><integer>1800</integer>` + askNow)
		}, lockAfter(10)},
		{"no password asked is off", func(m *recordedMac) {
			m.files[fsPath(byHostPath)] = plist(`<key>idleTime</key><integer>300</integer><key>askForPassword</key><integer>0</integer>`)
		}, lockOff},
		{"no askForPassword held is null", func(m *recordedMac) {
			m.files[fsPath(byHostPath)] = plist(`<key>idleTime</key><integer>300</integer><key>askForPasswordDelay</key><integer>0</integer>`)
		}, nil},
		{"no delay held is null", func(m *recordedMac) {
			m.files[fsPath(byHostPath)] = plist(`<key>idleTime</key><integer>300</integer><key>askForPassword</key><true/>`)
		}, nil},
		{"no idle time held is null", func(m *recordedMac) {
			m.files[fsPath(byHostPath)] = plist(askNow)
		}, nil},
		{"no ByHost preferences is null", func(m *recordedMac) {
			delete(m.files, fsPath(byHostPath))
		}, nil},
		{"the plain preferences of the person are not read", func(m *recordedMac) {
			m.files[fsPath(byHostPath)] = plist(`<key>idleTime</key><integer>300</integer>`)
			m.files[fsPath(userLockPath)] = plist(askNow)
		}, nil},
		{"an idle time of never takes the display sleep", func(m *recordedMac) {
			m.files[fsPath(byHostPath)] = plist(`<key>idleTime</key><integer>0</integer>` + askNow)
		}, lockAfter(10)},
		{"a negative idle time is not held", func(m *recordedMac) {
			m.files[fsPath(byHostPath)] = plist(`<key>idleTime</key><integer>-1</integer>` + askNow)
		}, nil},
		{"a negative delay is not held", func(m *recordedMac) {
			m.files[fsPath(byHostPath)] = plist(`<key>idleTime</key><integer>300</integer><key>askForPassword</key><true/><key>askForPasswordDelay</key><integer>-5</integer>`)
		}, nil},
		{"a display sleep of never on one source takes the idle time", func(m *recordedMac) {
			m.files[fsPath(byHostPath)] = plist(`<key>idleTime</key><integer>1800</integer>` + askNow)
			m.commands["/usr/bin/pmset -g custom"] = recordedCommand{result: commandResult{stdout: []byte(strings.Replace(pmsetCustom, "displaysleep         10", "displaysleep         0", 1))}}
		}, lockAfter(30)},
		{"no idle time and no display sleep is off", func(m *recordedMac) {
			m.files[fsPath(byHostPath)] = plist(`<key>idleTime</key><integer>0</integer>` + askNow)
			m.commands["/usr/bin/pmset -g custom"] = recordedCommand{result: commandResult{stdout: []byte(" displaysleep 0\n")}}
		}, lockOff},
		{"the managed profile of the person wins", func(m *recordedMac) {
			m.files[managedUser] = plist(`<key>idleTime</key><integer>600</integer><key>askForPassword</key><true/><key>askForPasswordDelay</key><integer>0</integer>`)
		}, lockAfter(10)},
		{"a managed key wins key by key", func(m *recordedMac) {
			m.files[managedMachine] = plist(`<key>askForPassword</key><integer>0</integer>`)
		}, lockOff},
		{"the managed profile of the person wins over the one of the machine", func(m *recordedMac) {
			m.files[managedUser] = plist(`<key>askForPasswordDelay</key><integer>60</integer>`)
			m.files[managedMachine] = plist(`<key>askForPasswordDelay</key><integer>0</integer>`)
		}, lockAfter(6)},
		{"a full managed profile needs no hardware UUID", func(m *recordedMac) {
			m.files[managedMachine] = plist(`<key>idleTime</key><integer>300</integer><key>askForPassword</key><true/><key>askForPasswordDelay</key><integer>0</integer>`)
			m.uuidErr = errors.New("ioreg failed")
		}, lockAfter(5)},
		{"no hardware UUID is null", func(m *recordedMac) { m.uuid = "" }, nil},
		{"a failed hardware UUID read is null", func(m *recordedMac) { m.uuidErr = errors.New("ioreg failed") }, nil},
		{"an unreadable preference is null", func(m *recordedMac) { m.unreadable[byHostPath] = true }, nil},
		{"an unreadable managed profile is null, whatever the lower sources hold", func(m *recordedMac) {
			m.files[managedMachine] = plist(``)
			m.unreadable["/"+managedMachine] = true
		}, nil},
		{"a binary preference that plutil cannot convert is null", func(m *recordedMac) {
			m.files[fsPath(byHostPath)] = &fstest.MapFile{Data: []byte("bplist00")}
		}, nil},
		{"a value of another type is null", func(m *recordedMac) {
			m.files[fsPath(byHostPath)] = plist(`<key>idleTime</key><string>300</string>`)
		}, nil},
		{"a broken preference is null", func(m *recordedMac) {
			m.files[fsPath(byHostPath)] = &fstest.MapFile{Data: []byte(`<?xml version="1.0"?><plist><dict><key>askForPassword</key>`)}
		}, nil},
		{"a failed pmset is null", func(m *recordedMac) {
			m.commands["/usr/bin/pmset -g custom"] = recordedCommand{result: commandResult{exit: 1}}
		}, nil},
		{"a pmset that exits with an error after its output is null", func(m *recordedMac) {
			m.commands["/usr/bin/pmset -g custom"] = recordedCommand{result: commandResult{stdout: []byte(pmsetCustom), exit: 1}}
		}, nil},
		{"pmset with no display sleep is null", func(m *recordedMac) {
			m.commands["/usr/bin/pmset -g custom"] = recordedCommand{result: commandResult{stdout: []byte("AC Power:\n sleep 1\n")}}
		}, nil},
		{"an unknown account is null", func(m *recordedMac) { delete(m.accounts, "501") }, nil},
		{"an account name that leaves its folder is null", func(m *recordedMac) {
			m.accounts["501"] = macAccount{name: "../anna", home: annaHome}
		}, nil},
		{"a relative home is null", func(m *recordedMac) {
			m.accounts["501"] = macAccount{name: "anna", home: "Users/anna"}
		}, nil},
	}
	for _, c := range cases {
		m := newRecordedMac()
		c.change(m)
		if got := screenLock(context.Background(), m, Input{Person: "501"}); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %s, want %s", c.name, lockText(got), lockText(c.want))
		}
		if c.name == "a full managed profile needs no hardware UUID" && m.uuidReads != 0 {
			t.Errorf("%s: the hardware UUID was read", c.name)
		}
	}
}

func lockText(l *report.ScreenLock) string {
	switch {
	case l == nil:
		return "null"
	case l.Minutes == nil:
		return fmt.Sprintf("on %v", l.On)
	}
	return fmt.Sprintf("on %v after %d minutes", l.On, *l.Minutes)
}

// The lock is that of the person who signed the device in. With no person, or a person that is no
// uid, nothing names the preferences to read.
func TestScreenLockWithoutAPersonIsNull(t *testing.T) {
	for _, person := range []string{"", "anna", "S-1-5-21-1-2-3-1001", "501/../0"} {
		m := newRecordedMac()
		m.accounts[person] = m.accounts["501"]
		if got := screenLock(context.Background(), m, Input{Person: person}); got != nil {
			t.Errorf("person %q gave %s", person, lockText(got))
		}
	}
}

func TestAutoUpdates(t *testing.T) {
	managed := fsPath(managedPreferences + "/com.apple.SoftwareUpdate.plist")
	cases := []struct {
		name   string
		change func(m *recordedMac)
		want   *bool
	}{
		{"both true is on", func(*recordedMac) {}, boolOf(true)},
		{"one false is off", func(m *recordedMac) {
			m.files[fsPath(updatePath)] = plist(`<key>AutomaticCheckEnabled</key><true/><key>AutomaticallyInstallMacOSUpdates</key><false/>`)
		}, boolOf(false)},
		{"one false is off with the other not held", func(m *recordedMac) {
			m.files[fsPath(updatePath)] = plist(`<key>AutomaticCheckEnabled</key><false/>`)
		}, boolOf(false)},
		{"no install key held is null", func(m *recordedMac) {
			m.files[fsPath(updatePath)] = plist(`<key>AutomaticCheckEnabled</key><true/>`)
		}, nil},
		{"no check key held is the default of macOS, which checks", func(m *recordedMac) {
			m.files[fsPath(updatePath)] = plist(`<key>AutomaticallyInstallMacOSUpdates</key><integer>1</integer>`)
		}, boolOf(true)},
		{"no check key held and the install off is off", func(m *recordedMac) {
			m.files[fsPath(updatePath)] = plist(`<key>AutomaticallyInstallMacOSUpdates</key><false/>`)
		}, boolOf(false)},
		{"no list is null", func(m *recordedMac) { delete(m.files, fsPath(updatePath)) }, nil},
		{"the managed profile wins key by key", func(m *recordedMac) {
			m.files[managed] = plist(`<key>AutomaticallyInstallMacOSUpdates</key><false/>`)
		}, boolOf(false)},
		{"the managed profile completes the keys", func(m *recordedMac) {
			m.files[fsPath(updatePath)] = plist(`<key>AutomaticCheckEnabled</key><true/>`)
			m.files[managed] = plist(`<key>AutomaticallyInstallMacOSUpdates</key><true/>`)
		}, boolOf(true)},
		{"an unreadable list is null", func(m *recordedMac) { m.unreadable[updatePath] = true }, nil},
		{"a value of another type is null", func(m *recordedMac) {
			m.files[fsPath(updatePath)] = plist(`<key>AutomaticCheckEnabled</key><string>YES</string><key>AutomaticallyInstallMacOSUpdates</key><false/>`)
		}, nil},
	}
	for _, c := range cases {
		m := newRecordedMac()
		c.change(m)
		if got := autoUpdates(context.Background(), m); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

func TestListedAppInstalled(t *testing.T) {
	passwordManagers := appSearch{roots: []string{"/Applications"}, products: PasswordManagers}
	antivirus := appSearch{roots: []string{"/Applications", "/Library/Application Support"}, products: Antivirus}
	cases := []struct {
		name   string
		search appSearch
		change func(m *recordedMac)
		want   *bool
	}{
		{"an app at the top of the folder", passwordManagers, func(*recordedMac) {}, boolOf(true)},
		{"an app one folder down", antivirus, func(*recordedMac) {}, boolOf(true)},
		{"no listed app", passwordManagers, func(m *recordedMac) {
			delete(m.files, "Applications/Bitwarden.app/Contents/Info.plist")
		}, boolOf(false)},
		{"another app that names a listed ID is not it", passwordManagers, func(m *recordedMac) {
			m.files["Applications/Bitwarden.app/Contents/Info.plist"] = plist(`<key>CFBundleIdentifier</key><string>com.example.helper</string><key>NSUpdateSecurityPolicy</key><string>com.bitwarden.desktop</string>`)
		}, boolOf(false)},
		{"an ID that only starts like a listed one is not it", passwordManagers, func(m *recordedMac) {
			m.files["Applications/Bitwarden.app/Contents/Info.plist"] = app("com.bitwarden.desktop.helper")
		}, boolOf(false)},
		{"an app two folders down is not searched", antivirus, func(m *recordedMac) {
			delete(m.files, "Library/Application Support/Microsoft/Defender.app/Contents/Info.plist")
			m.files["Library/Application Support/Microsoft/Defender/Defender.app/Contents/Info.plist"] = app("com.microsoft.wdav")
		}, boolOf(false)},
		{"an unreadable folder with no find is null", passwordManagers, func(m *recordedMac) {
			delete(m.files, "Applications/Bitwarden.app/Contents/Info.plist")
			m.unreadable["/Applications/Utilities"] = true
		}, nil},
		{"an unreadable Info.plist with no find is null", passwordManagers, func(m *recordedMac) {
			delete(m.files, "Applications/Bitwarden.app/Contents/Info.plist")
			m.unreadable["/Applications/Safari.app/Contents/Info.plist"] = true
		}, nil},
		{"an unreadable Info.plist does not hide a find", passwordManagers, func(m *recordedMac) {
			m.unreadable["/Applications/Safari.app/Contents/Info.plist"] = true
		}, boolOf(true)},
		{"an unlistable folder of macOS is passed over", antivirus, func(m *recordedMac) {
			delete(m.files, "Library/Application Support/Microsoft/Defender.app/Contents/Info.plist")
			m.files["Library/Application Support/com.apple.TCC/TCC.db"] = &fstest.MapFile{}
			m.unreadable["/Library/Application Support/com.apple.TCC"] = true
		}, boolOf(false)},
		{"a listed ID whose Info.plist plutil cannot convert is null", passwordManagers, func(m *recordedMac) {
			m.files["Applications/Bitwarden.app/Contents/Info.plist"] = &fstest.MapFile{Data: []byte("bplist00 com.bitwarden.desktop")}
		}, nil},
		{"an unreadable root is null", antivirus, func(m *recordedMac) {
			delete(m.files, "Library/Application Support/Microsoft/Defender.app/Contents/Info.plist")
			m.unreadable["/Library/Application Support"] = true
		}, nil},
		{"a search past its bound with no find is null", passwordManagers, func(m *recordedMac) {
			delete(m.files, "Applications/Bitwarden.app/Contents/Info.plist")
			for i := range maxAppEntries {
				m.files[fmt.Sprintf("Applications/App%04d.app/Contents/Info.plist", i)] = app("com.example.app")
			}
		}, nil},
	}
	for _, c := range cases {
		m := newRecordedMac()
		c.change(m)
		if got := listedAppInstalled(context.Background(), m, c.search); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// A search stopped by the end of its context has not read each folder, so no find is null.
func TestCancelledAppSearchIsNull(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	m := newRecordedMac()
	delete(m.files, "Applications/Bitwarden.app/Contents/Info.plist")
	if got := listedAppInstalled(ctx, m, appSearch{roots: []string{"/Applications"}, products: PasswordManagers}); got != nil {
		t.Errorf("a cancelled search gave %v", *got)
	}
}

// Each value that cannot be read is null and on notRead. None becomes false.
func TestUnreadValuesGoOnNotRead(t *testing.T) {
	m := newRecordedMac()
	m.commands = map[string]recordedCommand{}
	m.unreadable["/Applications"] = true
	m.unreadable["/Library/Application Support"] = true
	m.unreadable[updatePath] = true
	reads := readValues(context.Background(), m, Input{Person: "501"})
	reads.OS = report.OS{Family: report.MacOS, Version: "15.2", Build: "24C101", Arch: report.ARM64}
	built, err := report.Build(report.BuildInput{AgentVersion: "0.1.0", Reads: reads})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{report.FieldDiskEncryption, report.FieldScreenLock, report.FieldAutoUpdates, report.FieldAntivirus, report.FieldPasswordManager}
	if !reflect.DeepEqual(built.NotRead, want) {
		t.Errorf("notRead %v, want %v", built.NotRead, want)
	}
	if built.DiskEncryption != nil || built.ScreenLock != nil || built.AutoUpdates != nil || built.Antivirus != nil || built.PasswordManager != nil {
		t.Errorf("an unread value is not null: %+v", built)
	}
}

func TestReadsOfARecordedMac(t *testing.T) {
	m := newRecordedMac()
	got := readValues(context.Background(), m, Input{Person: "501"})
	want := report.Reads{
		DiskEncryption:  boolOf(true),
		ScreenLock:      lockAfter(5),
		AutoUpdates:     boolOf(true),
		Antivirus:       boolOf(true),
		PasswordManager: boolOf(true),
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("reads %+v, want %+v", got, want)
	}
}

// The lock that the user part read in the person's session counts only while no managed profile
// holds a key. It wins key by key over the ByHost preferences, and a session with no idle time
// takes the idle time of macOS.
func TestScreenLockFromTheSession(t *testing.T) {
	managedMachine := "Library/Managed Preferences/com.apple.screensaver.plist"
	seconds := func(n float64) *float64 { return &n }
	ask := func(b bool) *bool { return &b }
	recordedSession := &SessionLock{AskForPassword: ask(true), DelaySeconds: seconds(300)}
	cases := []struct {
		name    string
		change  func(m *recordedMac)
		session *SessionLock
		want    *report.ScreenLock
	}{
		{"no ByHost keys: the default idle time, the longest display sleep and the delay", func(m *recordedMac) {
			delete(m.files, fsPath(byHostPath))
		}, recordedSession, lockAfter(15)},
		{"the default idle time when it is shorter than the display sleep", func(m *recordedMac) {
			delete(m.files, fsPath(byHostPath))
			m.commands["/usr/bin/pmset -g custom"] = recordedCommand{result: commandResult{stdout: []byte(" displaysleep 0\n")}}
		}, recordedSession, lockAfter(25)},
		{"an idle time of the session", func(m *recordedMac) {
			delete(m.files, fsPath(byHostPath))
		}, &SessionLock{AskForPassword: ask(true), DelaySeconds: seconds(0), IdleSeconds: seconds(300)}, lockAfter(5)},
		{"a session with the lock off", func(m *recordedMac) {
			delete(m.files, fsPath(byHostPath))
		}, &SessionLock{AskForPassword: ask(false)}, lockOff},
		{"the session wins over the ByHost preferences, key by key", func(*recordedMac) {}, recordedSession, lockAfter(10)},
		{"a session with no askForPassword and no ByHost keys is null", func(m *recordedMac) {
			delete(m.files, fsPath(byHostPath))
		}, &SessionLock{DelaySeconds: seconds(0)}, nil},
		{"a managed key leaves the session out", func(m *recordedMac) {
			delete(m.files, fsPath(byHostPath))
			m.files[managedMachine] = plist(`<key>askForPasswordDelay</key><integer>60</integer>`)
		}, &SessionLock{AskForPassword: ask(true), DelaySeconds: seconds(0), IdleSeconds: seconds(300)}, nil},
		{"a full managed profile wins over the session", func(m *recordedMac) {
			m.files[managedMachine] = plist(`<key>idleTime</key><integer>120</integer>` + askNow)
		}, &SessionLock{AskForPassword: ask(false)}, lockAfter(2)},
		{"no session and no ByHost keys is null", func(m *recordedMac) {
			delete(m.files, fsPath(byHostPath))
		}, nil, nil},
	}
	for _, c := range cases {
		m := newRecordedMac()
		c.change(m)
		if got := screenLock(context.Background(), m, Input{Person: "501", Session: c.session}); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %s, want %s", c.name, lockText(got), lockText(c.want))
		}
	}
}

// The ByHost preferences of the person are read only through the no-follow open.
func TestByHostIsAFileOfThePerson(t *testing.T) {
	m := newRecordedMac()
	var read []string
	person := &personReadingMac{recordedMac: m, read: &read}
	if got := screenLock(context.Background(), person, Input{Person: "501"}); !reflect.DeepEqual(got, lockAfter(5)) {
		t.Fatalf("lock %s", lockText(got))
	}
	if len(read) != 1 || read[0] != byHostPath {
		t.Errorf("person files read: %v", read)
	}
}

type personReadingMac struct {
	*recordedMac
	read *[]string
}

func (p *personReadingMac) readPersonFile(file personFile, limit int64) ([]byte, error) {
	*p.read = append(*p.read, file.path())
	return p.recordedMac.readPersonFile(file, limit)
}

const (
	xprotectPrimary = "private/var/protected/xprotect/XProtect.bundle/Contents/Info.plist"
	xprotectLegacy  = "Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist"
	passwordsPlist  = "System/Applications/Passwords.app/Contents/Info.plist"
	csrutilStatus   = "/usr/bin/csrutil status"
)

// withBuiltInTools gives the recorded Mac the tools of macOS 15: both copies of XProtect, System
// Integrity Protection on, and the Passwords app.
func withBuiltInTools(m *recordedMac) {
	m.files[xprotectPrimary] = plist(`<key>CFBundleIdentifier</key><string>com.apple.XProtect</string><key>CFBundleShortVersionString</key><string>5276</string>`)
	m.files[xprotectLegacy] = plist(`<key>CFBundleIdentifier</key><string>com.apple.XProtect</string><key>CFBundleShortVersionString</key><string>5272</string>`)
	m.files[passwordsPlist] = app("com.apple.Passwords")
	m.commands[csrutilStatus] = recordedCommand{result: commandResult{stdout: []byte("System Integrity Protection status: enabled.\n")}}
}

// withoutListedApps keeps the folders that the search reads, with no listed app in them.
func withoutListedApps(m *recordedMac) {
	delete(m.files, "Applications/Bitwarden.app/Contents/Info.plist")
	delete(m.files, "Library/Application Support/Microsoft/Defender.app/Contents/Info.plist")
	m.files["Library/Application Support/Microsoft/Office.app/Contents/Info.plist"] = app("com.microsoft.Office")
}

func TestXProtectOn(t *testing.T) {
	cases := []struct {
		name   string
		change func(m *recordedMac)
		want   *bool
	}{
		{"both copies with the protection on", func(*recordedMac) {}, boolOf(true)},
		{"only the copy of macOS 13 and 14", func(m *recordedMac) {
			delete(m.files, xprotectPrimary)
		}, boolOf(true)},
		{"only the copy that macOS 15 prefers", func(m *recordedMac) {
			delete(m.files, xprotectLegacy)
		}, boolOf(true)},
		{"an unreadable preferred copy falls back to the other", func(m *recordedMac) {
			m.unreadable["/"+xprotectPrimary] = true
		}, boolOf(true)},
		{"no bundle is off", func(m *recordedMac) {
			delete(m.files, xprotectPrimary)
			delete(m.files, xprotectLegacy)
		}, boolOf(false)},
		{"a bundle with another ID is not XProtect", func(m *recordedMac) {
			delete(m.files, xprotectPrimary)
			m.files[xprotectLegacy] = app("com.apple.XProtectFramework.XProtect")
		}, boolOf(false)},
		{"no bundle found and one unreadable is null", func(m *recordedMac) {
			delete(m.files, xprotectLegacy)
			m.unreadable["/"+xprotectPrimary] = true
		}, nil},
		{"the protection off is null", func(m *recordedMac) {
			m.commands[csrutilStatus] = recordedCommand{result: commandResult{stdout: []byte("System Integrity Protection status: disabled.\n")}}
		}, nil},
		{"csrutil with no output is null", func(m *recordedMac) {
			m.commands[csrutilStatus] = recordedCommand{}
		}, nil},
		{"another ID in the preferred copy and an unreadable other copy is null", func(m *recordedMac) {
			m.files[xprotectPrimary] = app("com.apple.XProtectFramework.XProtect")
			m.unreadable["/"+xprotectLegacy] = true
		}, nil},
		{"a custom configuration is null", func(m *recordedMac) {
			m.commands[csrutilStatus] = recordedCommand{result: commandResult{stdout: []byte("System Integrity Protection status: unknown (Custom Configuration).\n\nConfiguration:\n\tApple Internal: disabled\n")}}
		}, nil},
		{"another first line is null", func(m *recordedMac) {
			m.commands[csrutilStatus] = recordedCommand{result: commandResult{stdout: []byte("\nSystem Integrity Protection status: enabled.\n")}}
		}, nil},
		{"csrutil that exits 1 is null", func(m *recordedMac) {
			m.commands[csrutilStatus] = recordedCommand{result: commandResult{stdout: []byte("System Integrity Protection status: enabled.\n"), exit: 1}}
		}, nil},
		{"csrutil that does not run is null", func(m *recordedMac) {
			delete(m.commands, csrutilStatus)
		}, nil},
		{"no bundle needs no csrutil", func(m *recordedMac) {
			delete(m.files, xprotectPrimary)
			delete(m.files, xprotectLegacy)
			delete(m.commands, csrutilStatus)
		}, boolOf(false)},
	}
	for _, c := range cases {
		m := newRecordedMac()
		withBuiltInTools(m)
		c.change(m)
		if got := xprotectOn(context.Background(), m); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// A Mac with only the tools of macOS 15 and later reads antivirus and a password manager.
func TestReadsOfAMacWithOnlyBuiltInTools(t *testing.T) {
	m := newRecordedMac()
	withBuiltInTools(m)
	withoutListedApps(m)
	got := readValues(context.Background(), m, Input{Person: "501"})
	if !reflect.DeepEqual(got.Antivirus, boolOf(true)) || !reflect.DeepEqual(got.PasswordManager, boolOf(true)) {
		t.Errorf("antivirus %v, password manager %v, want both true", got.Antivirus, got.PasswordManager)
	}
}

// A binary Info.plist of a built-in tool is converted.
func TestBinaryBuiltInToolsAreFound(t *testing.T) {
	m := newRecordedMac()
	withoutListedApps(m)
	m.files[passwordsPlist] = &fstest.MapFile{Data: []byte("bplist00 com.apple.Passwords")}
	converted := &convertingMac{recordedMac: m, xml: map[string][]byte{
		"bplist00 com.apple.Passwords": app("com.apple.Passwords").Data,
	}}
	if got := readValues(context.Background(), converted, Input{Person: "501"}).PasswordManager; !reflect.DeepEqual(got, boolOf(true)) {
		t.Errorf("password manager %v, want true", got)
	}
	withBuiltInTools(m)
	delete(m.files, xprotectPrimary)
	m.files[xprotectLegacy] = &fstest.MapFile{Data: []byte("bplist00 com.apple.XProtect")}
	converted.xml["bplist00 com.apple.XProtect"] = app("com.apple.XProtect").Data
	if got := xprotectOn(context.Background(), converted); !reflect.DeepEqual(got, boolOf(true)) {
		t.Errorf("XProtect %v, want true", got)
	}
}

func TestBuiltInToolsJoinTheListedApps(t *testing.T) {
	cases := []struct {
		name                       string
		change                     func(m *recordedMac)
		antivirus, passwordManager *bool
	}{
		{"macOS 13 and 14: XProtect without the Passwords app", func(m *recordedMac) {
			withoutListedApps(m)
			delete(m.files, xprotectPrimary)
			delete(m.files, passwordsPlist)
		}, boolOf(true), boolOf(false)},
		{"a listed app with XProtect off", func(m *recordedMac) {
			m.commands[csrutilStatus] = recordedCommand{result: commandResult{stdout: []byte("System Integrity Protection status: disabled.\n")}}
		}, boolOf(true), boolOf(true)},
		{"no XProtect and no listed app is false", func(m *recordedMac) {
			withoutListedApps(m)
			delete(m.files, xprotectPrimary)
			delete(m.files, xprotectLegacy)
		}, boolOf(false), boolOf(true)},
		{"an Endpoint Security extension with no XProtect and no listed app", func(m *recordedMac) {
			withoutListedApps(m)
			delete(m.files, xprotectPrimary)
			delete(m.files, xprotectLegacy)
			m.files[fsPath(systemExtensions)] = systemExtensionsDB(exampleVPN, exampleSecurity)
			m.files[exampleSecurityApp] = app("com.example.security")
		}, boolOf(true), boolOf(true)},
		{"an unreadable db.plist with no XProtect and no listed app is null", func(m *recordedMac) {
			withoutListedApps(m)
			delete(m.files, xprotectPrimary)
			delete(m.files, xprotectLegacy)
			m.unreadable[systemExtensions] = true
		}, nil, boolOf(true)},
		{"XProtect on wins over an unreadable db.plist", func(m *recordedMac) {
			withoutListedApps(m)
			m.unreadable[systemExtensions] = true
		}, boolOf(true), boolOf(true)},
		{"XProtect with the protection off and no listed app is null", func(m *recordedMac) {
			withoutListedApps(m)
			m.commands[csrutilStatus] = recordedCommand{result: commandResult{stdout: []byte("System Integrity Protection status: disabled.\n")}}
		}, nil, boolOf(true)},
		{"an app in /Applications that claims the ID of the Passwords app is not it", func(m *recordedMac) {
			withoutListedApps(m)
			delete(m.files, passwordsPlist)
			m.files["Applications/Passwords.app/Contents/Info.plist"] = app("com.apple.Passwords")
		}, boolOf(true), boolOf(false)},
		{"XProtect unread and no listed app is null", func(m *recordedMac) {
			withoutListedApps(m)
			delete(m.commands, csrutilStatus)
		}, nil, boolOf(true)},
		{"XProtect on wins over an unreadable search", func(m *recordedMac) {
			m.unreadable["/Applications"] = true
			m.unreadable["/Library/Application Support"] = true
		}, boolOf(true), boolOf(true)},
		{"an unreadable Passwords app and no listed app is null", func(m *recordedMac) {
			withoutListedApps(m)
			m.unreadable["/"+passwordsPlist] = true
		}, boolOf(true), nil},
		{"an unreadable Passwords app does not hide a listed app", func(m *recordedMac) {
			m.unreadable["/"+passwordsPlist] = true
		}, boolOf(true), boolOf(true)},
		{"no Passwords app and an unreadable search is null", func(m *recordedMac) {
			delete(m.files, passwordsPlist)
			m.unreadable["/Applications"] = true
		}, boolOf(true), nil},
	}
	for _, c := range cases {
		m := newRecordedMac()
		withBuiltInTools(m)
		c.change(m)
		got := readValues(context.Background(), m, Input{Person: "501"})
		if !reflect.DeepEqual(got.Antivirus, c.antivirus) || !reflect.DeepEqual(got.PasswordManager, c.passwordManager) {
			t.Errorf("%s: antivirus %v, password manager %v, want %v and %v", c.name, got.Antivirus, got.PasswordManager, c.antivirus, c.passwordManager)
		}
	}
}
