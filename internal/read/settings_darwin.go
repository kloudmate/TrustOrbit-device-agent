package read

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/kloudmate/trustorbit-device-agent/internal/report"
)

const (
	// maxPlistBytes bounds each property list. Real ones are a few KiB.
	maxPlistBytes = 1 << 20
	// maxAppEntries bounds the folder entries that the search of listed apps visits.
	maxAppEntries = 5000
	// appDepth is how deep the search of listed apps goes: an app at the top of a folder, or one
	// folder down, as vendors install theirs.
	appDepth = 2
)

// macSystem holds the sources of the reads, so tests run over recorded answers.
type macSystem interface {
	// command runs a program by its absolute path. An error is a program that did not run or did not
	// end in time. A program that ran gives its exit code.
	command(ctx context.Context, path string, args ...string) (commandResult, error)
	// readFile reads at most limit bytes, and fails past them. A missing file gives fs.ErrNotExist.
	readFile(path string, limit int64) ([]byte, error)
	// readPersonFile reads a file under the home of a person as readFile does, and follows no link
	// on the way: the person owns each folder below the home and could point it anywhere.
	readPersonFile(file personFile, limit int64) ([]byte, error)
	// convertPlist converts a binary property list to XML, from its bytes.
	convertPlist(ctx context.Context, data []byte) ([]byte, error)
	readDir(path string) ([]fs.DirEntry, error)
	account(uid string) (macAccount, error)
	// hardwareUUID names the ByHost preferences. It is empty when the Mac holds none.
	hardwareUUID(ctx context.Context) (string, error)
}

type commandResult struct {
	stdout []byte
	exit   int
}

// personFile names a file below the home of a person.
type personFile struct {
	home string
	// rel is the path below the home, in its folders.
	rel []string
}

func (f personFile) path() string {
	return filepath.Join(append([]string{f.home}, f.rel...)...)
}

// macAccount is the local account that signed the device in.
type macAccount struct {
	name string
	home string
}

const (
	managedPreferences = "/Library/Managed Preferences"
	screenSaverDomain  = "com.apple.screensaver"
	softwareUpdate     = "com.apple.SoftwareUpdate"
)

var (
	uidPattern         = regexp.MustCompile(`^[0-9]{1,10}$`)
	accountNamePattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,254}$`)
)

func readValues(ctx context.Context, sys macSystem, in Input) report.Reads {
	return report.Reads{
		DiskEncryption: diskEncryption(ctx, sys),
		ScreenLock:     screenLock(ctx, sys, in),
		AutoUpdates:    autoUpdates(ctx, sys),
		Antivirus: eitherFound(
			xprotectOn(ctx, sys),
			endpointSecurityActive(ctx, sys),
			listedAppInstalled(ctx, sys, appSearch{roots: []string{"/Applications", "/Library/Application Support"}, products: Antivirus}),
		),
		PasswordManager: eitherFound(
			bundleFound(ctx, sys, passwordsApp, PasswordsAppID),
			listedAppInstalled(ctx, sys, appSearch{roots: []string{"/Applications"}, products: installedPasswordManagers()}),
		),
	}
}

// diskEncryption reads FileVault. fdesetup isactive exits 0 when it is on and 1 when it is off. Any
// other end is not a value.
func diskEncryption(ctx context.Context, sys macSystem) *bool {
	out, err := sys.command(ctx, "/usr/bin/fdesetup", "isactive")
	if err != nil {
		return nil
	}
	switch out.exit {
	case 0:
		return boolOf(true)
	case 1:
		return boolOf(false)
	}
	return nil
}

// lockPreferences are the screen saver keys, each nil until a source holds it.
type lockPreferences struct {
	idleSeconds  *float64
	askPassword  *bool
	delaySeconds *float64
}

// defaultIdleSeconds is the idle time of the screen saver of macOS when no source holds one.
const defaultIdleSeconds = 20 * 60

func (p lockPreferences) empty() bool {
	return p.idleSeconds == nil && p.askPassword == nil && p.delaySeconds == nil
}

// takeSession keeps each key of the session lock that no earlier source held.
func (p *lockPreferences) takeSession(l SessionLock) {
	if p.idleSeconds == nil {
		p.idleSeconds = l.IdleSeconds
	}
	if p.askPassword == nil {
		p.askPassword = l.AskForPassword
	}
	if p.delaySeconds == nil {
		p.delaySeconds = l.DelaySeconds
	}
}

func (p lockPreferences) complete() bool {
	return p.idleSeconds != nil && p.askPassword != nil && p.delaySeconds != nil
}

// screenLock reads the lock of the person's own screen saver. A managed profile wins key by key
// over the person's sources. While the managed profiles hold none of the keys, the lock that the
// user part read in the person's session comes next, then the ByHost preferences of the person. A
// key that no source holds is not a value, so the lock is null.
func screenLock(ctx context.Context, sys macSystem, in Input) *report.ScreenLock {
	if !uidPattern.MatchString(in.Person) {
		return nil
	}
	account, err := sys.account(in.Person)
	if err != nil || !accountNamePattern.MatchString(account.name) || !filepath.IsAbs(account.home) {
		return nil
	}
	var prefs lockPreferences
	for _, path := range []string{
		filepath.Join(managedPreferences, account.name, screenSaverDomain+".plist"),
		filepath.Join(managedPreferences, screenSaverDomain+".plist"),
	} {
		dict, err := readPlist(ctx, sys, path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil || prefs.take(dict) != nil {
			return nil
		}
	}
	fromSession := prefs.empty() && in.Session != nil
	if fromSession {
		prefs.takeSession(*in.Session)
	}
	if !prefs.complete() {
		uuid, err := sys.hardwareUUID(ctx)
		if err != nil || uuid == "" {
			return nil
		}
		byHost := personFile{home: account.home, rel: []string{"Library", "Preferences", "ByHost", screenSaverDomain + "." + uuid + ".plist"}}
		data, err := sys.readPersonFile(byHost, maxPlistBytes)
		switch {
		case errors.Is(err, fs.ErrNotExist):
		case err != nil:
			return nil
		default:
			dict, err := plistOf(ctx, sys, data)
			if err != nil || prefs.take(dict) != nil {
				return nil
			}
		}
	}
	if fromSession && prefs.idleSeconds == nil {
		// macOS starts the screen saver after its default idle time when the person never set one.
		idle := float64(defaultIdleSeconds)
		prefs.idleSeconds = &idle
	}
	if prefs.askPassword == nil {
		return nil
	}
	if !*prefs.askPassword {
		return &report.ScreenLock{On: false}
	}
	if !prefs.complete() {
		return nil
	}
	displaySeconds, err := displaySleepSeconds(ctx, sys)
	if err != nil {
		return nil
	}
	idle := shorterIdle(*prefs.idleSeconds, displaySeconds)
	if idle == 0 {
		// Neither the screen saver nor the display sleep ever starts, so no idle lock comes.
		return &report.ScreenLock{On: false}
	}
	minutes := int(math.Ceil((idle + *prefs.delaySeconds) / 60))
	return &report.ScreenLock{On: true, Minutes: &minutes}
}

// take keeps each key of the dict that no earlier source held.
func (p *lockPreferences) take(dict plistDict) error {
	if p.idleSeconds == nil {
		n, ok, err := dict.number("idleTime")
		if err != nil {
			return err
		}
		if ok && n >= 0 {
			p.idleSeconds = &n
		}
	}
	if p.askPassword == nil {
		b, ok, err := dict.boolean("askForPassword")
		if err != nil {
			return err
		}
		if ok {
			p.askPassword = &b
		}
	}
	if p.delaySeconds == nil {
		n, ok, err := dict.number("askForPasswordDelay")
		if err != nil {
			return err
		}
		if ok && n >= 0 {
			p.delaySeconds = &n
		}
	}
	return nil
}

// shorterIdle gives the shorter of two idle times in seconds, where 0 is never.
func shorterIdle(a, b float64) float64 {
	switch {
	case a == 0:
		return b
	case b == 0:
		return a
	}
	return math.Min(a, b)
}

var displaySleepPattern = regexp.MustCompile(`^\s+displaysleep\s+([0-9]+)\b`)

// displaySleepSeconds gives the longest display sleep of the power sources of pmset, as the screen
// stays unlocked longest there. 0 is never, and never is the longest.
func displaySleepSeconds(ctx context.Context, sys macSystem) (float64, error) {
	out, err := sys.command(ctx, "/usr/bin/pmset", "-g", "custom")
	if err != nil {
		return 0, err
	}
	if out.exit != 0 {
		return 0, fmt.Errorf("pmset exited %d", out.exit)
	}
	longest, found := -1, false
	scanner := bufio.NewScanner(bytes.NewReader(out.stdout))
	for scanner.Scan() {
		m := displaySleepPattern.FindStringSubmatch(scanner.Text())
		if m == nil {
			continue
		}
		minutes, err := strconv.Atoi(m[1])
		if err != nil {
			return 0, err
		}
		found = true
		if minutes == 0 {
			return 0, nil
		}
		longest = max(longest, minutes)
	}
	if err := scanner.Err(); err != nil {
		return 0, err
	}
	if !found {
		return 0, errors.New("pmset gave no display sleep")
	}
	return float64(longest * 60), nil
}

// autoUpdates reads the two keys of Software Update. A managed profile wins key by key. One false
// is off. Both true is on. macOS checks for updates when no source holds AutomaticCheckEnabled, so
// that absence is on. The default of AutomaticallyInstallMacOSUpdates differs across macOS versions,
// so its absence, with none false, is not a value.
func autoUpdates(ctx context.Context, sys macSystem) *bool {
	const checkKey = "AutomaticCheckEnabled"
	keys := []string{checkKey, "AutomaticallyInstallMacOSUpdates"}
	values := map[string]bool{}
	for _, path := range []string{
		filepath.Join(managedPreferences, softwareUpdate+".plist"),
		filepath.Join("/Library/Preferences", softwareUpdate+".plist"),
	} {
		dict, err := readPlist(ctx, sys, path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil
		}
		for _, key := range keys {
			if _, held := values[key]; held {
				continue
			}
			on, ok, err := dict.boolean(key)
			if err != nil {
				return nil
			}
			if ok {
				values[key] = on
			}
		}
	}
	if _, held := values[checkKey]; !held {
		values[checkKey] = true
	}
	for _, key := range keys {
		if on, ok := values[key]; ok && !on {
			return boolOf(false)
		}
	}
	if len(values) == len(keys) {
		return boolOf(true)
	}
	return nil
}

// passwordsApp is where macOS 15 and later keep the Passwords app, with the other apps of macOS
// on the sealed system volume: https://support.apple.com/guide/security/secd698747c9/web
const passwordsApp = "/System/Applications/Passwords.app"

// installedPasswordManagers are the password managers that a person installs. The Passwords app
// counts only from the sealed system volume, so an app in /Applications that claims its ID does
// not.
func installedPasswordManagers() []Product {
	var products []Product
	for _, p := range PasswordManagers {
		if !slices.Contains(p.BundleIDs, PasswordsAppID) {
			products = append(products, p)
		}
	}
	return products
}

// xprotectBundles hold the rules of XProtect. macOS 15 and later keep the copy that XProtect
// prefers in /private/var/protected/xprotect, and fall back to the one in /Library/Apple, where
// earlier versions keep their only copy. Apple names neither path; xprotect(8) on the Mac does,
// and https://eclecticlight.co/2024/09/25/how-xprotect-has-changed-in-macos-sequoia/ shows both.
var xprotectBundles = []string{
	"/private/var/protected/xprotect/XProtect.bundle",
	"/Library/Apple/System/Library/CoreServices/XProtect.bundle",
}

// xprotectOn tells whether XProtect is present and on. macOS offers no setting that turns
// XProtect off. Only with System Integrity Protection off can its bundle and its programs be
// changed, so its bundle with that protection on is on. With the protection off, XProtect may
// still run or may be changed, which the agent cannot tell, so that is not a value. No bundle is
// off.
func xprotectOn(ctx context.Context, sys macSystem) *bool {
	present := false
	complete := true
	for _, bundle := range xprotectBundles {
		found := bundleFound(ctx, sys, bundle, XProtect.BundleIDs[0])
		if found == nil {
			complete = false
			continue
		}
		if *found {
			present = true
			break
		}
	}
	switch {
	case present:
		if on := integrityProtectionOn(ctx, sys); on != nil && *on {
			return on
		}
		return nil
	case complete:
		return boolOf(false)
	}
	return nil
}

const integrityStatusPrefix = "System Integrity Protection status: "

// integrityProtectionOn reads the status of csrutil, the tool that Apple names for System
// Integrity Protection:
// https://developer.apple.com/documentation/security/disabling-and-enabling-system-integrity-protection
// A custom configuration, with only some protections off, is not a value.
func integrityProtectionOn(ctx context.Context, sys macSystem) *bool {
	out, err := sys.command(ctx, "/usr/bin/csrutil", "status")
	if err != nil || out.exit != 0 {
		return nil
	}
	line, _, _ := strings.Cut(string(out.stdout), "\n")
	status, ok := strings.CutPrefix(strings.TrimSpace(line), integrityStatusPrefix)
	if !ok {
		return nil
	}
	switch status {
	case "enabled.":
		return boolOf(true)
	case "disabled.":
		return boolOf(false)
	}
	return nil
}

// systemExtensions is the database of system extensions that macOS keeps, root-owned and readable
// without Full Disk Access. Apple documents the extensions, not this file:
// https://developer.apple.com/documentation/systemextensions
const systemExtensions = "/Library/SystemExtensions/db.plist"

const (
	// endpointSecurityCategory is the category of an Endpoint Security extension, which Apple
	// entitles only for security products:
	// https://developer.apple.com/documentation/endpointsecurity
	endpointSecurityCategory = "com.apple.system_extension.endpoint_security"
	// activatedEnabled is the state of an extension that is approved and running.
	activatedEnabled = "activated_enabled"
)

// endpointSecurityActive tells whether an Endpoint Security extension of a third party is active:
// an extension of db.plist with the Endpoint Security category, the state activated_enabled, a
// team ID, and a host that is still there. The system software of Apple has no team ID:
// https://support.apple.com/guide/security/sec7c917bf14/web The state alone is no proof, as
// an extension can keep it after its app is deleted. Any security product counts, as the rule does
// not tell an antivirus from another one. A db.plist that cannot be read or parsed is not a value.
func endpointSecurityActive(ctx context.Context, sys macSystem) *bool {
	db, err := readPlist(ctx, sys, systemExtensions)
	if err != nil {
		return nil
	}
	extensions, ok := db.array("extensions")
	if !ok {
		return nil
	}
	complete := true
	for _, extension := range extensions {
		categories, _ := extension.dict.array("categories")
		endpointSecurity := slices.ContainsFunc(categories, func(c plistValue) bool {
			return c.kind == "string" && c.text == endpointSecurityCategory
		})
		state, _ := extension.dict.text("state")
		team, _ := extension.dict.text("teamID")
		if !endpointSecurity || state != activatedEnabled || team == "" {
			continue
		}
		container, _ := extension.dict.dict("container")
		host, _ := container.text("bundlePath")
		if host == "" {
			host, _ = extension.dict.text("originPath")
		}
		if !filepath.IsAbs(host) {
			continue
		}
		_, err := sys.readFile(filepath.Join(host, "Contents", "Info.plist"), maxPlistBytes)
		switch {
		case err == nil:
			return boolOf(true)
		case !errors.Is(err, fs.ErrNotExist):
			complete = false
		}
	}
	if !complete {
		return nil
	}
	return boolOf(false)
}

// bundleFound tells whether the bundle at path holds the bundle ID. A bundle that is not there is
// false.
func bundleFound(ctx context.Context, sys macSystem, path, id string) *bool {
	found, err := listedBundle(ctx, sys, path, map[string]bool{id: true})
	if err != nil {
		return nil
	}
	return boolOf(found)
}

// eitherFound joins reads of one value: one find is true, and false needs each read to be false.
func eitherFound(reads ...*bool) *bool {
	complete := true
	for _, read := range reads {
		if read == nil {
			complete = false
			continue
		}
		if *read {
			return boolOf(true)
		}
	}
	if !complete {
		return nil
	}
	return boolOf(false)
}

type appSearch struct {
	roots    []string
	products []Product
}

// listedAppInstalled tells whether an app of the list is installed, by the CFBundleIdentifier of
// its Info.plist. One find is a value. No find is a value only once each folder was read within
// the bound.
func listedAppInstalled(ctx context.Context, sys macSystem, search appSearch) *bool {
	ids := map[string]bool{}
	for _, p := range search.products {
		for _, id := range p.BundleIDs {
			ids[id] = true
		}
	}
	visited := 0
	complete := true
	var walk func(dir string, depth int) bool
	walk = func(dir string, depth int) bool {
		entries, err := sys.readDir(dir)
		if err != nil {
			complete = false
			return false
		}
		for _, entry := range entries {
			if ctx.Err() != nil {
				complete = false
				return false
			}
			visited++
			if visited > maxAppEntries {
				complete = false
				return false
			}
			path := filepath.Join(dir, entry.Name())
			// The folders of macOS itself hold no listed app, and some of them only a process with
			// Full Disk Access can list.
			if strings.HasPrefix(entry.Name(), "com.apple.") {
				continue
			}
			if strings.HasSuffix(entry.Name(), ".app") {
				found, err := listedBundle(ctx, sys, path, ids)
				if err != nil {
					complete = false
				}
				if found {
					return true
				}
				continue
			}
			if entry.IsDir() && depth < appDepth && walk(path, depth+1) {
				return true
			}
		}
		return false
	}
	for _, root := range search.roots {
		if walk(root, 1) {
			return boolOf(true)
		}
	}
	if !complete {
		return nil
	}
	return boolOf(false)
}

// listedBundle tells whether the app at path has a listed bundle ID. Only an Info.plist that holds
// a listed ID as text is parsed, so the search runs a conversion for few apps. Each such ID is
// ASCII, which a binary property list also keeps as plain bytes.
func listedBundle(ctx context.Context, sys macSystem, app string, ids map[string]bool) (bool, error) {
	path := filepath.Join(app, "Contents", "Info.plist")
	data, err := sys.readFile(path, maxPlistBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	mentioned := false
	for id := range ids {
		if bytes.Contains(data, []byte(id)) {
			mentioned = true
			break
		}
	}
	if !mentioned {
		return false, nil
	}
	dict, err := plistOf(ctx, sys, data)
	if err != nil {
		return false, err
	}
	id, _ := dict.text("CFBundleIdentifier")
	return ids[id], nil
}

func readPlist(ctx context.Context, sys macSystem, path string) (plistDict, error) {
	data, err := sys.readFile(path, maxPlistBytes)
	if err != nil {
		return nil, err
	}
	return plistOf(ctx, sys, data)
}

// plistOf parses an XML property list as it is, and converts a binary one first. The conversion
// takes the bytes already read, so it opens no path again.
func plistOf(ctx context.Context, sys macSystem, data []byte) (plistDict, error) {
	if xmlPlist(data) {
		return parsePlist(data)
	}
	converted, err := sys.convertPlist(ctx, data)
	if err != nil {
		return nil, err
	}
	return parsePlist(converted)
}

func boolOf(b bool) *bool {
	return &b
}
