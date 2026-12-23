package report

import (
	"crypto/sha256"
	"encoding/hex"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// The SHA-256 of the published list, version 2. The server copy and each release hold the same bytes.
const schemaSHA256 = "5e02b2df5345ad35c2298fe99fecdac822c943afcd3b6b291516389cdb1aaeed"

func yes() *bool            { v := true; return &v }
func no() *bool             { v := false; return &v }
func mins(n int) *int       { return &n }
func text(s string) *string { return &s }
func length(n int) *int     { return &n }

var readAt = time.Date(2026, 12, 15, 9, 30, 12, 345, time.FixedZone("IST", 19800))

func macReads() Reads {
	return Reads{
		OS:                OS{Family: MacOS, Version: "14.5", Build: "23F79", Arch: ARM64},
		DiskEncryption:    yes(),
		ScreenLock:        &ScreenLock{On: true, Minutes: mins(5)},
		AutoUpdates:       yes(),
		Antivirus:         no(),
		PasswordMinLength: length(8),
	}
}

func windowsReads() Reads {
	return Reads{
		OS:                OS{Family: Windows, Version: "23H2", Build: "22631.4602", Arch: X64, Edition: text("Professional")},
		DiskEncryption:    no(),
		ScreenLock:        &ScreenLock{On: true, Minutes: mins(15)},
		AutoUpdates:       yes(),
		Antivirus:         yes(),
		PasswordMinLength: length(0),
	}
}

func build(t *testing.T, reads Reads) Report {
	t.Helper()
	r, err := Build(BuildInput{ReadAt: readAt, AgentVersion: "1.2.3", Reads: reads})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	return r
}

func TestSchemaIsThePublishedList(t *testing.T) {
	_, text, err := loadSchema()
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(text)
	if got := hex.EncodeToString(sum[:]); got != schemaSHA256 {
		t.Fatalf("schema/report-v2.json has SHA-256 %s, want %s", got, schemaSHA256)
	}
}

// The data that the agent sends has only the fields on the published list.
func TestEachReportValidatesAgainstThePublishedList(t *testing.T) {
	schema, _, err := loadSchema()
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]func() Reads{
		"mac, each value read":     macReads,
		"windows, each value read": windowsReads,
		"nothing read on mac": func() Reads {
			return Reads{OS: macReads().OS}
		},
		"nothing read on windows": func() Reads {
			r := Reads{OS: windowsReads().OS}
			r.OS.Edition = nil
			return r
		},
		"no screen lock": func() Reads {
			r := macReads()
			r.ScreenLock = &ScreenLock{On: false, Minutes: mins(10)}
			return r
		},
		"lock on with no idle time": func() Reads {
			r := windowsReads()
			r.ScreenLock = &ScreenLock{On: true}
			return r
		},
		"lock past a day": func() Reads {
			r := windowsReads()
			r.ScreenLock = &ScreenLock{On: true, Minutes: mins(1441)}
			return r
		},
		"mac with an edition": func() Reads {
			r := macReads()
			r.OS.Edition = text("Server")
			return r
		},
		"password length past the list": func() Reads {
			r := windowsReads()
			r.PasswordMinLength = length(257)
			return r
		},
		"negative password length": func() Reads {
			r := macReads()
			r.PasswordMinLength = length(-1)
			return r
		},
		"windows edition too long": func() Reads {
			r := windowsReads()
			r.OS.Edition = text(strings.Repeat("E", 65))
			return r
		},
	}
	for name, reads := range cases {
		value, err := asJSONValue(build(t, reads()))
		if err != nil {
			t.Fatal(err)
		}
		if err := validate(schema, value); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The Go type names exactly the fields of the published list, at each level.
func TestReportFieldsAreThePublishedList(t *testing.T) {
	schema, _, err := loadSchema()
	if err != nil {
		t.Fatal(err)
	}
	value, err := asJSONValue(build(t, windowsReads()))
	if err != nil {
		t.Fatal(err)
	}
	report := value.(map[string]any)
	properties := schema["properties"].(map[string]any)
	if got, want := sortedKeys(report), sortedKeys(properties); !reflect.DeepEqual(got, want) {
		t.Errorf("report fields %v, published list %v", got, want)
	}
	osFields := properties["os"].(map[string]any)["properties"].(map[string]any)
	if got, want := sortedKeys(report["os"].(map[string]any)), sortedKeys(osFields); !reflect.DeepEqual(got, want) {
		t.Errorf("os fields %v, published list %v", got, want)
	}
	lockFields := properties["screenLock"].(map[string]any)["anyOf"].([]any)[0].(map[string]any)["properties"].(map[string]any)
	if got, want := sortedKeys(report["screenLock"].(map[string]any)), sortedKeys(lockFields); !reflect.DeepEqual(got, want) {
		t.Errorf("screenLock fields %v, published list %v", got, want)
	}
}

// The check itself refuses what the server refuses, so a pass above means something.
func TestTheSchemaCheckRefusesAReportOffTheList(t *testing.T) {
	schema, _, err := loadSchema()
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(map[string]any){
		"extra field":             func(r map[string]any) { r["hostName"] = "laptop" },
		"extra os field":          func(r map[string]any) { r["os"].(map[string]any)["serial"] = "C02" },
		"null off notRead":        func(r map[string]any) { r["antivirus"] = nil },
		"value on notRead":        func(r map[string]any) { r["notRead"] = []any{"antivirus"} },
		"lock on without minutes": func(r map[string]any) { r["screenLock"] = map[string]any{"on": true, "minutes": nil} },
		"mac edition":             func(r map[string]any) { r["os"].(map[string]any)["edition"] = "Pro" },
		"password manager":        func(r map[string]any) { r["passwordManager"] = true },
		"length past the list":    func(r map[string]any) { r["passwordMinLength"] = 257.0 },
		"length not whole":        func(r map[string]any) { r["passwordMinLength"] = 8.5 },
		"length as text":          func(r map[string]any) { r["passwordMinLength"] = "8" },
		"version 1":               func(r map[string]any) { r["schemaVersion"] = 1.0 },
	}
	for name, change := range cases {
		value, err := asJSONValue(build(t, macReads()))
		if err != nil {
			t.Fatal(err)
		}
		change(value.(map[string]any))
		if validate(schema, value) == nil {
			t.Errorf("%s: the check passed a report the server refuses", name)
		}
	}
}

func TestBuild(t *testing.T) {
	r := build(t, Reads{OS: windowsReads().OS, ScreenLock: &ScreenLock{On: true}})
	want := []string{FieldDiskEncryption, FieldScreenLock, FieldAutoUpdates, FieldAntivirus, FieldPasswordMinLength}
	if !reflect.DeepEqual(r.NotRead, want) {
		t.Errorf("notRead %v, want %v", r.NotRead, want)
	}
	if r.ReportedAt != "2026-12-15T04:00:12.000Z" {
		t.Errorf("reportedAt %s, want the read time in UTC to the millisecond", r.ReportedAt)
	}
	if r.SchemaVersion != 2 || r.AgentVersion != "1.2.3" {
		t.Errorf("schemaVersion %d, agentVersion %s", r.SchemaVersion, r.AgentVersion)
	}
	for n, want := range map[int]*int{0: length(0), 8: length(8), 256: length(256), 257: nil, -1: nil} {
		reads := macReads()
		reads.PasswordMinLength = length(n)
		got := build(t, reads)
		if !reflect.DeepEqual(got.PasswordMinLength, want) {
			t.Errorf("password length %d gave %v, want %v", n, got.PasswordMinLength, want)
		}
		if unread := slices.Contains(got.NotRead, FieldPasswordMinLength); unread != (want == nil) {
			t.Errorf("password length %d: notRead %v", n, got.NotRead)
		}
	}
	if off := build(t, Reads{OS: macReads().OS, ScreenLock: &ScreenLock{On: false, Minutes: mins(3)}}); off.ScreenLock.Minutes != nil {
		t.Error("a screen with no lock keeps minutes")
	}
	for name, reads := range map[string]Reads{
		"unknown family": {OS: OS{Family: "linux", Version: "6", Build: "6", Arch: X64}},
		"unknown arch":   {OS: OS{Family: MacOS, Version: "14", Build: "23", Arch: "x86"}},
		"no version":     {OS: OS{Family: MacOS, Build: "23", Arch: X64}},
		"long build":     {OS: OS{Family: MacOS, Version: "14", Build: strings.Repeat("1", 33), Arch: X64}},
	} {
		if _, err := Build(BuildInput{ReadAt: readAt, AgentVersion: "1.2.3", Reads: reads}); err == nil {
			t.Errorf("%s: built a report off the list", name)
		}
	}
	if _, err := Build(BuildInput{ReadAt: readAt, AgentVersion: "1.2", Reads: macReads()}); err == nil {
		t.Error("built a report with a version off its pattern")
	}
}

func TestReadsKeyIgnoresTheTime(t *testing.T) {
	a := build(t, macReads())
	later, err := Build(BuildInput{ReadAt: readAt.Add(time.Hour), AgentVersion: "1.2.3", Reads: macReads()})
	if err != nil {
		t.Fatal(err)
	}
	changed := macReads()
	changed.DiskEncryption = no()
	other := build(t, changed)
	keyA, _ := ReadsKey(a)
	keyLater, _ := ReadsKey(later)
	keyOther, _ := ReadsKey(other)
	if keyA != keyLater {
		t.Error("the same values at another time give another key")
	}
	if keyA == keyOther {
		t.Error("changed values give the same key")
	}
}

func TestNewer(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"1.2.10", "1.2.9", true},
		{"2.0.0", "1.99.99", true},
		{"1.2.3", "1.2.3", false},
		{"1.2.3", "1.10.0", false},
		{"", "1.0.0", false},
		{"1.0", "0.9.0", false},
		{"1.0.0.1", "0.9.0", false},
	}
	for _, c := range cases {
		if got := Newer(c.a, c.b); got != c.want {
			t.Errorf("Newer(%q, %q) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}
