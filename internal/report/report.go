// Package report holds the published list, version 2, as Go types, and the build of a report.
package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// AgentVersion is the version of this build. The release sets it at link time.
var AgentVersion = "0.1.0"

const SchemaVersion = 2

// The names that notRead can hold, in the order of the published list.
const (
	FieldDiskEncryption    = "diskEncryption"
	FieldScreenLock        = "screenLock"
	FieldAutoUpdates       = "autoUpdates"
	FieldAntivirus         = "antivirus"
	FieldPasswordMinLength = "passwordMinLength"
	FieldOSEdition         = "os.edition"
)

type Family string

const (
	MacOS   Family = "macos"
	Windows Family = "windows"
)

type Arch string

const (
	ARM64 Arch = "arm64"
	X64   Arch = "x64"
)

type OS struct {
	Family  Family  `json:"family"`
	Version string  `json:"version"`
	Build   string  `json:"build"`
	Arch    Arch    `json:"arch"`
	Edition *string `json:"edition"`
}

type ScreenLock struct {
	On      bool `json:"on"`
	Minutes *int `json:"minutes"`
}

// Report is one report of the published list. A nil field is one the agent failed to read, and
// its name is on NotRead.
type Report struct {
	SchemaVersion     int         `json:"schemaVersion"`
	ReportedAt        string      `json:"reportedAt"`
	AgentVersion      string      `json:"agentVersion"`
	OS                OS          `json:"os"`
	DiskEncryption    *bool       `json:"diskEncryption"`
	ScreenLock        *ScreenLock `json:"screenLock"`
	AutoUpdates       *bool       `json:"autoUpdates"`
	Antivirus         *bool       `json:"antivirus"`
	PasswordMinLength *int        `json:"passwordMinLength"`
	NotRead           []string    `json:"notRead"`
}

// Reads are the values of one read of the device. A nil value is one the agent failed to read.
type Reads struct {
	OS             OS
	DiskEncryption *bool
	ScreenLock     *ScreenLock
	AutoUpdates    *bool
	Antivirus      *bool
	// PasswordMinLength is the minimum password length that the system enforces for local
	// sign-in. 0 is no policy.
	PasswordMinLength *int
}

type BuildInput struct {
	ReadAt       time.Time
	AgentVersion string
	Reads        Reads
}

// The region accepts this version rule only. The build scripts and the README hold the same text,
// so a build cannot carry a version that the region refuses.
var versionPattern = regexp.MustCompile(`^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}$`)

const maxLockMinutes = 1440

// The region keeps only a report read after the last one it took, so two reads within one second
// need the milliseconds to stay apart: the session lock arrives right after the first report.
const reportedAtLayout = "2006-01-02T15:04:05.000Z"

// Build makes the report of one read. A value outside the published list becomes null and goes on
// NotRead, so the agent never guesses a value and never sends a report that the region refuses.
func Build(in BuildInput) (Report, error) {
	if !versionPattern.MatchString(in.AgentVersion) {
		return Report{}, errors.New("agent version is not of the form major.minor.patch")
	}
	osValue, err := checkOS(in.Reads.OS)
	if err != nil {
		return Report{}, err
	}
	r := Report{
		SchemaVersion:     SchemaVersion,
		ReportedAt:        in.ReadAt.UTC().Format(reportedAtLayout),
		AgentVersion:      in.AgentVersion,
		OS:                osValue,
		DiskEncryption:    in.Reads.DiskEncryption,
		ScreenLock:        checkScreenLock(in.Reads.ScreenLock),
		AutoUpdates:       in.Reads.AutoUpdates,
		Antivirus:         in.Reads.Antivirus,
		PasswordMinLength: checkPasswordMinLength(in.Reads.PasswordMinLength),
		NotRead:           []string{},
	}
	unread := []struct {
		name string
		null bool
	}{
		{FieldDiskEncryption, r.DiskEncryption == nil},
		{FieldScreenLock, r.ScreenLock == nil},
		{FieldAutoUpdates, r.AutoUpdates == nil},
		{FieldAntivirus, r.Antivirus == nil},
		{FieldPasswordMinLength, r.PasswordMinLength == nil},
		// The edition of a Mac is always null and never on notRead.
		{FieldOSEdition, r.OS.Family == Windows && r.OS.Edition == nil},
	}
	for _, field := range unread {
		if field.null {
			r.NotRead = append(r.NotRead, field.name)
		}
	}
	return r, nil
}

func checkOS(o OS) (OS, error) {
	if o.Family != MacOS && o.Family != Windows {
		return OS{}, fmt.Errorf("system family %q is not on the published list", o.Family)
	}
	if o.Arch != ARM64 && o.Arch != X64 {
		return OS{}, fmt.Errorf("architecture %q is not on the published list", o.Arch)
	}
	if !textWithin(o.Version, 32) || !textWithin(o.Build, 32) {
		return OS{}, errors.New("system version or build is empty or longer than 32 characters")
	}
	if o.Family == MacOS || (o.Edition != nil && !textWithin(*o.Edition, 64)) {
		o.Edition = nil
	}
	return o, nil
}

// checkScreenLock gives null for a lock that is on with no idle time read. A screen with no lock is
// a value: on false, minutes null.
func checkScreenLock(lock *ScreenLock) *ScreenLock {
	if lock == nil {
		return nil
	}
	if !lock.On {
		return &ScreenLock{On: false}
	}
	if lock.Minutes == nil || *lock.Minutes < 0 || *lock.Minutes > maxLockMinutes {
		return nil
	}
	minutes := *lock.Minutes
	return &ScreenLock{On: true, Minutes: &minutes}
}

// MaxPasswordMinLength is the longest minimum password length of the published list.
const MaxPasswordMinLength = 256

// checkPasswordMinLength gives null for a length outside the published list.
func checkPasswordMinLength(n *int) *int {
	if n == nil || *n < 0 || *n > MaxPasswordMinLength {
		return nil
	}
	length := *n
	return &length
}

func textWithin(s string, max int) bool {
	n := len([]rune(s))
	return n >= 1 && n <= max
}

// ReadsKey identifies the values of a report without its time, so an unchanged read is known.
func ReadsKey(r Report) (string, error) {
	r.ReportedAt = ""
	text, err := json.Marshal(r)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(text)
	return hex.EncodeToString(sum[:]), nil
}

// Newer tells whether version a is higher than version b. A version that is not of the form
// major.minor.patch is never newer.
func Newer(a, b string) bool {
	pa, okA := parseVersion(a)
	pb, okB := parseVersion(b)
	if !okA || !okB {
		return false
	}
	for i := range pa {
		if pa[i] != pb[i] {
			return pa[i] > pb[i]
		}
	}
	return false
}

func parseVersion(v string) ([3]int, bool) {
	var parts [3]int
	if !versionPattern.MatchString(v) {
		return parts, false
	}
	for i, text := range strings.Split(v, ".") {
		n, err := strconv.Atoi(text)
		if err != nil {
			return parts, false
		}
		parts[i] = n
	}
	return parts, true
}

// ValidVersion tells whether v is a version of the form major.minor.patch.
func ValidVersion(v string) bool {
	return versionPattern.MatchString(v)
}
