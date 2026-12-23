package read

import "github.com/kloudmate/trustorbit-device-agent/internal/report"

type Input struct {
	// Person is the local account that signed the device in: a uid on macOS, a SID on Windows. It
	// is empty before the sign-in.
	Person string
	// Kept are the last values read from the person's own settings.
	Kept PersonValues
	// Session is the screen lock that the user part read in the person's own session, or nil.
	Session *SessionLock
}

// SessionLock holds the screen saver keys as the user part reads them in the session of the
// person who signed the device in. A nil key is one that the session does not hold. The session
// belongs to the person, who can change what it reports, so a managed profile always wins.
type SessionLock struct {
	AskForPassword *bool    `json:"askForPassword"`
	DelaySeconds   *float64 `json:"delaySeconds"`
	IdleSeconds    *float64 `json:"idleSeconds"`
}

// maxSessionSeconds bounds each time of a session lock: one day.
const maxSessionSeconds = 86400

// Valid tells whether each time is a whole number of seconds within one day.
func (l SessionLock) Valid() bool {
	for _, n := range []*float64{l.DelaySeconds, l.IdleSeconds} {
		if n != nil && (*n < 0 || *n > maxSessionSeconds || *n != float64(int(*n))) {
			return false
		}
	}
	return true
}

// PersonValues are the values read from the person's own settings. On Windows they can be read
// only while the person is logged on, so the service keeps the last of them: a logoff and a
// reboot change no report.
type PersonValues struct {
	// Read says that the person's settings were read at least once.
	Read       bool               `json:"read"`
	ScreenLock *report.ScreenLock `json:"screenLock"`
}

type Output struct {
	Reads report.Reads
	// Person are the values to keep. The service stores them when they differ from the kept ones.
	Person PersonValues
	// Unread names the values that could not be read, each with its cause, for the log.
	Unread []Unread
}

// Unread is a value that could not be read. The cause is a fixed word, never a value or a path.
type Unread struct {
	Field string
	Cause string
}

// lengthRead is a read of the minimum password length: the length, or the cause that it could not
// be read.
type lengthRead struct {
	length *int
	cause  string
}

func (r lengthRead) unread() []Unread {
	if r.cause == "" {
		return nil
	}
	return []Unread{{Field: report.FieldPasswordMinLength, Cause: r.cause}}
}
