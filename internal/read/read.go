package read

import "github.com/kloudmate/trustorbit-device-agent/internal/report"

type Input struct {
	// Person is the local account that signed the laptop in: a uid on macOS, a SID on Windows. It
	// is empty before the sign-in.
	Person string
	// Kept are the last values read from the person's own settings.
	Kept PersonValues
}

// PersonValues are the values read from the person's own settings. On Windows they can be read
// only while the person is logged on, so the service keeps the last of them: a logoff and a
// reboot change no report.
type PersonValues struct {
	// Read says that the person's settings were read at least once.
	Read            bool               `json:"read"`
	ScreenLock      *report.ScreenLock `json:"screenLock"`
	PasswordManager bool               `json:"passwordManager"`
}

type Output struct {
	Reads report.Reads
	// Person are the values to keep. The service stores them when they differ from the kept ones.
	Person PersonValues
}
