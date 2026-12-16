package logs

import (
	"fmt"
	"log/slog"
	"os"

	"golang.org/x/sys/windows/svc/eventlog"
)

// eventID is the one event ID of the agent. The text of each line says what happened.
const eventID = 1

// eventSource is the event log source that the installer registers, the name of the service.
const eventSource = "TrustOrbitAgent"

// New logs to the Application event log under the source of the agent. Both parts share the
// source. Without the event log the lines go to standard error.
func New(Part) slog.Handler {
	log, err := eventlog.Open(eventSource)
	if err != nil {
		return &lineHandler{write: func(_ slog.Level, line string) { fmt.Fprintln(os.Stderr, line) }}
	}
	return &lineHandler{write: func(level slog.Level, line string) {
		var err error
		switch {
		case level >= slog.LevelError:
			err = log.Error(eventID, line)
		case level >= slog.LevelWarn:
			err = log.Warning(eventID, line)
		default:
			err = log.Info(eventID, line)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, line)
		}
	}}
}
