package logs

import (
	"log/slog"
	"testing"
)

// Both parts write under one event source, so each line names its part.
func TestEachLineNamesItsPart(t *testing.T) {
	for _, part := range []Part{Service, UserPart} {
		var lines []string
		logger := slog.New(partHandler(part, func(_ slog.Level, line string) { lines = append(lines, line) }))
		logger.Warn("service status not read", "cause", "channel")
		want := "service status not read part=" + string(part) + " cause=channel"
		if len(lines) != 1 || lines[0] != want {
			t.Errorf("part %s wrote %q, want %q", part, lines, want)
		}
	}
}
