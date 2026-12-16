//go:build darwin || windows

// Package logs writes the log lines of both parts of the agent to the log of the system: the
// unified log on macOS and the Application event log on Windows.
package logs

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
)

// lineHandler writes each log record as one line of text to the log of the system. Callers log
// states, counts, causes and status codes only: never a token, a code, an email, a full path or a
// value of the published list.
type lineHandler struct {
	write func(level slog.Level, line string)
	attrs []slog.Attr
}

func (h *lineHandler) Enabled(_ context.Context, level slog.Level) bool {
	return level >= slog.LevelInfo
}

func (h *lineHandler) Handle(_ context.Context, r slog.Record) error {
	var line strings.Builder
	line.WriteString(r.Message)
	write := func(a slog.Attr) bool {
		fmt.Fprintf(&line, " %s=%v", a.Key, a.Value.Resolve())
		return true
	}
	for _, a := range h.attrs {
		write(a)
	}
	r.Attrs(write)
	h.write(r.Level, line.String())
	return nil
}

func (h *lineHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &lineHandler{write: h.write, attrs: append(append([]slog.Attr{}, h.attrs...), attrs...)}
}

// WithGroup keeps the attributes flat: the lines of the agent use no groups.
func (h *lineHandler) WithGroup(string) slog.Handler {
	return h
}

// Part names the part of the agent that writes a line.
type Part string

const (
	Service  Part = "service"
	UserPart Part = "user"
)
