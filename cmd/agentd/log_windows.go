package main

import (
	"fmt"
	"log/slog"
	"os"
)

func newLogHandler() slog.Handler {
	return &lineHandler{write: func(_ slog.Level, line string) { fmt.Fprintln(os.Stderr, line) }}
}
