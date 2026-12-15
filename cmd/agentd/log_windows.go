package main

import (
	"log/slog"
	"os"
)

func newLogHandler() slog.Handler {
	return slog.NewTextHandler(os.Stderr, nil)
}
