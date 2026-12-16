package main

import (
	"context"
	"os/exec"
	"time"

	"fyne.io/systray"

	"github.com/kloudmate/trustorbit-device-agent/internal/read"
)

// openURL opens an address in the default browser of the person.
func openURL(address string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, "/usr/bin/open", "--", address).Run()
}

// readSessionLock reads the screen lock of this session, which root cannot read.
func readSessionLock(ctx context.Context) *read.SessionLock {
	return read.SessionScreenLock(ctx)
}

// setIcon sets a template icon, which macOS draws in the color of the menu bar.
func setIcon(icon []byte) {
	systray.SetTemplateIcon(icon, icon)
}
