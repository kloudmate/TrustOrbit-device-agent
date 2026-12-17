package main

import (
	"context"
	"os/exec"
	"time"

	"fyne.io/systray"

	"github.com/kloudmate/trustorbit-device-agent/internal/read"
)

// openURL opens a web address in the default browser of the person. open also runs files and
// apps, so only an http or https address goes to it.
func openURL(address string) error {
	u, err := webAddress(address)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, "/usr/bin/open", u).Run()
}

// readSessionLock reads the screen lock of this session, which root cannot read.
func readSessionLock(ctx context.Context) *read.SessionLock {
	return read.SessionScreenLock(ctx)
}

// setIcon sets a template icon, which macOS draws in the color of the menu bar.
func setIcon(icon []byte) {
	systray.SetTemplateIcon(icon, icon)
}
