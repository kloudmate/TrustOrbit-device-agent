package main

import (
	"context"
	"log/slog"
	"os/exec"
	"strings"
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

// confirmSignOut asks the person to confirm the sign-out, in a dialog of fixed text. A cancel, a
// closed dialog or a failure of the dialog is no confirmation.
func confirmSignOut() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/bin/osascript",
		"-e", `display dialog "Sign out of TrustOrbit on this device? Your organization sees that you signed out, and this device stops reporting until you sign in again." `+
			`with title "TrustOrbit" buttons {"Cancel", "Sign out"} default button "Cancel" cancel button "Cancel" with icon caution`,
	).Output()
	return err == nil && strings.TrimSpace(string(out)) == "button returned:Sign out"
}

// notify shows one notification that names a check. The name is text from the region, so it goes
// to the script as an argument, never into its text, and after a fixed prefix, so osascript never
// reads it as an option.
func notify(check string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, "/usr/bin/osascript",
		"-e", "on run argv",
		"-e", `display notification (item 1 of argv) with title "TrustOrbit"`,
		"-e", "end run",
		"Check failing: "+check,
	).Run()
}

// readSessionLock reads the screen lock of this session, which root cannot read.
func readSessionLock(ctx context.Context) *read.SessionLock {
	return read.SessionScreenLock(ctx)
}

// setIcon sets a template icon, which macOS draws in the color of the menu bar.
func setIcon(icon []byte) {
	systray.SetTemplateIcon(icon, icon)
}

// followProgram does nothing: the installer and uninstall.sh end the user part in each session with
// launchctl.
func followProgram(*slog.Logger, func()) {}
