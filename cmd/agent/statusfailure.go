//go:build darwin || windows

package main

import (
	"errors"

	"github.com/kloudmate/trustorbit-device-agent/internal/channel"
)

// statusFailure keeps the cause of the status poll that last failed. The poll runs each minute, and
// a cause that lasts, like a tray of an account that is not at the console, needs one log line.
type statusFailure struct {
	cause string
}

// failed tells whether the failure has a new cause to log, and gives that cause.
func (f *statusFailure) failed(err error) (string, bool) {
	cause := "channel"
	var refusal *channel.Refusal
	if errors.As(err, &refusal) {
		cause = refusal.Code
	}
	if cause == f.cause {
		return cause, false
	}
	f.cause = cause
	return cause, true
}

// read forgets the cause, so the next failure logs again.
func (f *statusFailure) read() {
	f.cause = ""
}
