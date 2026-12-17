//go:build darwin || windows

package main

import (
	"testing"
	"time"

	"github.com/kloudmate/trustorbit-device-agent/internal/read"
)

// The lock goes again after a new sign-in, even when it did not change.
func TestLockSenderAfterANewSignIn(t *testing.T) {
	var l lockSender
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	on := true
	lock := &read.SessionLock{AskForPassword: &on}
	if !l.due(now) || !l.changed(lock) {
		t.Fatal("the first lock is not sent")
	}
	l.kept(lock)
	if l.due(now.Add(time.Minute)) {
		t.Error("a read is due within its interval")
	}
	if !l.due(now.Add(sessionLockRead)) || l.changed(&read.SessionLock{AskForPassword: &on}) {
		t.Error("an unchanged lock is sent again")
	}
	if l.changed(nil) {
		t.Error("a lock that was not read is sent")
	}
	l.signedOut()
	if !l.due(now.Add(sessionLockRead+time.Minute)) || !l.changed(lock) {
		t.Error("the lock is not sent again after a new sign-in")
	}
}
