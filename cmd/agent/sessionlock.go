//go:build darwin || windows

package main

import (
	"reflect"
	"sync"
	"time"

	"github.com/kloudmate/trustorbit-device-agent/internal/read"
)

// sessionLockRead is how often the user part reads the screen lock in its session.
const sessionLockRead = 15 * time.Minute

// lockSender decides when the user part hands the screen lock of its session to the service: at
// most each sessionLockRead, only a changed value, and again after each new sign-in, as the service
// keeps the value with the enrollment.
type lockSender struct {
	mu     sync.Mutex
	sent   *read.SessionLock
	readAt time.Time
}

// signedOut forgets what was sent, so the next enrollment gets the value again.
func (l *lockSender) signedOut() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sent, l.readAt = nil, time.Time{}
}

// due tells whether a read is due now, and marks it read.
func (l *lockSender) due(now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.readAt.IsZero() && now.Sub(l.readAt) < sessionLockRead {
		return false
	}
	l.readAt = now
	return true
}

// changed tells whether the lock differs from the one last sent.
func (l *lockSender) changed(lock *read.SessionLock) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return lock != nil && !reflect.DeepEqual(lock, l.sent)
}

func (l *lockSender) kept(lock *read.SessionLock) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sent = lock
}
