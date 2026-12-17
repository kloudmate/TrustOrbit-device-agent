package read

import (
	"bytes"
	"context"
	"regexp"
	"strconv"
)

// SessionScreenLock reads the screen lock in the session of the person who runs it. Only the user
// part calls it: the lock that macOS keeps for a person is readable only in that person's session.
// It gives nil when a key cannot be read, so no failed read passes for a key that is not held.
func SessionScreenLock(ctx context.Context) *SessionLock {
	return sessionScreenLock(ctx, liveMac{})
}

type sessionSystem interface {
	run(ctx context.Context, p program) (commandResult, error)
}

var (
	lockDelayPattern     = regexp.MustCompile(`(?m)\bscreenLock delay is ([0-9]{1,5}) seconds?\s*$`)
	lockImmediatePattern = regexp.MustCompile(`(?m)\bscreenLock delay is immediate\s*$`)
	lockOffPattern       = regexp.MustCompile(`(?m)\bscreenLock is off\s*$`)
	idlePattern          = regexp.MustCompile(`^([0-9]{1,5})\n?$`)
)

func sessionScreenLock(ctx context.Context, sys sessionSystem) *SessionLock {
	// sysadminctl writes its answer to standard error.
	status, err := sys.run(ctx, program{path: "/usr/sbin/sysadminctl", args: []string{"-screenLock", "status"}, combined: true})
	if err != nil || status.exit != 0 {
		return nil
	}
	var lock SessionLock
	off, immediate := lockOffPattern.Match(status.stdout), lockImmediatePattern.Match(status.stdout)
	delay := lockDelayPattern.FindAllSubmatch(status.stdout, -1)
	switch {
	case off && !immediate && len(delay) == 0:
		lock.AskForPassword = boolOf(false)
	case immediate && !off && len(delay) == 0:
		lock.AskForPassword, lock.DelaySeconds = boolOf(true), floatOf(0)
	case len(delay) == 1 && !off && !immediate:
		seconds, err := strconv.Atoi(string(delay[0][1]))
		if err != nil {
			return nil
		}
		lock.AskForPassword, lock.DelaySeconds = boolOf(true), floatOf(seconds)
	default:
		return nil
	}
	lock.IdleSeconds = sessionIdleSeconds(ctx, sys)
	if !lock.Valid() {
		return nil
	}
	return &lock
}

// sessionIdleSeconds reads the idle time of the screen saver of the session. A key that is not
// held, in the words of any macOS version, and a read that fails both give nil: the lock that
// sysadminctl gave stays, with no idle time.
func sessionIdleSeconds(ctx context.Context, sys sessionSystem) *float64 {
	idle, err := sys.run(ctx, program{path: "/usr/bin/defaults", args: []string{"-currentHost", "read", "com.apple.screensaver", "idleTime"}, combined: true})
	if err != nil || idle.exit != 0 {
		return nil
	}
	m := idlePattern.FindSubmatch(bytes.TrimSpace(idle.stdout))
	if m == nil {
		return nil
	}
	seconds, err := strconv.Atoi(string(m[1]))
	if err != nil || seconds > maxSessionSeconds {
		return nil
	}
	return floatOf(seconds)
}

func floatOf(n int) *float64 {
	f := float64(n)
	return &f
}
