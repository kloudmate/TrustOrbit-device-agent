package read

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
)

type recordedSession map[string]recordedCommand

func (s recordedSession) run(_ context.Context, p program) (commandResult, error) {
	if !p.combined {
		return commandResult{}, errors.New("standard error not taken")
	}
	c, ok := s[strings.Join(append([]string{p.path}, p.args...), " ")]
	if !ok {
		return commandResult{}, errors.New("no answer recorded")
	}
	return c.result, c.err
}

const (
	sysadminctl = "/usr/sbin/sysadminctl -screenLock status"
	idleRead    = "/usr/bin/defaults -currentHost read com.apple.screensaver idleTime"
	notHeld     = "\nThe domain/default pair of (com.apple.screensaver, idleTime) does not exist\n"
	// notHeld27 is the answer of defaults on macOS 27.3 for a key that is not held.
	notHeld27 = "Error: Could not find key 'idleTime' in domain 'com.apple.screensaver'.\n"
)

func said(text string) recordedCommand {
	return recordedCommand{result: commandResult{stdout: []byte(text)}}
}

func TestSessionScreenLock(t *testing.T) {
	seconds := func(n float64) *float64 { return &n }
	ask := func(b bool) *bool { return &b }
	recorded := "2026-12-16 10:00:00.000 sysadminctl[4242:42424] screenLock delay is 300 seconds\n"
	cases := []struct {
		name    string
		session recordedSession
		want    *SessionLock
	}{
		{"a delay and no idle time held", recordedSession{sysadminctl: said(recorded), idleRead: {result: commandResult{stdout: []byte(notHeld), exit: 1}}},
			&SessionLock{AskForPassword: ask(true), DelaySeconds: seconds(300)}},
		{"a delay and no idle time held, as macOS 27.3 says it", recordedSession{sysadminctl: said(recorded), idleRead: {result: commandResult{stdout: []byte(notHeld27), exit: 1}}},
			&SessionLock{AskForPassword: ask(true), DelaySeconds: seconds(300)}},
		{"another error of defaults keeps the lock of sysadminctl", recordedSession{sysadminctl: said(recorded), idleRead: {result: commandResult{stdout: []byte("Error: Could not read domain\n"), exit: 1}}},
			&SessionLock{AskForPassword: ask(true), DelaySeconds: seconds(300)}},
		{"a delay and an idle time", recordedSession{sysadminctl: said(recorded), idleRead: said("600\n")},
			&SessionLock{AskForPassword: ask(true), DelaySeconds: seconds(300), IdleSeconds: seconds(600)}},
		{"an immediate lock", recordedSession{sysadminctl: said("sysadminctl[1:2] screenLock delay is immediate\n"), idleRead: said("0\n")},
			&SessionLock{AskForPassword: ask(true), DelaySeconds: seconds(0), IdleSeconds: seconds(0)}},
		{"a lock that is off", recordedSession{sysadminctl: said("sysadminctl[1:2] screenLock is off\n"), idleRead: said("300\n")},
			&SessionLock{AskForPassword: ask(false), IdleSeconds: seconds(300)}},
		{"a failed sysadminctl", recordedSession{sysadminctl: {result: commandResult{exit: 1}}, idleRead: said("300\n")}, nil},
		{"an unknown answer of sysadminctl", recordedSession{sysadminctl: said("screenLock status unknown\n"), idleRead: said("300\n")}, nil},
		{"two answers of sysadminctl", recordedSession{sysadminctl: said("screenLock is off\nscreenLock delay is 5 seconds\n"), idleRead: said("300\n")}, nil},
		{"a delay past one day", recordedSession{sysadminctl: said("screenLock delay is 90000 seconds\n"), idleRead: said("300\n")}, nil},
		{"a failed idle read keeps the lock of sysadminctl", recordedSession{sysadminctl: said(recorded), idleRead: {result: commandResult{exit: 1}}},
			&SessionLock{AskForPassword: ask(true), DelaySeconds: seconds(300)}},
		{"an idle time that is no number keeps the lock of sysadminctl", recordedSession{sysadminctl: said(recorded), idleRead: said("1200.5\n")},
			&SessionLock{AskForPassword: ask(true), DelaySeconds: seconds(300)}},
		{"an idle time past one day keeps the lock of sysadminctl", recordedSession{sysadminctl: said(recorded), idleRead: said("90000\n")},
			&SessionLock{AskForPassword: ask(true), DelaySeconds: seconds(300)}},
		{"defaults that did not run keeps the lock of sysadminctl", recordedSession{sysadminctl: said(recorded), idleRead: {err: errors.New("timeout")}},
			&SessionLock{AskForPassword: ask(true), DelaySeconds: seconds(300)}},
	}
	for _, c := range cases {
		if got := sessionScreenLock(context.Background(), c.session); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %+v, want %+v", c.name, got, c.want)
		}
	}
}
