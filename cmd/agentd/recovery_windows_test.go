package main

import (
	"errors"
	"reflect"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
)

type fakeRecovery struct {
	actions     []mgr.RecoveryAction
	reset       uint32
	nonCrash    *bool
	actionsErr  error
	nonCrashErr error
	closed      bool
}

func (f *fakeRecovery) Close() error {
	f.closed = true
	return nil
}

func (f *fakeRecovery) SetRecoveryActions(a []mgr.RecoveryAction, reset uint32) error {
	f.actions, f.reset = a, reset
	return f.actionsErr
}

func (f *fakeRecovery) SetRecoveryActionsOnNonCrashFailures(flag bool) error {
	f.nonCrash = &flag
	return f.nonCrashErr
}

func TestRecoveryRestartsAfterEachFailureAndCountsExitCodes(t *testing.T) {
	f := &fakeRecovery{}
	if err := configureRecovery(f); err != nil {
		t.Fatal(err)
	}
	want := []mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 60 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 60 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 300 * time.Second},
	}
	if !reflect.DeepEqual(f.actions, want) {
		t.Errorf("actions %v, want %v", f.actions, want)
	}
	if f.reset != 86400 {
		t.Errorf("reset after %d seconds, want 86400", f.reset)
	}
	if f.nonCrash == nil || !*f.nonCrash {
		t.Error("an exit with a non-zero code does not count as a failure")
	}
}

func TestRecoveryReturnsEachRefusal(t *testing.T) {
	refused := errors.New("refused")
	if err := configureRecovery(&fakeRecovery{actionsErr: refused}); !errors.Is(err, refused) {
		t.Errorf("actions refusal gave %v", err)
	}
	if err := configureRecovery(&fakeRecovery{nonCrashErr: refused}); !errors.Is(err, refused) {
		t.Errorf("flag refusal gave %v", err)
	}
}

// A restart action needs SERVICE_START on the handle as well as SERVICE_CHANGE_CONFIG: without it
// the install step failed with "Access is denied" on a real install.
func TestRecoveryOpensTheServiceWithTheRightToStartIt(t *testing.T) {
	f := &fakeRecovery{}
	var access uint32
	err := recoverService(func(a uint32) (openedService, error) {
		access = a
		return f, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if want := uint32(windows.SERVICE_CHANGE_CONFIG | windows.SERVICE_START); access != want {
		t.Errorf("the service opened with access %#x, want %#x", access, want)
	}
	if f.actions == nil || !f.closed {
		t.Errorf("recovery set %v, service closed %v, want both", f.actions != nil, f.closed)
	}
}

func TestPrepareInstallPreparesTheStoreThenSetsTheRecovery(t *testing.T) {
	refused := errors.New("refused")
	cases := []struct {
		name            string
		store, open     error
		wantErr         error
		opened, recover bool
	}{
		{"both steps", nil, nil, nil, true, true},
		{"a refused store", refused, nil, refused, false, false},
		{"a refused service", nil, refused, refused, true, false},
	}
	for _, c := range cases {
		f := &fakeRecovery{}
		prepared, opened := false, false
		err := prepareInstall(
			func() error { prepared = true; return c.store },
			func(uint32) (openedService, error) {
				opened = true
				if !prepared {
					t.Errorf("%s: the service opened before the store was prepared", c.name)
				}
				if c.open != nil {
					return nil, c.open
				}
				return f, nil
			})
		if !errors.Is(err, c.wantErr) || !prepared || opened != c.opened || (f.actions != nil) != c.recover {
			t.Errorf("%s: error %v, store prepared %v, service opened %v, recovery set %v", c.name, err, prepared, opened, f.actions != nil)
		}
	}
}
