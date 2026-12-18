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
	for _, right := range []uint32{windows.SERVICE_CHANGE_CONFIG, windows.SERVICE_START} {
		if recoveryAccess&right != right {
			t.Errorf("recoveryAccess %#x lacks %#x", recoveryAccess, right)
		}
	}
}
