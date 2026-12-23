package read

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"
)

type recordedAccounts struct {
	length uint64
	err    error
}

func (a recordedAccounts) minPasswordLength(context.Context) (uint64, error) { return a.length, a.err }

func lengthText(n *int) string {
	if n == nil {
		return "null"
	}
	return fmt.Sprint(*n)
}

func TestPasswordPolicy(t *testing.T) {
	cases := []struct {
		name     string
		accounts recordedAccounts
		change   func(map[string]map[string]any)
		failing  bool
		want     *int
		cause    string
	}{
		{"a local policy of 8", recordedAccounts{length: 8}, nil, false, length(8), ""},
		{"a local policy of 6", recordedAccounts{length: 6}, nil, false, length(6), ""},
		{"no policy is 0", recordedAccounts{}, nil, false, length(0), ""},
		{"an MDM policy that is longer wins", recordedAccounts{length: 6}, func(v map[string]map[string]any) {
			set(v, deviceLockKey, "DevicePasswordEnabled", uint64(0))
			set(v, deviceLockKey, "MinDevicePasswordLength", uint64(12))
		}, false, length(12), ""},
		{"a local policy that is longer wins", recordedAccounts{length: 14}, func(v map[string]map[string]any) {
			set(v, deviceLockKey, "DevicePasswordEnabled", uint64(0))
			set(v, deviceLockKey, "MinDevicePasswordLength", uint64(8))
		}, false, length(14), ""},
		{"an MDM length with the device lock off sets none", recordedAccounts{}, func(v map[string]map[string]any) {
			set(v, deviceLockKey, "DevicePasswordEnabled", uint64(1))
			set(v, deviceLockKey, "MinDevicePasswordLength", uint64(12))
		}, false, length(0), ""},
		{"an MDM length without DevicePasswordEnabled sets none", recordedAccounts{}, func(v map[string]map[string]any) {
			set(v, deviceLockKey, "MinDevicePasswordLength", uint64(12))
		}, false, length(0), ""},
		{"the device lock on without a length sets none", recordedAccounts{length: 8}, func(v map[string]map[string]any) {
			set(v, deviceLockKey, "DevicePasswordEnabled", uint64(0))
		}, false, length(8), ""},
		{"a failed call is null", recordedAccounts{err: errAccessDenied}, nil, false, nil, "netapi_call"},
		{"a call past its bound is null", recordedAccounts{err: fmt.Errorf("read: %w", context.DeadlineExceeded)}, nil, false, nil, "netapi_timeout"},
		{"a local length past the list is null", recordedAccounts{length: 257}, nil, false, nil, "netapi_value"},
		{"an unreadable DeviceLock key is null", recordedAccounts{length: 8}, nil, true, nil, "devicelock_read"},
		{"an MDM length of another type is null", recordedAccounts{length: 8}, func(v map[string]map[string]any) {
			set(v, deviceLockKey, "DevicePasswordEnabled", uint64(0))
			set(v, deviceLockKey, "MinDevicePasswordLength", "12")
		}, false, nil, "devicelock_read"},
		{"an MDM length past the list is null", recordedAccounts{length: 8}, func(v map[string]map[string]any) {
			set(v, deviceLockKey, "DevicePasswordEnabled", uint64(0))
			set(v, deviceLockKey, "MinDevicePasswordLength", uint64(1000))
		}, false, nil, "devicelock_value"},
	}
	for _, c := range cases {
		values := windows11Home()
		if c.change != nil {
			c.change(values)
		}
		reg := newRegistry(values)
		if c.failing {
			reg.failing[deviceLockKey] = true
		}
		got := passwordPolicy(context.Background(), systemView{registry: reg, accounts: c.accounts})
		if !reflect.DeepEqual(got.length, c.want) || got.cause != c.cause {
			t.Errorf("%s: length %s cause %q, want %s %q", c.name, lengthText(got.length), got.cause, lengthText(c.want), c.cause)
		}
	}
}

// The read of the local policy gives up at its bound, so a call that hangs never holds the service.
func TestLocalPolicyReadIsBounded(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	hanging := newLiveAccounts(func() (uint64, error) {
		<-release
		return 8, nil
	}, 10*time.Millisecond)
	_, err := hanging.minPasswordLength(context.Background())
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("a hanging call gave %v, want the end of its bound", err)
	}
	if _, err := hanging.minPasswordLength(context.Background()); !errors.Is(err, errCallBusy) {
		t.Errorf("a read while a call hangs gave %v, want no second call", err)
	}
	if got := passwordPolicy(context.Background(), systemView{registry: newRegistry(windows11Home()), accounts: hanging}); got.length != nil || got.cause != "netapi_timeout" {
		t.Errorf("a hanging call gave length %s cause %q", lengthText(got.length), got.cause)
	}
	calls := 0
	quick := newLiveAccounts(func() (uint64, error) { calls++; return 8, nil }, time.Minute)
	for range 2 {
		if n, err := quick.minPasswordLength(context.Background()); n != 8 || err != nil {
			t.Errorf("a quick call gave %d %v", n, err)
		}
	}
	if calls != 2 {
		t.Errorf("%d calls, want 2: an ended call frees the next", calls)
	}
}
