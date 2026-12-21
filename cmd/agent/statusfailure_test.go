//go:build darwin || windows

package main

import (
	"errors"
	"fmt"
	"testing"

	"github.com/kloudmate/trustorbit-device-agent/internal/channel"
)

// A tray that the service refuses each minute logs once while the cause stays the same.
func TestStatusFailureLogsOncePerCause(t *testing.T) {
	var f statusFailure
	refused := fmt.Errorf("status: %w", &channel.Refusal{Code: channel.ErrorPeerRejected})
	if cause, log := f.failed(refused); !log || cause != channel.ErrorPeerRejected {
		t.Fatalf("first refusal: %q %v", cause, log)
	}
	for range 3 {
		if _, log := f.failed(refused); log {
			t.Fatal("the same refusal logs again")
		}
	}
	if cause, log := f.failed(errors.New("pipe busy")); !log || cause != "channel" {
		t.Errorf("a change of cause: %q %v", cause, log)
	}
	f.read()
	if _, log := f.failed(errors.New("pipe busy")); !log {
		t.Error("a failure after a read does not log")
	}
}
