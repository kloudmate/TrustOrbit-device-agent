package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"golang.org/x/sys/windows/svc"
)

func execute(t *testing.T, serve func(context.Context) error, requests chan svc.ChangeRequest) (*serviceHandler, bool, uint32, []svc.State) {
	t.Helper()
	h := &serviceHandler{serve: serve}
	status := make(chan svc.Status, 16)
	type result struct {
		specific bool
		code     uint32
	}
	done := make(chan result, 1)
	go func() {
		specific, code := h.Execute(nil, requests, status)
		done <- result{specific, code}
	}()
	select {
	case r := <-done:
		close(status)
		var states []svc.State
		for s := range status {
			states = append(states, s.State)
		}
		return h, r.specific, r.code, states
	case <-time.After(5 * time.Second):
		t.Fatal("Execute did not return")
	}
	return nil, false, 0, nil
}

// A stop from the service control manager ends the context of the service and waits for it.
func TestServiceStops(t *testing.T) {
	requests := make(chan svc.ChangeRequest, 1)
	stopped := make(chan struct{})
	serve := func(ctx context.Context) error {
		requests <- svc.ChangeRequest{Cmd: svc.Stop}
		<-ctx.Done()
		close(stopped)
		return nil
	}
	h, specific, code, states := execute(t, serve, requests)
	select {
	case <-stopped:
	default:
		t.Error("the service returned before its serve ended")
	}
	if specific || code != 0 || h.err != nil {
		t.Errorf("exit %v %d %v", specific, code, h.err)
	}
	if want := []svc.State{svc.StartPending, svc.Running, svc.StopPending}; len(states) != 3 || states[0] != want[0] || states[1] != want[1] || states[2] != want[2] {
		t.Errorf("states %v", states)
	}
}

// A failed serve ends the service with an exit code, so the service control manager restarts it.
func TestServiceFailureExits(t *testing.T) {
	failure := errors.New("local channel failed")
	h, specific, code, _ := execute(t, func(context.Context) error { return failure }, make(chan svc.ChangeRequest))
	if !specific || code == 0 || !errors.Is(h.err, failure) {
		t.Errorf("exit %v %d %v", specific, code, h.err)
	}
}

func TestInstallStep(t *testing.T) {
	cases := []struct {
		args []string
		step bool
	}{
		{nil, false},
		{[]string{"prepare"}, true},
		{[]string{"prepare", "now"}, false},
		{[]string{"Prepare"}, false},
		{[]string{"install"}, false},
	}
	for _, c := range cases {
		if _, ok := installStep(c.args); ok != c.step {
			t.Errorf("installStep(%q) gave a step %v, want %v", c.args, ok, c.step)
		}
	}
}
