package main

import (
	"context"
	"errors"
	"os"
	"os/signal"
	"time"

	"golang.org/x/sys/windows/svc"
)

// serviceName is the name under which the installer registers the service.
const serviceName = "TrustOrbitAgent"

// stopWait bounds the stop of the service, within the wait of the service control manager.
const stopWait = 15 * time.Second

// runService runs under the service control manager as LocalSystem. Started from a shell, it runs
// in place until Ctrl+C.
func runService(serve func(context.Context) error) error {
	inService, err := svc.IsWindowsService()
	if err != nil {
		return err
	}
	if !inService {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		defer stop()
		return serve(ctx)
	}
	h := &serviceHandler{serve: serve}
	if err := svc.Run(serviceName, h); err != nil {
		return err
	}
	return h.err
}

type serviceHandler struct {
	serve func(context.Context) error
	err   error
}

func (h *serviceHandler) Execute(_ []string, requests <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- h.serve(ctx) }()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case err := <-done:
			// A failure ends the service with an exit code, so the failure actions of the service
			// control manager start it again.
			if err != nil {
				h.err = err
				return true, 1
			}
			return false, 0
		case r := <-requests:
			switch r.Cmd {
			case svc.Interrogate:
				status <- r.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending, WaitHint: uint32(stopWait.Milliseconds())}
				cancel()
				select {
				case err := <-done:
					h.err = err
				case <-time.After(stopWait):
					h.err = errors.New("the service did not stop in time")
				}
				return false, 0
			}
		}
	}
}
