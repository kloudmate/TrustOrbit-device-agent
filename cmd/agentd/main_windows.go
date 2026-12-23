package main

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"os/signal"
	"time"

	"golang.org/x/sys/windows/svc"

	"github.com/kloudmate/trustorbit-device-agent/internal/store"
)

// serviceName is the name under which the installer registers the service.
const serviceName = "TrustOrbitAgent"

// stopWait bounds the stop of the service, within the wait of the service control manager.
const stopWait = 15 * time.Second

// runService runs under the service control manager as LocalSystem. Started from a shell, it runs
// in place until Ctrl+C. Started by the installer with the name of an install step, it runs only
// that step.
func runService(serve func(context.Context) error) error {
	if step, ok := installStep(os.Args[1:]); ok {
		return step()
	}
	inService, err := svc.IsWindowsService()
	if err != nil {
		return err
	}
	if !inService {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		defer stop()
		return serve(ctx)
	}
	h := &serviceHandler{serve: serve, setRecovery: func() error { return recoverService(openInstalledService) }}
	if err := svc.Run(serviceName, h); err != nil {
		return err
	}
	return h.err
}

// installStep gives the step that the arguments name. The service control manager starts the
// service with none. The installer runs "prepare" as LocalSystem after it installs the service and before it
// starts it, so a store folder that breaks the rule of the store, or a refused recovery setting,
// fails the install.
func installStep(args []string) (func() error, bool) {
	if len(args) == 1 && args[0] == "prepare" {
		return func() error { return prepareInstall(store.Prepare, openInstalledService) }, true
	}
	return nil, false
}

type serviceHandler struct {
	serve func(context.Context) error
	// setRecovery runs at each start, not only in prepare: when a failed upgrade rolls back, Windows
	// Installer makes the service again without its recovery.
	setRecovery func() error
	err         error
}

func (h *serviceHandler) Execute(_ []string, requests <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- h.serve(ctx) }()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	if err := h.setRecovery(); err != nil {
		slog.Warn("service recovery not set", "cause", err.Error())
	}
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
