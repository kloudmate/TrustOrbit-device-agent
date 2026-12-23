package main

import (
	"fmt"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
)

// The recovery of the service, from LLD 2.11: restart after 60 seconds, 60 seconds, then 300
// seconds, and the count resets after one day.
var (
	recoveryActions = []mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 60 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 60 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 300 * time.Second},
	}
	recoveryResetPeriod = uint32(24 * time.Hour / time.Second)
)

// recoveryAccess is the access that the recovery settings need: a restart action is refused with
// "Access is denied" unless the handle also holds SERVICE_START.
const recoveryAccess = windows.SERVICE_CHANGE_CONFIG | windows.SERVICE_START

// recoveryService is the part of a service that the recovery settings need.
type recoveryService interface {
	SetRecoveryActions(recoveryActions []mgr.RecoveryAction, resetPeriod uint32) error
	SetRecoveryActionsOnNonCrashFailures(flag bool) error
}

type openedService interface {
	recoveryService
	Close() error
}

// configureRecovery sets the recovery here, not in the installer: the Windows Installer failure
// actions table refuses a restart action (error 1939), and the Util extension is not in the package.
// The flag makes an exit with a non-zero code count as a failure, which the service uses to end
// after an error.
func configureRecovery(s recoveryService) error {
	if err := s.SetRecoveryActions(recoveryActions, recoveryResetPeriod); err != nil {
		return fmt.Errorf("set the recovery actions: %w", err)
	}
	if err := s.SetRecoveryActionsOnNonCrashFailures(true); err != nil {
		return fmt.Errorf("set the recovery on exit codes: %w", err)
	}
	return nil
}

// recoverService opens the service with recoveryAccess and sets its recovery.
func recoverService(open func(access uint32) (openedService, error)) error {
	s, err := open(recoveryAccess)
	if err != nil {
		return err
	}
	defer s.Close()
	return configureRecovery(s)
}

// openInstalledService opens the service that the installer registered. mgr.OpenService asks for
// every right, so the access goes to the Windows call itself.
func openInstalledService(access uint32) (openedService, error) {
	m, err := mgr.Connect()
	if err != nil {
		return nil, fmt.Errorf("connect to the service control manager: %w", err)
	}
	defer m.Disconnect()
	name, err := windows.UTF16PtrFromString(serviceName)
	if err != nil {
		return nil, err
	}
	h, err := windows.OpenService(m.Handle, name, access)
	if err != nil {
		return nil, fmt.Errorf("open the service: %w", err)
	}
	return &mgr.Service{Name: serviceName, Handle: h}, nil
}

// prepareInstall prepares the store first, so a store folder that breaks the rule of the store
// fails the install before the service is touched.
func prepareInstall(prepareStore func() error, open func(access uint32) (openedService, error)) error {
	if err := prepareStore(); err != nil {
		return err
	}
	return recoverService(open)
}
