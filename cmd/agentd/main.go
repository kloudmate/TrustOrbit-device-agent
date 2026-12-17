//go:build darwin || windows

// Command agentd is the service of the device agent: a LaunchDaemon on macOS and a LocalSystem
// service on Windows. It reads the device, keeps the device token and sends the reports.
package main

import (
	"context"
	"crypto/rand"
	"errors"
	"log/slog"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/kloudmate/trustorbit-device-agent/internal/channel"
	"github.com/kloudmate/trustorbit-device-agent/internal/logs"
	"github.com/kloudmate/trustorbit-device-agent/internal/read"
	"github.com/kloudmate/trustorbit-device-agent/internal/region"
	"github.com/kloudmate/trustorbit-device-agent/internal/service"
	"github.com/kloudmate/trustorbit-device-agent/internal/store"
)

func main() {
	logger := slog.New(logs.New(logs.Service))
	// The Windows channel logs the holder of a taken pipe name through the default logger.
	slog.SetDefault(logger)
	if err := runService(func(ctx context.Context) error { return serve(ctx, logger) }); err != nil {
		logger.Error("service stopped", "cause", err.Error())
		os.Exit(1)
	}
}

// serve starts the parts of the service and runs until the context ends. It refuses to start
// without a signer rule or a region, so no build admits any peer or calls any host by default.
func serve(ctx context.Context, logger *slog.Logger) error {
	if err := channel.CheckSigners(); err != nil {
		return err
	}
	regions := region.BuiltIn()
	if len(regions) == 0 {
		return errors.New("the build names no region")
	}
	st, err := store.Open()
	if err != nil {
		return errors.New("token store not opened")
	}
	identity, err := st.Identity(rand.Reader)
	if err != nil {
		return errors.New("device key not loaded")
	}
	uuid, err := read.PlatformUUID(ctx)
	if err != nil {
		return errors.New("hardware UUID not read")
	}
	hardwareFingerprint, err := read.HardwareFingerprint(read.HardwareFingerprintInput{UUID: uuid, FallbackPath: read.FallbackIDPath})
	if err != nil {
		return errors.New("hardware fingerprint not read")
	}
	s, err := service.New(service.Input{
		Store:               st,
		Identity:            identity,
		HardwareFingerprint: hardwareFingerprint,
		Regions:             regions,
		Client:              region.NewClient(),
		Read:                read.Read,
		Now:                 time.Now,
		DefaultName:         computerName(),
		Logger:              logger,
	})
	if err != nil {
		return errors.New("enrollment not loaded")
	}
	listener, err := channel.Listen()
	if err != nil {
		return errors.New("local channel not opened")
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	served := make(chan error, 1)
	go func() {
		served <- channel.Serve(ctx, channel.ServeInput{
			Listener: listener,
			Rules:    channel.InstalledRules(),
			Handler:  s,
			Logger:   logger,
		})
	}()
	ran := make(chan error, 1)
	go func() { ran <- s.Run(ctx) }()
	logger.Info("service started", "signed_in", s.Status().State != channel.StateNeedsSignIn)
	// A dead channel stops the whole process, so the service manager starts it again and a person
	// can still sign in.
	select {
	case err := <-served:
		cancel()
		<-ran
		if err != nil {
			return errors.New("local channel failed")
		}
		return nil
	case err := <-ran:
		cancel()
		<-served
		return err
	}
}

var nameCharacters = regexp.MustCompile(`[^\p{L}\p{N} '.()-]`)

// computerName gives the name that the sign-in page offers for the device, within the rule of a
// device name. It never goes into a report.
func computerName() string {
	name, err := os.Hostname()
	if err != nil {
		return ""
	}
	name = strings.TrimSuffix(name, ".local")
	name = strings.TrimSpace(nameCharacters.ReplaceAllString(name, " "))
	if runes := []rune(name); len(runes) > service.MaxNameLength {
		name = strings.TrimSpace(string(runes[:service.MaxNameLength]))
	}
	return name
}
