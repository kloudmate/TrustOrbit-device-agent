package main

import (
	"context"
	"os/signal"
	"syscall"
)

// runService runs the service as launchd starts it: a plain process that stops at SIGTERM.
func runService(serve func(context.Context) error) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	return serve(ctx)
}
