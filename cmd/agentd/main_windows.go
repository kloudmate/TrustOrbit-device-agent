package main

import (
	"context"
	"errors"
)

func runService(func(context.Context) error) error {
	return errors.New("the Windows service is not in this build")
}
