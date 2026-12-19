//go:build !desktop

package main

import (
	"context"
	"errors"
)

const desktopBuilt = false

var errDesktopNotBuilt = errors.New("desktop mode not built (build with -tags desktop)")

func runDesktop(_ context.Context, _ config) error {
	return errDesktopNotBuilt
}
