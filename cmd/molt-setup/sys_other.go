//go:build !windows

package main

import (
	"errors"
	"fmt"
	"os"
	"time"
)

// molt-setup only does anything useful on Windows; elsewhere it explains why.
// Tests provide their own system.
type otherSystem struct{}

func newSystem() system { return otherSystem{} }

var errWindowsOnly = errors.New("molt-setup installs Windows apps only")

func (otherSystem) localAppData() (string, error) { return "", errWindowsOnly }
func (otherSystem) selfPath() (string, error)     { return os.Executable() }
func (otherSystem) message(title, text string, _ bool) {
	fmt.Fprintf(os.Stderr, "%s: %s\n", title, text)
}
func (otherSystem) createShortcuts(settings, layout, bool) ([]string, error) {
	return nil, errWindowsOnly
}
func (otherSystem) removeShortcuts(settings) error                            { return errWindowsOnly }
func (otherSystem) writeUninstallEntry(settings, layout, int64, string) error { return errWindowsOnly }
func (otherSystem) removeUninstallEntry(settings) error                       { return errWindowsOnly }
func (otherSystem) run(string, string, []string, time.Duration) error         { return errWindowsOnly }
func (otherSystem) deleteAfterExit(...string) error                           { return errWindowsOnly }
