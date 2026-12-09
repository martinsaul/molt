// Package swap installs a verified payload over an app's install and, when it
// relaunches the app, rolls back if the new version never reports healthy.
// molt-swap uses it to apply updates; molt-setup uses it to install.
package swap

import (
	"log"
	"time"
)

// Outcomes recorded in Result.Outcome.
const (
	OutcomeUpdated    = outcomeUpdated
	OutcomeRolledBack = outcomeRolledBack
	OutcomeFailed     = outcomeFailed
	// OutcomeUnconfirmed: install mode, first install, files in place but the
	// post-install step or health check failed.
	OutcomeUnconfirmed = outcomeUnconfirmed
)

// Options describes one swap.
type Options struct {
	// PID of the running app that asked for the update; Run waits for it to
	// exit (killing it after WaitTimeout). Unused in Install mode.
	PID int
	// Kind is "zip" or "deb".
	Kind string
	// Payload is the verified payload file.
	Payload string
	// Exe is the program to (re)launch: relative to InstallDir for zip,
	// absolute for deb.
	Exe                string
	FromBuild, ToBuild int64
	HealthTimeout      time.Duration
	WaitTimeout        time.Duration
	InstallDir         string
	DebPackage         string
	// Rollback is the installed build's payload (deb only).
	Rollback string
	// Args are passed to the launched app.
	Args []string

	// Install mode (molt-setup): there is no running app to wait for, a
	// failure never relaunches anything, and the app is only launched (and
	// health-checked) when Launch is set. Zip only.
	Install bool
	Launch  bool
	// BeforeLaunch, if set, runs once the new files are in place and before
	// the app is launched (e.g. registering a URL handler). An error fails
	// the install and restores the previous files.
	BeforeLaunch func(installDir string) error
}

// Run performs the swap and returns the outcome to record.
func Run(o Options, lg *log.Logger) Result { return newSwapper(o.config(), lg).run() }

// Validate reports invalid or missing options.
func (o Options) Validate() error {
	c := o.config()
	return c.validate()
}

func (o Options) config() config {
	return config{
		pid:           o.PID,
		kind:          o.Kind,
		payload:       o.Payload,
		exe:           o.Exe,
		fromBuild:     o.FromBuild,
		toBuild:       o.ToBuild,
		healthTimeout: o.HealthTimeout,
		waitTimeout:   o.WaitTimeout,
		installDir:    o.InstallDir,
		debPackage:    o.DebPackage,
		rollback:      o.Rollback,
		args:          o.Args,
		install:       o.Install,
		launch:        o.Launch,
		beforeLaunch:  o.BeforeLaunch,
	}
}

// WriteStatus writes r as the status file client.LastResult reads.
func WriteStatus(path string, r Result) error { return writeStatus(path, r) }
