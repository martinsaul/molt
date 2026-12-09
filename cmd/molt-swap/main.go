// Command molt-swap installs a verified Molt update payload and relaunches the
// app, rolling back if the new version never reports healthy.
//
// It is started (detached, with no console) by client.Apply in the running app,
// waits for that app to exit, swaps the install, relaunches, and records the
// outcome in a status file that client.LastResult reads on the next start.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"runtime/debug"
	"time"

	"github.com/martinsaul/molt/internal/swap"
)

// version is overridden at release time: -ldflags "-X main.version=1.2.3".
var version = "dev"

const usage = `usage:
  molt-swap apply --pid N --kind zip|deb --payload PATH --exe PATH
                  --from-build N --to-build N --status PATH --log PATH
                  [--health-timeout 60s] [--wait-timeout 30s] [--install-dir DIR]
                  [--deb-package NAME] [--rollback PATH] -- [relaunch args...]
  molt-swap version
`

func main() { os.Exit(realMain(os.Args[1:], os.Stderr)) }

func realMain(args []string, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "version", "-version", "--version":
		fmt.Println("molt-swap", versionString())
		return 0
	case "apply":
		return cmdApply(args[1:], stderr)
	default:
		fmt.Fprint(stderr, usage)
		return 2
	}
}

func versionString() string {
	if version != "dev" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, s := range bi.Settings {
			if s.Key == "vcs.revision" {
				return "dev+" + s.Value
			}
		}
	}
	return version
}

// parseApply parses the apply subcommand. Everything after "--" (or after the
// first non-flag argument) is passed to the relaunched app.
type applyArgs struct {
	opts                swap.Options
	statusPath, logPath string
}

func parseApply(args []string, stderr io.Writer) (applyArgs, error) {
	var a applyArgs
	c := &a.opts
	fs := flag.NewFlagSet("apply", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.IntVar(&c.PID, "pid", 0, "PID of the running app to wait for")
	fs.StringVar(&c.Kind, "kind", "", "payload kind: zip or deb")
	fs.StringVar(&c.Payload, "payload", "", "verified payload path")
	fs.StringVar(&c.Exe, "exe", "", "program to relaunch (relative to --install-dir for zip, absolute for deb)")
	fs.Int64Var(&c.FromBuild, "from-build", 0, "currently installed build")
	fs.Int64Var(&c.ToBuild, "to-build", 0, "build being installed")
	fs.StringVar(&a.statusPath, "status", "", "where to write the result JSON")
	fs.StringVar(&a.logPath, "log", "", "log file (appended)")
	fs.DurationVar(&c.HealthTimeout, "health-timeout", 60*time.Second, "time the new version has to report healthy")
	fs.DurationVar(&c.WaitTimeout, "wait-timeout", 30*time.Second, "time the old app has to exit before it is killed")
	fs.StringVar(&c.InstallDir, "install-dir", "", "install root (kind=zip)")
	fs.StringVar(&c.DebPackage, "deb-package", "", "Debian package name (kind=deb, informational)")
	fs.StringVar(&c.Rollback, "rollback", "", "payload of the installed build, for rollback (kind=deb)")
	if err := fs.Parse(args); err != nil {
		return a, err
	}
	c.Args = fs.Args()
	return a, nil
}

func cmdApply(args []string, stderr io.Writer) int {
	a, err := parseApply(args, stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	lg, closeLog := openLog(a.logPath, stderr)
	defer closeLog()
	lg.Printf("molt-swap %s starting: %q", versionString(), os.Args)

	// Never keep the install dir busy: on Windows a directory that is any
	// process's working directory cannot be renamed, and we inherit the app's.
	if err := os.Chdir(os.TempDir()); err != nil {
		lg.Printf("warning: chdir %s: %v", os.TempDir(), err)
	}

	res := swap.Run(a.opts, lg)
	if a.statusPath != "" {
		if err := swap.WriteStatus(a.statusPath, res); err != nil {
			lg.Printf("ERROR: writing status %s: %v", a.statusPath, err)
		} else {
			lg.Printf("status written to %s", a.statusPath)
		}
	}
	lg.Printf("done: outcome=%s reason=%q", res.Outcome, res.Reason)
	if res.Outcome == swap.OutcomeUpdated {
		return 0
	}
	return 1
}

// openLog opens path for appending (creating parent dirs). molt-swap runs
// without a console, so this file is the only diagnostics; if it cannot be
// opened we still log to stderr and carry on rather than abandon the update.
func openLog(path string, stderr io.Writer) (*log.Logger, func()) {
	flags := log.Ldate | log.Ltime | log.Lmicroseconds | log.Lmsgprefix
	prefix := fmt.Sprintf("molt-swap[%d] ", os.Getpid())
	if path == "" {
		return log.New(stderr, prefix, flags), func() {}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err == nil {
		if f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); err == nil {
			return log.New(io.MultiWriter(f, stderr), prefix, flags), func() { f.Close() }
		}
	}
	lg := log.New(stderr, prefix, flags)
	lg.Printf("warning: cannot open log %s; logging to stderr only", path)
	return lg, func() {}
}
