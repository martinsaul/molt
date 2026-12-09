package swap

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/martinsaul/molt/client"
)

// Environment variables shared with the app.
const (
	envHealthFile   = client.EnvHealthFile
	envUpdateResult = client.EnvUpdateResult
)

const (
	outcomeUpdated    = "updated"
	outcomeRolledBack = "rolled-back"
	outcomeFailed     = "failed"
	// Install mode only: a first install whose post-install step or health
	// check failed. The files stay (there is nothing to roll back to) so the
	// installer can still make the app reachable and report the problem.
	outcomeUnconfirmed = "installed-unconfirmed"
)

// Result is the status file contents, read back by client.LastResult.
type Result = client.Result

// Tunables; tests shorten them.
var (
	retryTimeout = 10 * time.Second       // rename/remove retries (Windows AV, closing handles)
	killGrace    = 5 * time.Second        // wait after killing a process
	healthPoll   = 250 * time.Millisecond // health file poll interval
)

type config struct {
	pid                    int
	kind                   string
	payload                string
	exe                    string
	fromBuild, toBuild     int64
	healthTimeout          time.Duration
	waitTimeout            time.Duration
	installDir, debPackage string
	rollback               string
	args                   []string
	install, launch        bool
	beforeLaunch           func(installDir string) error
}

func (c *config) validate() error {
	var errs []error
	if c.install {
		if c.kind != "zip" {
			errs = append(errs, errors.New("install mode supports kind=zip only"))
		}
	} else if c.pid <= 0 || c.pid == os.Getpid() {
		errs = append(errs, fmt.Errorf("bad --pid %d", c.pid))
	}
	if c.payload == "" {
		errs = append(errs, errors.New("--payload is required"))
	}
	if c.exe == "" {
		errs = append(errs, errors.New("--exe is required"))
	}
	if c.healthTimeout <= 0 || c.waitTimeout <= 0 {
		errs = append(errs, errors.New("timeouts must be positive"))
	}
	switch c.kind {
	case "zip":
		if c.installDir == "" {
			errs = append(errs, errors.New("kind=zip needs --install-dir"))
		}
		if filepath.IsAbs(c.exe) || !filepath.IsLocal(c.exe) {
			errs = append(errs, errors.New("kind=zip needs --exe relative to --install-dir"))
		}
	case "deb":
		if !filepath.IsAbs(c.exe) {
			errs = append(errs, errors.New("kind=deb needs an absolute --exe"))
		}
	default:
		errs = append(errs, fmt.Errorf("unknown --kind %q", c.kind))
	}
	return errors.Join(errs...)
}

type swapper struct {
	cfg config
	log *log.Logger
}

func newSwapper(cfg config, lg *log.Logger) *swapper { return &swapper{cfg: cfg, log: lg} }

func (s *swapper) result(outcome, reason string) Result {
	return Result{Outcome: outcome, FromBuild: s.cfg.fromBuild, ToBuild: s.cfg.toBuild, Reason: reason, At: time.Now().UTC()}
}

// run performs the whole update and returns the outcome to record.
func (s *swapper) run() Result {
	c := s.cfg
	s.log.Printf("apply kind=%s build %d -> %d payload=%s exe=%s args=%q", c.kind, c.fromBuild, c.toBuild, c.payload, c.exe, c.args)
	if err := c.validate(); err != nil {
		s.log.Printf("ERROR: invalid arguments: %v", err)
		// The app is exiting because it asked for an update; if we can tell
		// what it was, bring it back rather than leave the user with nothing.
		if c.install {
			return s.result(outcomeFailed, "invalid arguments: "+err.Error())
		}
		if c.pid > 0 && c.pid != os.Getpid() && c.waitTimeout > 0 {
			if werr := waitForExit(c.pid, c.waitTimeout, s.log); werr != nil {
				return s.result(outcomeFailed, "invalid arguments: "+err.Error())
			}
		}
		if exe, dir := s.oldExe(); exe != "" {
			s.relaunchOld(exe, dir)
		}
		return s.result(outcomeFailed, "invalid arguments: "+err.Error())
	}

	if c.install {
		return s.applyZip()
	}
	s.log.Printf("waiting up to %s for pid %d to exit", c.waitTimeout, c.pid)
	if err := waitForExit(c.pid, c.waitTimeout, s.log); err != nil {
		// The old app is still running: touching the install is unsafe and
		// relaunching would make a second instance.
		s.log.Printf("ERROR: %v", err)
		return s.result(outcomeFailed, err.Error())
	}
	s.log.Printf("pid %d has exited", c.pid)

	if c.kind == "zip" {
		return s.applyZip()
	}
	return s.applyDeb()
}

// oldExe returns the currently installed program and its working dir, or ""
// if the arguments do not identify one.
func (s *swapper) oldExe() (exe, dir string) {
	c := s.cfg
	switch {
	case c.kind == "zip" && c.installDir != "" && c.exe != "" && filepath.IsLocal(c.exe):
		exe = filepath.Join(filepath.Clean(c.installDir), c.exe)
		return exe, filepath.Dir(exe)
	case c.kind == "deb" && filepath.IsAbs(c.exe):
		return c.exe, ""
	}
	return "", ""
}

// failKeepOld records a failure that happened before the install was touched
// (or after it was fully restored) and relaunches the still-installed app.
func (s *swapper) failKeepOld(reason string) Result {
	s.log.Printf("ERROR: %s; keeping the installed version", reason)
	if s.cfg.install {
		return s.result(outcomeFailed, reason) // nothing was running; start nothing
	}
	if exe, dir := s.oldExe(); exe != "" {
		s.relaunchOld(exe, dir)
	}
	return s.result(outcomeFailed, reason)
}

// runApt installs a .deb with elevation. A variable so tests can stub it.
var runApt = runAptPkexec

// runAptPkexec elevates only the apt step, via polkit; molt-swap and the app
// keep running as the user.
func runAptPkexec(lg *log.Logger, deb string) error {
	// Keep existing conffiles without prompting: nothing answers apt here.
	cmd := exec.Command("pkexec", "apt-get", "install", "-y", "--allow-downgrades",
		"-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold", deb)
	cmd.Stdout = lg.Writer()
	cmd.Stderr = lg.Writer()
	lg.Printf("running %q", cmd.Args)
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%q: %w", cmd.Args, err)
	}
	return nil
}

func (s *swapper) applyDeb() Result {
	s.log.Printf("deb package %q", s.cfg.debPackage)
	payload, err := filepath.Abs(s.cfg.payload)
	if err != nil {
		return s.failKeepOld("payload path: " + err.Error())
	}
	if err := runApt(s.log, payload); err != nil {
		return s.failKeepOld("apt install: " + err.Error())
	}

	healthy, reason := s.launchAndCheck(s.cfg.exe, "")
	if healthy {
		return s.result(outcomeUpdated, "")
	}
	s.log.Printf("new version unhealthy: %s", reason)
	if s.cfg.rollback == "" {
		s.log.Printf("ERROR: no --rollback payload; cannot roll back")
		return s.result(outcomeFailed, reason+"; no rollback payload, cannot roll back")
	}
	rb, err := filepath.Abs(s.cfg.rollback)
	if err == nil {
		err = runApt(s.log, rb)
	}
	if err != nil {
		return s.result(outcomeFailed, reason+"; rollback install failed: "+err.Error())
	}
	s.log.Printf("rolled back to %s", rb)
	s.relaunchOld(s.cfg.exe, "")
	return s.result(outcomeRolledBack, reason)
}

// launchAndCheck starts the new version and waits for it to report healthy.
// On failure the process is dead when this returns.
func (s *swapper) launchAndCheck(exe, dir string) (healthy bool, reason string) {
	hdir, err := os.MkdirTemp("", "molt-health-")
	if err != nil {
		return false, "creating health dir: " + err.Error()
	}
	defer os.RemoveAll(hdir)
	hfile := filepath.Join(hdir, "health") // does not exist until the app reports

	cmd := s.command(exe, dir, envHealthFile+"="+hfile, envUpdateResult+"="+outcomeUpdated)
	s.log.Printf("launching new version %s (health file %s, timeout %s)", exe, hfile, s.cfg.healthTimeout)
	if err := cmd.Start(); err != nil {
		return false, "starting new version: " + err.Error()
	}
	s.log.Printf("new version started as pid %d", cmd.Process.Pid)
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()

	reported := func() bool {
		b, err := os.ReadFile(hfile)
		return err == nil && strings.TrimSpace(string(b)) == "ok"
	}
	tick := time.NewTicker(healthPoll)
	defer tick.Stop()
	deadline := time.NewTimer(s.cfg.healthTimeout)
	defer deadline.Stop()
	for {
		select {
		case <-tick.C:
			if reported() {
				// Leave it running. The Wait goroutine dies with us; the
				// app is in its own session/process group and outlives us.
				s.log.Printf("new version reported healthy")
				return true, ""
			}
		case err := <-exited:
			if reported() { // reported, then exited before our next poll
				s.log.Printf("new version reported healthy, then exited (%v)", err)
				return true, ""
			}
			return false, fmt.Sprintf("new version exited before reporting healthy (%v)", err)
		case <-deadline.C:
			s.log.Printf("no health report within %s; killing pid %d", s.cfg.healthTimeout, cmd.Process.Pid)
			if err := cmd.Process.Kill(); err != nil {
				s.log.Printf("warning: kill: %v", err)
			}
			select {
			case <-exited:
			case <-time.After(killGrace):
				s.log.Printf("warning: pid %d did not exit within %s of kill", cmd.Process.Pid, killGrace)
			}
			return false, fmt.Sprintf("new version did not report healthy within %s", s.cfg.healthTimeout)
		}
	}
}

// relaunchOld starts the (restored or still-installed) old version, without
// waiting on it.
func (s *swapper) relaunchOld(exe, dir string) {
	cmd := s.command(exe, dir, envUpdateResult+"="+outcomeRolledBack)
	if err := cmd.Start(); err != nil {
		s.log.Printf("ERROR: relaunching old version %s: %v", exe, err)
		return
	}
	s.log.Printf("relaunched old version %s as pid %d", exe, cmd.Process.Pid)
	_ = cmd.Process.Release()
}

// command builds a detached launch of exe with the relaunch args and our
// inherited environment (minus any stale Molt variables) plus extra.
func (s *swapper) command(exe, dir string, extra ...string) *exec.Cmd {
	cmd := exec.Command(exe, s.cfg.args...)
	cmd.Dir = dir
	cmd.Env = append(filterEnv(os.Environ(), envHealthFile, envUpdateResult), extra...)
	detach(cmd)
	return cmd
}

func filterEnv(env []string, drop ...string) []string {
	out := env[:0:0]
outer:
	for _, kv := range env {
		k, _, _ := strings.Cut(kv, "=")
		for _, d := range drop {
			if strings.EqualFold(k, d) {
				continue outer
			}
		}
		out = append(out, kv)
	}
	return out
}

// writeStatus atomically writes r as JSON to path.
func writeStatus(path string, r Result) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".last-update-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name()) // no-op after a successful rename
	if err := json.NewEncoder(f).Encode(r); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return renameRetry(f.Name(), path, nil)
}

func exists(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}

// retry runs op with exponential backoff until it succeeds or retryTimeout
// elapses. On Windows, renames and deletes fail transiently while AV scanners
// or just-exited processes still hold handles.
func retry(what string, lg *log.Logger, op func() error) error {
	deadline := time.Now().Add(retryTimeout)
	delay := 50 * time.Millisecond
	for attempt := 1; ; attempt++ {
		err := op()
		if err == nil {
			return nil
		}
		if time.Now().Add(delay).After(deadline) {
			return fmt.Errorf("%s: %w (after %d attempts)", what, err, attempt)
		}
		if lg != nil {
			lg.Printf("%s failed (attempt %d): %v; retrying in %s", what, attempt, err, delay)
		}
		time.Sleep(delay)
		delay = min(delay*2, time.Second)
	}
}

func renameRetry(from, to string, lg *log.Logger) error {
	return retry("rename "+from+" -> "+to, lg, func() error { return os.Rename(from, to) })
}

func removeAllRetry(p string, lg *log.Logger) error {
	return retry("remove "+p, lg, func() error { return os.RemoveAll(p) })
}
