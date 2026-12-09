// Command molt-setup is a small per-user Windows installer for an app that
// ships through Molt. It is built once per app, with the app's settings baked
// in, and signed; because it always fetches the newest release of its channel,
// the signed binary rarely needs rebuilding.
//
// Running it downloads the latest release, verifies the signed manifest and
// the payload hash, and installs it under %LOCALAPPDATA%\Programs\<Name>
// without admin rights (the same file-level swap and health check molt-swap
// uses for updates). It then adds a Start menu shortcut and an "Apps &
// features" uninstall entry, runs the app's post-install command and launches
// the app. Running it again repairs or upgrades the install.
//
// Flags (case-insensitive, "/" or "-"):
//
//	/S             silent: no dialogs, do not launch the app
//	/uninstall     remove the app (combine with /S for a silent uninstall)
//	/channel NAME  install from another channel (testers)
//	/nodesktop     skip the desktop shortcut (created by default)
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/martinsaul/molt/client"
	"github.com/martinsaul/molt/internal/swap"
)

// Per-app settings, set at build time with
// -ldflags "-X main.appID=... -X 'main.displayName=My App' ...".
var (
	appID         = ""       // Molt package, e.g. "myapp"; also names the uninstall key
	displayName   = ""       // shown in Start menu, Apps & features, dialogs; names the install dir
	publisher     = ""       // Apps & features "Publisher"
	channel       = "stable" // default channel
	baseURL       = ""       // public Molt URL, e.g. https://updates.example.com
	trustedKeys   = ""       // comma-separated base64 Ed25519 public keys
	exe           = ""       // program to launch and shortcut, relative to the install dir (as for updates)
	hookExe       = ""       // program run with postInstall/preUninstall args; default exe
	postInstall   = ""       // args for hookExe after install, e.g. "-register"; "" = skip
	preUninstall  = ""       // args for hookExe before uninstall, e.g. "-unregister"; "" = skip
	version       = "dev"    // molt-setup version, for the log
	healthTimeout = "60s"    // time the launched app has to report healthy
	argSeparator  = " "      // separator for postInstall / preUninstall
	platform      = "windows-amd64"
	// "yes" sends a failure report for a failed or unconfirmed install.
	// Off by default: an installer has no one to ask for consent,
	// so only apps whose privacy terms allow it should turn it on.
	reportFailures = ""
)

type options struct {
	silent, uninstall, desktop bool
	channel                    string
}

func parseArgs(args []string) (options, error) {
	o := options{channel: channel, desktop: true}
	for i := 0; i < len(args); i++ {
		a := strings.ToLower(strings.TrimLeft(args[i], "/-"))
		switch a {
		case "s", "silent", "quiet":
			o.silent = true
		case "uninstall":
			o.uninstall = true
		case "desktop":
			o.desktop = true
		case "nodesktop":
			o.desktop = false
		case "channel":
			if i+1 >= len(args) {
				return o, errors.New("/channel needs a name")
			}
			i++
			o.channel = args[i]
		default:
			return o, fmt.Errorf("unknown option %q", args[i])
		}
	}
	return o, nil
}

// settings is the baked-in configuration, validated.
type settings struct {
	appID, name, publisher, baseURL, exe, hookExe string
	keys                                          []ed25519.PublicKey
	postInstall, preUninstall                     []string
	health                                        time.Duration
}

func loadSettings() (settings, error) {
	s := settings{appID: appID, name: displayName, publisher: publisher,
		baseURL: strings.TrimRight(baseURL, "/"), exe: filepath.Clean(filepath.FromSlash(exe))}
	var errs []error
	if s.appID == "" || s.name == "" || s.baseURL == "" || exe == "" || trustedKeys == "" {
		errs = append(errs, errors.New("built without appID, displayName, baseURL, exe or trustedKeys"))
	}
	if strings.ContainsAny(s.name, `\/:*?"<>|`) {
		errs = append(errs, fmt.Errorf("displayName %q is not a valid folder name", s.name))
	}
	s.hookExe = s.exe
	if hookExe != "" {
		s.hookExe = filepath.Clean(filepath.FromSlash(hookExe))
	}
	for _, p := range []string{s.exe, s.hookExe} {
		if filepath.IsAbs(p) || !filepath.IsLocal(p) {
			errs = append(errs, fmt.Errorf("%q must be relative to the install dir", p))
		}
	}
	for _, k := range strings.Split(trustedKeys, ",") {
		if k = strings.TrimSpace(k); k == "" {
			continue
		}
		pk, err := client.ParsePublicKey(k)
		if err != nil {
			errs = append(errs, fmt.Errorf("trusted key: %w", err))
			continue
		}
		s.keys = append(s.keys, pk)
	}
	s.postInstall = splitArgs(postInstall)
	s.preUninstall = splitArgs(preUninstall)
	d, err := time.ParseDuration(healthTimeout)
	if err != nil || d <= 0 {
		errs = append(errs, fmt.Errorf("bad healthTimeout %q", healthTimeout))
	}
	s.health = d
	return s, errors.Join(errs...)
}

func splitArgs(s string) []string {
	var out []string
	for _, f := range strings.Split(s, argSeparator) {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

// layout holds every path the installer touches.
type layout struct {
	installDir string // %LOCALAPPDATA%\Programs\<Name>
	stateDir   string // %LOCALAPPDATA%\molt\<appID>: log, downloads, uninstaller
	uninstall  string // copy of this setup, referenced by the uninstall entry
}

func newLayout(localAppData string, s settings) layout {
	state := filepath.Join(localAppData, "molt", s.appID)
	return layout{
		installDir: filepath.Join(localAppData, "Programs", s.name),
		stateDir:   state,
		uninstall:  filepath.Join(state, "uninstall", s.appID+"-setup.exe"),
	}
}

// system is the Windows-specific part, swapped out in tests.
type system interface {
	localAppData() (string, error)
	selfPath() (string, error)
	message(title, text string, isError bool)
	createShortcuts(s settings, l layout, desktop bool) ([]string, error)
	removeShortcuts(s settings) error
	writeUninstallEntry(s settings, l layout, build int64, versionName string) error
	removeUninstallEntry(s settings) error
	run(dir, exe string, args []string, timeout time.Duration) error
	deleteAfterExit(paths ...string) error
}

func main() {
	os.Exit(realMain(os.Args[1:], newSystem()))
}

func realMain(args []string, sys system) int {
	o, err := parseArgs(args)
	s, serr := loadSettings()
	title := displayName + " Setup"
	if displayName == "" {
		title = "Setup"
	}
	if err != nil || serr != nil {
		if !o.silent {
			sys.message(title, "Setup cannot start:\n"+errors.Join(err, serr).Error(), true)
		}
		return 2
	}
	lad, err := sys.localAppData()
	if err != nil {
		if !o.silent {
			sys.message(title, "Setup cannot find your local app data folder:\n"+err.Error(), true)
		}
		return 1
	}
	l := newLayout(lad, s)
	lg, closeLog := openLog(filepath.Join(l.stateDir, "molt-setup.log"))
	defer closeLog()
	lg.Printf("molt-setup %s: app=%s args=%q", version, s.appID, args)

	if o.uninstall {
		err = uninstall(s, l, sys, lg)
		if err != nil {
			lg.Printf("ERROR: %v", err)
			if !o.silent {
				sys.message(title, s.name+" could not be removed completely:\n"+err.Error(), true)
			}
			return 1
		}
		lg.Printf("uninstalled")
		if !o.silent {
			sys.message(title, s.name+" has been removed.", false)
		}
		return 0
	}

	res, err := install(context.Background(), s, l, o, sys, lg)
	if err != nil {
		lg.Printf("ERROR: %v", err)
		if !o.silent {
			sys.message(title, s.name+" could not be installed:\n"+err.Error()+
				"\n\nDetails: "+filepath.Join(l.stateDir, "molt-setup.log"), true)
		}
		return 1
	}
	lg.Printf("installed build %d", res)
	return 0
}

// install fetches and installs the latest release and returns its build.
func install(ctx context.Context, s settings, l layout, o options, sys system, lg *log.Logger) (int64, error) {
	c := &client.Client{BaseURL: s.baseURL, Package: s.appID, Channel: o.channel,
		Platform: platform, Version: "setup-" + version, Keys: s.keys}
	u, err := c.Check(ctx)
	if errors.Is(err, client.ErrNoRelease) {
		return 0, fmt.Errorf("no release of %s is published on the %q channel", s.appID, o.channel)
	}
	if err != nil {
		return 0, fmt.Errorf("checking for the latest version: %w", err)
	}
	if u.Kind != "zip" {
		return 0, fmt.Errorf("the published release is a %q, setup installs zip releases only", u.Kind)
	}
	lg.Printf("latest on %s: %s (%d), %d bytes, sha256 %s", o.channel, u.Version, u.Build, u.Size, u.SHA256)

	dlDir := filepath.Join(l.stateDir, "setup")
	ctxDL, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()
	payload, err := c.Download(ctxDL, u.Payload, dlDir)
	if err != nil {
		return 0, fmt.Errorf("downloading: %w", err)
	}
	lg.Printf("downloaded and verified %s", payload)

	hook := filepath.Join(l.installDir, s.hookExe)
	res := swap.Run(swap.Options{
		Kind: "zip", Payload: payload, Exe: s.exe, InstallDir: l.installDir,
		ToBuild: u.Build, HealthTimeout: s.health, WaitTimeout: s.health,
		Install: true, Launch: !o.silent,
		BeforeLaunch: func(string) error {
			if len(s.postInstall) == 0 {
				return nil
			}
			lg.Printf("running %s %q", hook, s.postInstall)
			return sys.run(filepath.Dir(hook), hook, s.postInstall, 60*time.Second)
		},
	}, lg)
	_ = os.RemoveAll(dlDir)
	if res.Outcome != swap.OutcomeUpdated && reportFailures == "yes" {
		// Report failed and unconfirmed installs: redacted, at most 5 s.
		rctx, rcancel := context.WithTimeout(ctx, 5*time.Second)
		err := c.Report(rctx, client.Report{Source: "molt-setup", Outcome: res.Outcome, Reason: res.Reason,
			ToBuild: u.Build, SwapVersion: version, Log: tailFile(filepath.Join(l.stateDir, "molt-setup.log"), 32<<10)})
		rcancel()
		if err != nil {
			lg.Printf("could not queue a failure report: %v", err)
		}
	}
	// A first install that did not confirm it started still gets its
	// shortcuts and uninstall entry: the files are in place, and without
	// them the user could neither start nor remove the app.
	var warn []error
	switch res.Outcome {
	case swap.OutcomeUpdated:
	case swap.OutcomeUnconfirmed:
		warn = append(warn, fmt.Errorf("%s did not confirm that it started (%s); try starting it from the Start menu", s.name, res.Reason))
	default:
		return 0, errors.New(res.Reason)
	}

	// The install itself succeeded; the rest is integration. Report problems
	// but do not fail an app that is installed.
	if err := copySelf(sys, l.uninstall); err != nil {
		warn = append(warn, fmt.Errorf("saving the uninstaller: %w", err))
	} else if err := sys.writeUninstallEntry(s, l, u.Build, u.Version); err != nil {
		warn = append(warn, fmt.Errorf("adding the uninstall entry: %w", err))
	} else {
		lg.Printf("uninstaller saved as %s; uninstall entry written", l.uninstall)
	}
	if links, err := sys.createShortcuts(s, l, o.desktop); err != nil {
		warn = append(warn, fmt.Errorf("creating shortcuts: %w", err))
	} else {
		lg.Printf("shortcuts created: %q", links)
	}
	if err := errors.Join(warn...); err != nil {
		lg.Printf("WARNING: %v", err)
		if !o.silent {
			sys.message(displayName+" Setup", s.name+" is installed, but:\n"+err.Error()+
				"\n\nDetails: "+filepath.Join(l.stateDir, "molt-setup.log"), true)
		}
	}
	return u.Build, nil
}

func uninstall(s settings, l layout, sys system, lg *log.Logger) error {
	hook := filepath.Join(l.installDir, s.hookExe)
	if len(s.preUninstall) > 0 && fileExists(hook) {
		lg.Printf("running %s %q", hook, s.preUninstall)
		if err := sys.run(filepath.Dir(hook), hook, s.preUninstall, 60*time.Second); err != nil {
			lg.Printf("warning: pre-uninstall command: %v", err)
		}
	}
	if err := os.RemoveAll(l.installDir); err != nil {
		return fmt.Errorf("removing %s (is %s still running?): %w", l.installDir, s.name, err)
	}
	lg.Printf("removed %s", l.installDir)
	var errs []error
	if err := sys.removeShortcuts(s); err != nil {
		errs = append(errs, err)
	}
	if err := sys.removeUninstallEntry(s); err != nil {
		errs = append(errs, err)
	}
	// The state dir holds the uninstaller that may be running right now.
	if err := sys.deleteAfterExit(l.stateDir); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// copySelf saves this setup binary as the uninstaller, unless it is that copy.
func copySelf(sys system, dst string) error {
	self, err := sys.selfPath()
	if err != nil {
		return err
	}
	if same, _ := sameFile(self, dst); same {
		return nil
	}
	in, err := os.Open(self)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	tmp := dst + ".tmp"
	out, err := os.Create(tmp)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}

func sameFile(a, b string) (bool, error) {
	fa, err := os.Stat(a)
	if err != nil {
		return false, err
	}
	fb, err := os.Stat(b)
	if err != nil {
		return false, err
	}
	return os.SameFile(fa, fb), nil
}

func fileExists(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && !fi.IsDir()
}

func openLog(path string) (*log.Logger, func()) {
	flags := log.Ldate | log.Ltime | log.Lmicroseconds | log.Lmsgprefix
	prefix := fmt.Sprintf("molt-setup[%d] ", os.Getpid())
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err == nil {
		if f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); err == nil {
			return log.New(f, prefix, flags), func() { f.Close() }
		}
	}
	return log.New(io.Discard, prefix, flags), func() {}
}

// tailFile returns at most the last n bytes of path, from a line start.
func tailFile(path string, n int64) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return ""
	}
	off := max(st.Size()-n, 0)
	b := make([]byte, st.Size()-off)
	if _, err := f.ReadAt(b, off); err != nil && err != io.EOF {
		return ""
	}
	if off > 0 {
		if i := bytes.IndexByte(b, '\n'); i >= 0 {
			b = b[i+1:]
		}
	}
	return string(b)
}
