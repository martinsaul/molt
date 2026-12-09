package main

import (
	"io"
	"strings"
	"testing"
	"time"
)

func TestParseApply(t *testing.T) {
	a, err := parseApply(strings.Fields(
		"--pid 42 --kind zip --payload /p.zip --exe app.exe --from-build 3 --to-build 4 "+
			"--status /s.json --log /l.log --health-timeout 5s --install-dir /inst -- --tray -x"), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	c := a.opts
	if c.PID != 42 || c.Kind != "zip" || c.FromBuild != 3 || c.ToBuild != 4 || c.HealthTimeout != 5*time.Second ||
		c.WaitTimeout != 30*time.Second || c.InstallDir != "/inst" || a.statusPath != "/s.json" || a.logPath != "/l.log" {
		t.Errorf("parsed %+v", a)
	}
	if strings.Join(c.Args, " ") != "--tray -x" {
		t.Errorf("relaunch args %q", c.Args)
	}
	if err := c.Validate(); err != nil {
		t.Errorf("validate: %v", err)
	}
	c.Exe = "../escape"
	if err := c.Validate(); err == nil {
		t.Errorf("validate accepted exe escaping install dir")
	}
}

func TestRealMainUsage(t *testing.T) {
	if got := realMain(nil, io.Discard); got != 2 {
		t.Errorf("no args: exit %d", got)
	}
	if got := realMain([]string{"apply", "--bogus"}, io.Discard); got != 2 {
		t.Errorf("bad flag: exit %d", got)
	}
}
