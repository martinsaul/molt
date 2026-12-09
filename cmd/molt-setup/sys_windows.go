//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

var (
	user32   = syscall.NewLazyDLL("user32.dll")
	advapi32 = syscall.NewLazyDLL("advapi32.dll")

	procMessageBoxW     = user32.NewProc("MessageBoxW")
	procRegCreateKeyExW = advapi32.NewProc("RegCreateKeyExW")
	procRegSetValueExW  = advapi32.NewProc("RegSetValueExW")
	procRegDeleteTreeW  = advapi32.NewProc("RegDeleteTreeW")
	procRegDeleteKeyW   = advapi32.NewProc("RegDeleteKeyW")
	procRegCloseKey     = advapi32.NewProc("RegCloseKey")
)

const (
	hkeyCurrentUser = 0x80000001
	keyAllAccess    = 0xF003F
	regSZ           = 1
	regDWORD        = 4
	mbOK            = 0x0
	mbIconError     = 0x10
	mbIconInfo      = 0x40
	createNoWindow  = 0x08000000
	errFileNotFound = syscall.Errno(2)
)

type winSystem struct{}

func newSystem() system { return winSystem{} }

func (winSystem) localAppData() (string, error) {
	if d := os.Getenv("LOCALAPPDATA"); d != "" {
		return d, nil
	}
	return os.UserCacheDir()
}

func (winSystem) selfPath() (string, error) { return os.Executable() }

func (winSystem) message(title, text string, isError bool) {
	flags := uintptr(mbOK | mbIconInfo)
	if isError {
		flags = mbOK | mbIconError
	}
	t, _ := syscall.UTF16PtrFromString(title)
	m, _ := syscall.UTF16PtrFromString(text)
	procMessageBoxW.Call(0, uintptr(unsafe.Pointer(m)), uintptr(unsafe.Pointer(t)), flags)
}

func uninstallKey(s settings) string {
	return `Software\Microsoft\Windows\CurrentVersion\Uninstall\` + s.appID
}

func (winSystem) writeUninstallEntry(s settings, l layout, build int64, versionName string) error {
	k, err := regCreate(uninstallKey(s))
	if err != nil {
		return err
	}
	defer procRegCloseKey.Call(uintptr(k))
	quoted := `"` + l.uninstall + `"`
	strs := []struct{ name, val string }{
		{"DisplayName", s.name},
		{"DisplayVersion", fmt.Sprintf("%s (%d)", versionName, build)},
		{"Publisher", s.publisher},
		{"DisplayIcon", filepath.Join(l.installDir, s.exe)},
		{"InstallLocation", l.installDir},
		{"UninstallString", quoted + " /uninstall"},
		{"QuietUninstallString", quoted + " /uninstall /S"},
	}
	for _, v := range strs {
		if v.val == "" {
			continue
		}
		if err := regSetString(k, v.name, v.val); err != nil {
			return err
		}
	}
	for name, val := range map[string]uint32{
		"NoModify": 1, "NoRepair": 1, "EstimatedSize": uint32(dirSizeKB(l.installDir)),
	} {
		if err := regSetDWORD(k, name, val); err != nil {
			return err
		}
	}
	return nil
}

func (winSystem) removeUninstallEntry(s settings) error {
	p, _ := syscall.UTF16PtrFromString(uninstallKey(s))
	r, _, _ := procRegDeleteTreeW.Call(hkeyCurrentUser, uintptr(unsafe.Pointer(p)))
	if r != 0 && syscall.Errno(r) != errFileNotFound {
		return fmt.Errorf("removing the uninstall entry: %w", syscall.Errno(r))
	}
	// RegDeleteTree empties the key; delete the key itself too.
	r, _, _ = procRegDeleteKeyW.Call(hkeyCurrentUser, uintptr(unsafe.Pointer(p)))
	if r != 0 && syscall.Errno(r) != errFileNotFound {
		return fmt.Errorf("removing the uninstall entry: %w", syscall.Errno(r))
	}
	return nil
}

func regCreate(path string) (syscall.Handle, error) {
	p, _ := syscall.UTF16PtrFromString(path)
	var k syscall.Handle
	r, _, _ := procRegCreateKeyExW.Call(hkeyCurrentUser, uintptr(unsafe.Pointer(p)), 0, 0, 0,
		keyAllAccess, 0, uintptr(unsafe.Pointer(&k)), 0)
	if r != 0 {
		return 0, fmt.Errorf("creating HKCU\\%s: %w", path, syscall.Errno(r))
	}
	return k, nil
}

func regSetString(k syscall.Handle, name, val string) error {
	n, _ := syscall.UTF16PtrFromString(name)
	v, _ := syscall.UTF16FromString(val)
	r, _, _ := procRegSetValueExW.Call(uintptr(k), uintptr(unsafe.Pointer(n)), 0, regSZ,
		uintptr(unsafe.Pointer(&v[0])), uintptr(len(v)*2))
	if r != 0 {
		return fmt.Errorf("setting %s: %w", name, syscall.Errno(r))
	}
	return nil
}

func regSetDWORD(k syscall.Handle, name string, val uint32) error {
	n, _ := syscall.UTF16PtrFromString(name)
	r, _, _ := procRegSetValueExW.Call(uintptr(k), uintptr(unsafe.Pointer(n)), 0, regDWORD,
		uintptr(unsafe.Pointer(&val)), 4)
	if r != 0 {
		return fmt.Errorf("setting %s: %w", name, syscall.Errno(r))
	}
	return nil
}

func dirSizeKB(dir string) int64 {
	var total int64
	filepath.Walk(dir, func(_ string, fi os.FileInfo, err error) error {
		if err == nil && !fi.IsDir() {
			total += fi.Size()
		}
		return nil
	})
	return total / 1024
}

// Shortcuts are written by the Windows Script Host COM object via PowerShell,
// which every supported Windows has; Go's standard library has no COM. The
// script prints each link it saved, and every one is checked on disk, so a
// PowerShell that does nothing (e.g. a stub) is reported instead of passing.
func (winSystem) createShortcuts(s settings, l layout, desktop bool) ([]string, error) {
	target := filepath.Join(l.installDir, s.exe)
	script := fmt.Sprintf(`$ErrorActionPreference = 'Stop'
$ws = New-Object -ComObject WScript.Shell
function New-Link($path) {
  $l = $ws.CreateShortcut($path)
  $l.TargetPath = %[1]s
  $l.WorkingDirectory = %[2]s
  $l.IconLocation = %[1]s + ',0'
  $l.Description = %[3]s
  $l.Save()
  Write-Output $path
}
New-Link (Join-Path ([Environment]::GetFolderPath('Programs')) (%[3]s + '.lnk'))
if (%[4]s) { New-Link (Join-Path ([Environment]::GetFolderPath('Desktop')) (%[3]s + '.lnk')) }
`, psQuote(target), psQuote(filepath.Dir(target)), psQuote(s.name), psBool(desktop))
	out, err := powershell(script)
	if err != nil {
		return nil, err
	}
	want := 1
	if desktop {
		want = 2
	}
	var made []string
	for _, line := range strings.Split(out, "\n") {
		if p := strings.TrimSpace(line); strings.HasSuffix(strings.ToLower(p), ".lnk") {
			if fi, err := os.Stat(p); err != nil || fi.IsDir() {
				return made, fmt.Errorf("PowerShell reported %s but it is not on disk", p)
			}
			made = append(made, p)
		}
	}
	if len(made) != want {
		return made, fmt.Errorf("expected %d shortcut(s), PowerShell created %d (output: %q)", want, len(made), strings.TrimSpace(out))
	}
	return made, nil
}

func (winSystem) removeShortcuts(s settings) error {
	script := fmt.Sprintf(`$ErrorActionPreference = 'Stop'
foreach ($f in 'Programs', 'Desktop') {
  $p = Join-Path ([Environment]::GetFolderPath($f)) (%s + '.lnk')
  if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Force }
}
`, psQuote(s.name))
	_, err := powershell(script)
	return err
}

func psQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

func psBool(b bool) string {
	if b {
		return "$true"
	}
	return "$false"
}

func powershell(script string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive",
		"-ExecutionPolicy", "Bypass", "-EncodedCommand", encodePowerShell(script))
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: createNoWindow}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("powershell: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

func (winSystem) run(dir, exe string, args []string, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.Dir = dir
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: createNoWindow}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %v: %s", filepath.Base(exe), strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// deleteAfterExit removes paths once this process (possibly the uninstaller
// inside one of them) has exited, using a detached cmd.exe.
func (winSystem) deleteAfterExit(paths ...string) error {
	if len(paths) == 0 {
		return nil
	}
	var b strings.Builder
	b.WriteString(`ping -n 4 127.0.0.1 >nul`)
	for _, p := range paths {
		if strings.ContainsAny(p, `"%&|<>^`) {
			return errors.New("refusing to schedule deletion of an unusual path: " + p)
		}
		b.WriteString(` & rmdir /s /q "` + p + `"`)
	}
	cmd := exec.Command("cmd.exe")
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CmdLine:       `cmd.exe /d /c "` + b.String() + `"`,
		CreationFlags: createNoWindow | 0x00000008, // DETACHED_PROCESS
	}
	cmd.Dir = os.TempDir()
	return cmd.Start()
}
