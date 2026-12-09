# molt-setup: a Windows installer that always installs the latest release

`molt-setup` is a small per-user installer for a Windows app that ships zip
releases through Molt. You build it once per app, with the app's settings
baked in, and sign it. Because it downloads the newest release of its channel
every time it runs, the signed binary only needs rebuilding when the settings
change (for example a new trusted signing key).

## What it does

1. Fetches the channel manifest, verifies its Ed25519 signature against the
   baked-in trusted keys, and downloads the zip (resuming dropped transfers),
   checking its size and SHA-256.
2. Installs it under `%LOCALAPPDATA%\Programs\<Display name>` with no admin
   rights. A single top-level folder in the zip is stripped, exactly as when
   `molt-swap` applies an update, so updates keep the same layout.
   - An existing install is replaced file by file (repair / upgrade). If the
     app is running and holds files open, setup fails with "close it and try
     again" and the previous install is left intact.
3. Runs the post-install command (e.g. `myapp.exe -register`). If it fails,
   the previous files are restored.
4. Launches the app with `MOLT_HEALTH_FILE` set and waits for it to report
   healthy, like an update. If it does not, an upgrade is rolled back.
5. Saves a copy of itself as the uninstaller, adds an "Apps & features"
   entry under `HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\<appID>`
   plus Start menu and desktop shortcuts (skip the desktop one with
   `/nodesktop`).

Uninstalling runs the pre-uninstall command (e.g. `-unregister`), removes the
install dir, shortcuts and uninstall entry, and deletes
`%LOCALAPPDATA%\molt\<appID>` (logs, downloads, the uninstaller itself).

The log is `%LOCALAPPDATA%\molt\<appID>\molt-setup.log`.

## Command line

| Option | Meaning |
|---|---|
| `/S` | Silent: no dialogs, and the app is not launched. |
| `/uninstall` | Remove the app. With `/S`, silently. |
| `/channel NAME` | Install from another channel (e.g. `beta` for testers). |
| `/nodesktop` | Do not create the desktop shortcut (it is created by default, also with `/S`). |

Options are case-insensitive and may start with `/`, `-` or `--`.

Exit codes: `0` success, `1` install/uninstall failed, `2` bad options or a
binary built without its settings.

## Building it for your app

Settings are Go variables in package `main`, set with `-ldflags -X`:

| Variable | Required | Example | Meaning |
|---|---|---|---|
| `main.appID` | yes | `myapp` | Molt package; also the uninstall key name |
| `main.displayName` | yes | `My App` | Install folder, shortcut, Apps & features name |
| `main.publisher` | | `Example Ltd` | Apps & features publisher |
| `main.channel` | | `stable` | Default channel (default `stable`) |
| `main.baseURL` | yes | `https://updates.example.com` | Public Molt URL |
| `main.trustedKeys` | yes | `base64key1,base64key2` | Trusted Ed25519 public keys |
| `main.exe` | yes | `myapp.exe` | Program to launch and shortcut, relative to the install dir. Use the same program your app passes to `client.Apply` as `Exe`. |
| `main.hookExe` | | `bin\myapp.exe` | Program run with the post-install / pre-uninstall args (default: `exe`) |
| `main.postInstall` | | `-register` | Args for `hookExe` after installing (space-separated) |
| `main.preUninstall` | | `-unregister` | Args for `hookExe` before uninstalling |
| `main.healthTimeout` | | `60s` | How long the launched app has to report healthy |
| `main.version` | | `1.0.0` | Setup version, written to the log |

Icon and version info: generate a Windows resource object (`.syso`) for
`cmd/molt-setup` with any tool you like (for example `go-winres` or `rsrc`)
and place it in `cmd/molt-setup/` before building, named
`rsrc_windows_amd64.syso`. Go links it automatically. It is ignored by git.

Example (bash):

```sh
GOOS=windows GOARCH=amd64 go build -trimpath -o MyApp-Setup.exe \
  -ldflags "-H=windowsgui -s -w \
    -X main.appID=myapp \
    -X 'main.displayName=My App' \
    -X 'main.publisher=Example Ltd' \
    -X main.baseURL=https://updates.example.com \
    -X main.trustedKeys=$TRUSTED_KEYS \
    -X main.exe=myapp.exe \
    -X 'main.hookExe=bin\myapp.exe' \
    -X main.postInstall=-register \
    -X main.preUninstall=-unregister \
    -X main.version=1.0.0" \
  ./cmd/molt-setup
```

`-H=windowsgui` keeps a console window from flashing up. Sign the result
(Authenticode) before publishing it.

## Publishing the installer

Publish it as its own Molt package (e.g. `myapp-setup`), platform
`windows-amd64`, kind `exe`, on `stable`. The stable download link for a web
page is then:

```
https://updates.example.com/v1/latest/myapp-setup/stable/windows-amd64
```

which redirects to the current blob, served with the file name you published.

## Key rotation

The setup binary embeds the trusted keys. When rotating the Molt signing key,
build and sign a new setup that trusts both keys during the overlap, as you do
for the app itself.
