# Self-hosting Molt

Molt is one static binary (`molt-server`) with a file-backed store. A small
VM or container host is enough. You need:

- a public hostname for clients (e.g. `updates.example.com`) behind a reverse
  proxy that terminates TLS;
- a JWT issuer for publishers: anything that signs **RS256** tokens and
  publishes a **JWKS** (Keycloak, Authentik, Dex, Auth0, ...). Molt checks
  `iss`, `aud`, `exp`/`nbf` and authorizes on `sub`.

TLS is not Molt's trust root: manifests are signed with Ed25519 and apps
check them against keys baked into the app. A CDN in front is fine.

## 1. Listeners

| Default | Listener | Expose |
|---|---|---|
| `:8080` | public, read-only: manifests, blobs, `latest` links | to the internet, GET/HEAD only |
| `:8081` | admin: publish, channels, imports, reports | **never** to the internet |
| `:8082` | writes: GitHub webhook, failure reports | to the internet, POST on `/v1/hooks/github/*` and `/v1/reports/*` only |

[examples/docker-compose.yml](examples/docker-compose.yml) binds all three to
loopback and [examples/Caddyfile](examples/Caddyfile) routes them. Any proxy
works (nginx, Traefik, HAProxy) as long as it applies the same path and
method filtering and keeps 8081 private.

## 2. Signing key

```
docker compose run --rm molt keygen -out /data/seed   # or: go run ./cmd/molt-server keygen -out seed
```

`keygen` writes the base64 Ed25519 seed to the file (0600) and prints the
public key and its key id. Put the seed in `MOLT_SIGNING_KEYS` (and keep a
backup somewhere safe, then delete the file); bake the **public** key into
your app and your `molt-setup` builds.

**Rotation:** set `MOLT_SIGNING_KEYS=<old>,<new>` so manifests carry both
signatures, ship app builds that trust both keys, wait until installs have
them, then drop the old seed.

## 3. Configuration

All configuration is environment variables.

| Variable | Default | Meaning |
|---|---|---|
| `MOLT_PUBLIC_BASE_URL` | required | Public URL clients use; blob links in manifests point here |
| `MOLT_SIGNING_KEYS` | required | Comma-separated base64 Ed25519 seeds |
| `MOLT_JWT_JWKS_URL` | required | JWKS of the publisher token issuer |
| `MOLT_JWT_ISSUER` | required | Expected `iss` |
| `MOLT_JWT_AUDIENCE` | `molt` | Expected `aud` |
| `MOLT_ACL` | | `pkg=sub1,sub2;pkg2=sub3`: who may publish to (and read reports of) each package |
| `MOLT_ADMINS` | | Comma-separated `sub`s allowed on every package, including new ones |
| `MOLT_TRUSTED_PROXIES` | none | CIDRs/addresses of your reverse proxy as Molt sees it. Only these may set the client IP header |
| `MOLT_CLIENT_IP_HEADER` | `X-Real-Ip` | Header carrying the client IP; for `X-Forwarded-For` the last entry is used |
| `MOLT_DATA_DIR` | `/data` | Store: blobs, releases, channels, imports, reports, logs |
| `MOLT_MAX_UPLOAD_MB` | `1024` | Largest payload you can publish |
| `MOLT_LOG_KEEP_DAYS` | `30` | Retention of the daily log files in `<data>/logs` |
| `MOLT_PUBLIC_ADDR`, `MOLT_ADMIN_ADDR`, `MOLT_HOOK_ADDR` | `:8080`, `:8081`, `:8082` | Listen addresses |
| `MOLT_IMPORT_CONFIG` | | Path of the GitHub import config (optional, below) |

The client IP is used for the webhook sender check and the failure-report
rate limits; it is never stored. Without `MOLT_TRUSTED_PROXIES` Molt uses the
TCP peer, which behind a proxy is the proxy itself.

## 4. Publish

Get a token from your issuer with the right `aud` and a `sub` listed in
`MOLT_ACL` for the package, write it as a header line to a file, then:

```
echo "Authorization: Bearer $TOKEN" > auth.hdr
MOLT_ADMIN_URL=https://updates-admin.example.internal MOLT_AUTH=auth.hdr \
  scripts/molt-publish.sh myapp windows-amd64 1.2.0 42 zip myapp-1.2.0.zip beta
```

Arguments: `<pkg> <platform> <version> <build> <kind> <file> [channel]
[minSupportedBuild] [notes]`. `build` is an integer and the only ordering
key; builds are immutable (identical re-publish is a no-op, different bytes
are refused). `kind` is `zip` (per-user Windows/Linux install directory),
`deb`, `exe` or `bin`. Promote by pointing another channel at the same build:

```
curl -H @auth.hdr -X PUT -d '{"build":42,"minSupportedBuild":0}' \
  https://updates-admin.example.internal/v1/channels/myapp/stable/windows-amd64
```

A revert is a PUT of the older build, but clients never downgrade, so ship
fixes as a higher build.

**The updater itself** is package `molt-swap`: build `cmd/molt-swap` for each
platform and publish it on `stable` (kind `exe` on Windows, `bin` on Linux).
`Apply` always uses the current stable `molt-swap`, so test a new one on
another channel first.

Check a release the way an app would:

```
go run ./cmd/molt-check -base https://updates.example.com -pkg myapp \
  -channel beta -platform windows-amd64 -key <public key>
```

## 5. In the app

Vendor `client/` (stdlib only) and:

```go
c := &client.Client{
	BaseURL: "https://updates.example.com",
	Package: "myapp", Channel: "stable",
	Version: version, Build: build,
	Keys:    []ed25519.PublicKey{pub},
}
client.ReportHealthy() // once the app is really up (no-op unless launched by molt-swap)
u, err := c.Check(ctx) // nil, nil = up to date; ErrCouldNotCheck = stay quiet
if u != nil {
	opts := client.ApplyOptions{InstallDir: installDir, Exe: "myapp.exe"}
	cache, err := c.CacheDir(opts)
	path, err := c.Download(ctx, u.Payload, cache)
	// when the user agrees and nothing is in progress:
	err = c.Apply(ctx, u, path, opts)
	// on success the app exits; molt-swap swaps, relaunches, health-checks
}
```

Rules that matter:

- The process `molt-swap` launches (with `MOLT_HEALTH_FILE` set) must itself
  call `ReportHealthy` before it exits. Relaunching through a launcher or
  handing off to an already-running instance makes every update roll back.
- Windows zip installs are replaced wholesale; keep user data outside the
  install directory.
- Failure reports are off unless the app opts in (`TakeFailureReport` +
  `Report`, or `AutoReports`); `SendInstallID` is a separate opt-in.

For a Windows installer, see [molt-setup.md](molt-setup.md).

## 6. GitHub release import (optional)

Lets a GitHub Actions release workflow publish, with Molt independently
verifying Sigstore build attestations (and optionally Authenticode) before
anything goes live. Configure sources in a JSON file (format: the
`ImportConfig` comment in `internal/server/ghconfig.go`), mount it read-only,
set `MOLT_IMPORT_CONFIG`, and put each source's webhook secret in the env
variable its `secretEnv` names. Create the GitHub webhook with payload URL
`https://updates.example.com/v1/hooks/github/<source>`, content type JSON,
event "Releases". The workflow must attest every mapped asset and a
`SHA256SUMS` asset (`actions/attest-build-provenance`), and tag releases
`b<N>0` (beta) / `b<N>1-stable` (stable promotion of the same commit).

Re-run an import: `POST /v1/import/<source>` with `{"tag":"b1230"}` on the
admin listener. Outcomes: `GET /v1/imports/<source>`.

## 7. Operating it

- **Backups:** the data directory is the whole state. Blobs are
  content-addressed and never deleted.
- **Logs:** JSON on stdout plus daily files in `<data>/logs`.
- **Health:** `molt-server healthcheck` (used by the example compose) and
  `GET /healthz` on every listener.
- **Failure reports:** `GET /v1/reports/<pkg>?since=2026-01-01&outcome=rolled-back`
  on the admin listener (ACL applies); kept 30 days.
