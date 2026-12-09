# Molt

Molt is a small self-hosted update server and updater for desktop apps on
Windows and Linux. It gives an app:

- a **signed** "is there a newer build on my channel?" check,
- a resumable, hash-checked payload download,
- an updater (`molt-swap`) that swaps the install and **rolls back** if the
  new build doesn't report healthy,
- optionally, a per-app Windows installer (`molt-setup`) and opt-in failure
  reports.

Molt is built so that the transport is not trusted: every manifest is signed
with Ed25519 and apps bake in the public key(s). A CDN or TLS-terminating
proxy in front of it cannot forge an update.

## Pieces

| Path | What |
|---|---|
| `cmd/molt-server` | The server: a public read-only listener, an admin listener (publish, channels) and a write listener (GitHub webhook, failure reports). File-backed store, no database. |
| `client/` | A separate, **stdlib-only** Go module that apps vendor: `Check`, `Download`, `Apply`, `ReportHealthy`, `LastResult`, `TakeFailureReport`, `Report`. |
| `cmd/molt-swap` | The updater the client launches to swap the install, health-check it and roll back. Published on the server as package `molt-swap`. |
| `cmd/molt-setup` | A per-app Windows installer with the app's settings baked in at build time. See [docs/molt-setup.md](docs/molt-setup.md). |
| `cmd/molt-check` | Verifies a published release the way an app does. |
| `scripts/molt-publish.sh` | Publish helper (curl). |

## How an update works

1. The app calls `Check`. The client fetches
   `GET /v1/manifest/{pkg}/{channel}/{platform}`, verifies the signature
   against its baked-in keys, and checks that package, channel and platform
   match what it asked for, that the manifest hasn't expired (it is re-signed
   hourly and valid for 7 days) and that the build is newer. It never offers a
   downgrade.
2. `Download` fetches the payload (resuming with Range requests) and checks
   size and sha256 before an atomic rename.
3. `Apply` fetches and verifies the current stable `molt-swap`, starts it
   detached, and the app exits.
4. `molt-swap` waits for the app to exit, swaps the install, and relaunches
   the app with `MOLT_HEALTH_FILE` set. The launched process must write `ok`
   to that file (the client's `ReportHealthy`) within 60 s **without exiting
   first**. Otherwise `molt-swap` restores the previous install and relaunches
   it with `MOLT_UPDATE_RESULT=rolled-back`.
   - **Windows zip** installs are per-user and swapped file by file, so an
     Explorer window or console open in the install directory doesn't block
     the update. An interrupted swap is repaired on the next run.
   - **Linux deb** installs use `pkexec apt-get install`; everything else runs
     as the user.
5. Next start, the app reads the outcome with `LastResult`.

## Signed manifests

The envelope is `{"payload":"<base64 of the JSON bytes>","signatures":[{"keyId","sig"}]}`;
signatures cover the raw payload bytes. `keyId` is the hex of the first 8
bytes of sha256(public key). The server signs with every configured key and
clients accept any key they trust, which is how keys are rotated: sign with
both, ship apps that trust both, then drop the old one.

## Server API

Public (read-only):

| Route | Purpose |
|---|---|
| `GET /v1/manifest/{pkg}/{channel}/{platform}` | Signed channel manifest |
| `GET /v1/release/{pkg}/{platform}/{build}` | Signed manifest of one build (used for Linux rollback) |
| `GET /v1/blobs/{sha256}[/{filename}]` | Content-addressed payload |
| `GET /v1/latest/{pkg}/{channel}/{platform}` | 302 to the current payload (a stable download link) |
| `GET /v1/keys` | Public keys (informational; apps must bake keys in) |

Admin (bearer JWT, per-package ACL on `sub`):

| Route | Purpose |
|---|---|
| `POST /v1/releases/{pkg}` | Publish a build (multipart). Builds are immutable. |
| `PUT /v1/channels/{pkg}/{channel}/{platform}` | Point a channel at a build (`{"build":N,"minSupportedBuild":M}`) |
| `GET /v1/packages/{pkg}` | Releases and channel history |
| `POST /v1/import/{source}`, `GET /v1/imports/{source}` | Re-run / list GitHub release imports |
| `GET /v1/reports/{pkg}[/{id}]` | Read failure reports |

Write listener (internet-facing, POST only): `POST /v1/hooks/github/{source}`
(GitHub release webhook) and `POST /v1/reports/{pkg}` (failure reports).

Platforms are `GOOS-GOARCH`, e.g. `windows-amd64`, `linux-amd64`.

## GitHub release import

Optionally, a GitHub release workflow can be the publisher. On a
`release: published` webhook (HMAC-checked, sender in GitHub's hook ranges)
Molt pulls the release and publishes it only if:

- `SHA256SUMS` lists exactly the release assets and every mapped asset matches it and GitHub's digest;
- every mapped asset and `SHA256SUMS` have a Sigstore build attestation from exactly the configured workflow at that tag, all naming the same source commit;
- optionally, every Windows executable carries a valid, timestamped Authenticode signature chaining to a pinned root with a pinned leaf subject.

Tags follow `b<N>0` (beta) and `b<N>1-stable` (stable promotion of the same
commit). Channels only move forward. A periodic sweep catches deliveries
GitHub dropped. See the `ImportConfig` docs in
[internal/server/ghconfig.go](internal/server/ghconfig.go).

## Failure reports

Apps can send update failures and their own crash events to
`POST /v1/reports/{pkg}`. **Nothing is sent by default**: the app decides,
per its own privacy terms, with `TakeFailureReport` + `Report` (ask the user)
or `AutoReports`. The client strips the home directory, user name and IP
addresses before queueing; the server masks IPs again and never stores the
sender's address. A per-machine install id is only sent if the app sets
`SendInstallID`. Reports are kept 30 days.

## Self-hosting

See [docs/SELF_HOSTING.md](docs/SELF_HOSTING.md).

## Building

The server needs Go 1.27; `client/` needs Go 1.22 and nothing outside the
standard library.

```
go build ./cmd/...
go test ./...
```

## License

Copyright (C) 2026 Martin Saul.

Molt is free software: you can redistribute it and/or modify it under the
terms of the GNU Affero General Public License as published by the Free
Software Foundation, either version 3 of the License, or (at your option) any
later version. See [LICENSE](LICENSE).
