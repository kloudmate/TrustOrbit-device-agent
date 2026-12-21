# Guide for coding agents

This repository holds the TrustOrbit device agent: a Go program for macOS and Windows that reads the security settings of a device and reports them to its region. It is public and under the Apache License 2.0. Read `README.md` first.

The design of the agent is the W17 design of the TrustOrbit product repository, with the decisions it names. Read it, and the build issue of your task, before you change behavior. Where the two disagree with this file, stop and ask.

## Rules of the agent

Each rule holds in every change. A test proves each one.

- **Read only.** The agent reads settings. It never changes a setting, a file or a process on the device.
- **The published list.** A report holds only the fields of `schema/report-v2.json`. That file has the same bytes as the server copy in the product repository. A new field needs a new schema version, the server change, and a line in `docs/published-list.md`, in the same change.
- **Nothing private.** No file content, browsing history, keystrokes or screen content. No serial number, user name or host name in a report.
- **No command channel.** The agent never runs a command, a script or a file that the server sends. The answer to a report carries only data: the report interval, the latest version and the failing checks.
- **No self-update.** A new version comes through the installer. The agent only shows "Update available".
- **Nothing before sign-in.** The service sends nothing until a person signs the device in.
- **The person at the console.** Only the person at the console signs in a device. On Windows that needs both the console account and the console session. A Remote Desktop session is refused. A move to another person needs that person's confirmation.
- **Sign-out through the region.** A token ends by a move, a revoke from the server, the end of the person, or a sign-out of the person who signed the device in. The service deletes the token only after the region has recorded the sign-out. The quit of the menu closes the menu only: the service keeps reading and reporting.
- **The report interval** comes from the answer to a report, and the agent keeps it between 1 and 24 hours.
- **A value it cannot read** is sent as null. The agent never guesses a value.

## Security rules

- **The token stays in the service.** It lives in the System keychain on macOS, with a root-owned 0600 file as the fallback, and in DPAPI as LocalSystem on Windows. No request on the local channel returns the token or the private key.
- **Both ends check each other.** The service checks the user, the console session, the path and the code signature of the peer. The user part checks that the other end runs as root or SYSTEM. Never add a flag, a build tag or an environment variable that turns a check off.
- **The signer rule is never empty.** A test build names its own test identity: ad-hoc signing with the hardened runtime on macOS (`codesign -s - -o runtime`), unsigned or a self-signed test certificate on Windows. Release builds use the Apple Developer ID and the Windows signing certificate.
- **The hardened runtime** is on for each macOS binary.
- **Logs** go to the unified log on macOS and the event log on Windows. A log line holds no token, no code, no email, no full path and no value of the published list. It holds states, counts, causes and HTTP status codes.
- **No telemetry.** The agent calls only the API host of its region.
- **This repository is public.** Never commit a key, a secret, a certificate, a customer name, an internal note or a link to a private repository. Signing keys live outside it.

## Engineering rules

- Go at the version that `toolchain` in `go.mod` pins.
- `staticcheck` at the version that `.github/workflows/ci.yml` pins.
- Libraries: the standard library, `golang.org/x/sys`, `fyne.io/systray`, cgo with `Security.framework` and `libproc` on macOS, and `github.com/go-ole/go-ole` for WMI on Windows. No other library without the lead's approval in the PR.
- Code for one system goes in files named `_darwin.go` or `_windows.go`. Shared code has no build tag.
- Name things after the domain: device, person, device token, report, published list, service, user part, region.
- Use structs for inputs and outputs, not long lists of arguments.
- Do not catch an error and ignore it. Handle it, or return it.
- Bound every read from the network and from the local channel.
- Unit tests run over recorded system answers, never over the settings of the machine that runs them. A run on a real device is a manual step of the build issue, written in the PR.

## Tests

Before a PR opens, run on the final commit, on macOS and on Windows:

```sh
go vet ./...
staticcheck ./...
go test ./...
```

If only one system is at hand, run there and say in the PR which system did not run. List each command and its result in the PR body.

## Comments

- Write a comment only for an invariant, a trade-off or a constraint that the code cannot show.
- Do not describe what the next line does.
- No banners, no dividers, no commented-out code, and no `TODO` without its reason.

## Git

- Work on a branch and open a PR into `develop`. Never push to `develop` directly, and never force-push.
- One commit for one logical change. Commit messages use the imperative mood and say what changed.
- Never add AI attribution: no `Co-Authored-By` lines, no "Generated with" lines, no tool names in commits, PRs or code.
