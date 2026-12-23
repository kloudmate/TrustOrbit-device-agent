# TrustOrbit device agent

The device agent reports the security settings of a device, a laptop or desktop computer, to TrustOrbit, so a company can show auditors that its devices are encrypted, locked and up to date. It runs on macOS and Windows. It only reads, and it sends only the fields on a published list.

The agent is under development. No release exists yet.

## What it reads

- Disk encryption: FileVault on macOS, BitLocker on Windows.
- Screen lock: whether a password is asked when the screen wakes, and the idle time before the lock.
- Automatic system updates.
- Antivirus. On macOS, XProtect counts when it is present and on, and so does any security product with an active Endpoint Security extension. Else the agent reads only whether an antivirus app is installed.
- Password policy (minimum length): the minimum password length that the system enforces for local sign-in, from the local policy and from a policy of a device management (MDM) profile. Only the number is sent. No policy is 0.
- The name, version, build and architecture of the system, and the agent's own version.

`docs/published-list.md` will list each field, its type and how the agent reads it on each system. TrustOrbit refuses a report with a field that is not on that list.

## What it never does

- It reads no file, no browsing history, no keystrokes and no screen content. It sends no serial number, no user name and no host name.
- It runs no command and no file that the server sends.
- It does not update itself. A new version comes through its installer.
- It sends nothing before a person signs it in.
- It sends no telemetry. It calls only the API host of its region.

## How it works

The agent has two parts:

- **The service** runs as a LaunchDaemon on macOS and as a LocalSystem service on Windows. It reads the settings and sends a report at the interval that the organization sets, from 1 to 24 hours.
- **The user part** runs in the session of the person at the device. It shows a menu icon and the sign-in page.

A person signs in inside the agent, with single sign-on or an email code. The user part hands the device token to the service over a local channel: a Unix socket on macOS, a named pipe on Windows. Each end checks the other before it trusts it. The service keeps the token in the System keychain on macOS and with DPAPI on Windows.

Only the person at the console can sign in a device. On Windows, a Remote Desktop session cannot sign one in. Its token ends when the device moves to another person, when an Owner or Admin revokes it, when the person leaves the organization, or when the person signs out. It also ends when TrustOrbit no longer knows the device or its organization: the menu then shows Sign in.

## The menu

The menu is short, top to bottom:

- **The problem line** shows only when something needs the person. It is a status, not an item to click: the items below it fix it. It names the first that applies, in this order: "Agent stopped" when the service does not answer, "Sign-in blocked", "Fix clock", "Offline", "Paused", and "1 check failing" or "2 checks failing". The failing checks come from the last answer of TrustOrbit, and "Your devices" shows each one with its reason. A device that needs a sign-in has no line, as the Sign in item says it. A menu in a session that is not at the console, such as a Remote Desktop session, is refused by the service and shows no line. A wait that TrustOrbit asked for shows no line either: the person cannot change it.
- **Check now** shows while the device is signed in. The service reads the device and sends a report at once, even when no value changed, so a fix shows without waiting for the hourly read. On macOS the menu reads the screen lock of the session at the click and sends it along. Only the person who signed the device in can ask for it. Check now is always clickable. The service sends at most one report a minute, none during a wait that TrustOrbit asked for, and none after 10 reports in the last hour, as TrustOrbit takes at most 12 reports of a device in an hour. After a click it reads "Checking…" for a few seconds. A click that sends no report still reads the status again.
- **My devices** opens "Your devices" in TrustOrbit, in every state. The link names no organization: TrustOrbit opens the devices in the organization of the person signed in to the browser.
- **Update available** shows only when a newer version exists, and opens its download on "Your devices".
- **Sign in** or **Sign out**. "Sign out" asks to confirm, and the service deletes the device token only after TrustOrbit has recorded the sign-out, which the Owners and Admins then see.
- **Quit** closes the menu until the next login. The service keeps reading and reporting.

While one account of the device is signed in, another account at the console sees only My devices, Sign in and Quit. Its menu says nothing about the sign-in of the first account: no checks, no update, no organization and no device name. The only problem lines it can show are "Agent stopped" and "Sign-in blocked". The sign-in page does not open by itself there. Sign in starts a move: TrustOrbit asks to confirm it when the device reports for another person, and the first sign-in holds until the move is confirmed. After the move, the first account sees this shorter menu.

The icon is a ring. It shows a "!" inside the ring whenever the problem line shows, and while the device needs a sign-in. It shows no "!" only because another account is signed in. On macOS both icons take the color of the menu bar. On Windows they are black on a light taskbar and white on a dark one.

When a check starts failing, the agent shows one notification that names only the check. After a Check now, a sign-in or a sign-out, the menu reads the status again within seconds.

## Supported systems

- macOS 13 or later, on Apple silicon and Intel.
- Windows 10 22H2 and Windows 11, on x64 and ARM64.

The installer refuses an older system.

## Install

A person downloads the installer from "Your devices" in TrustOrbit, once an Owner or Admin has turned on the device agent. Uninstalling needs administrator rights on the device. On Windows an uninstall or an upgrade cannot close the menu of another signed-in account at once. That menu closes by itself within about two minutes, and after an upgrade it opens again at the next login.

## Build from source

The agent is written in Go. The `toolchain` line in `go.mod` pins the Go version.

```sh
go vet ./...
staticcheck ./...
go test ./...
go build ./cmd/agentd ./cmd/agent
```

Use `staticcheck` at the version that `.github/workflows/ci.yml` pins:

```sh
go install honnef.co/go/tools/cmd/staticcheck@v0.8.2
```

The macOS installer is built on a Mac with `packaging/macos/build-pkg.sh`, which takes `VERSION`, `API_ORIGIN` and `APP_ORIGIN` from the environment. `packaging/macos/uninstall.sh`, run with `sudo`, removes the agent.

The Windows installers are built on Windows with `packaging/windows/build-msi.ps1`, which takes the same three inputs.

A version is three numbers of 1 to 4 digits each, such as `0.1.0`: it matches `^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}$`, the only rule the region accepts. On Windows the major and minor numbers are also at most 255, a limit of Windows Installer. A release tag is `v` and that version, such as `v0.1.0`. Both build scripts refuse any other version before they build anything.

Test builds are not signed with a release identity: on macOS they are signed ad hoc with the hardened runtime. Release installers are signed: with an Apple Developer ID and notarized on macOS, and with a code signing certificate on Windows.

## Report a security fault

See [SECURITY.md](SECURITY.md).

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
