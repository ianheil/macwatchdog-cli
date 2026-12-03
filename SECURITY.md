# Security

## Reporting a vulnerability

Report privately through GitHub:
https://github.com/ianheil/macwatchdog-cli/security/advisories/new
(the "Report a vulnerability" button on the Security tab). I aim to reply
within a few days. Please include enough detail to reproduce; a proof of
concept is welcome. There is no bounty program, but reports are credited in
the changelog unless you prefer otherwise.

Please do not open public issues for exploitable bugs before a fix ships.

## Threat model

macWatchdog is a configuration auditor. This is what it does with privilege
and what it trusts.

**The CLI (this repository)**

- Makes no network requests. Every check reads local system state.
- Never prompts for a password. Some checks need root for complete
  results. Without it, MDM, sudoers and SSH authorized_keys report
  `UNKNOWN`, but configuration profiles, remote login and remote Apple
  Events can report a clean result they could not fully verify. Run with `sudo`
  for a complete audit. The MDM and configuration-profile checks first try
  `sudo -n`, which only succeeds if sudo is already authorized without a
  prompt.
- When run as root, it resolves tools from system directories only
  (`PATH` is reset). The data directory path comes from the user database,
  never from `MACWATCHDOG_DATA_DIR` or `$HOME`; `SUDO_UID`, or failing that
  the owner of `$HOME`, only selects which user that is. The app's elevated
  check does not touch the data directory.
- Commands run under `sudo` that write data hand the data directory back
  to the invoking user afterwards. That repair opens each component below
  the home directory with `O_NOFOLLOW`, walks by file descriptor, and
  skips symlinks and hard-linked files, so nothing planted in the directory
  can redirect the chown elsewhere.
- Known gap: files written into the data directory during a `sudo` run
  (scan history, timeline, snapshots, quarantine backups) are opened by
  path and are not yet hardened against symlinks planted there by a
  process running as the same user. Avoid running data-writing commands
  under `sudo` on a machine you suspect is compromised.
- Parses attacker-influenceable files (launchd plists, JSON configs, shell
  profiles) with standard-library parsers only, and never executes or
  evaluates their contents.
- The AI Agents checks report credentials by name and location only. For
  each MCP server the output shows its name, executable, package name (for
  npx/uvx-style runners) and URL scheme and host; env and header values,
  arguments, and URL paths and queries are never printed. Detecting a
  credential in those fields is pattern-based and can miss one. Checks
  that list configuration lines (cron, sudoers, authorized_keys) show
  those lines as they are on disk.

**The Mac app (binary distribution)**

The points below describe signed, notarized builds. Current downloads are
pre-notarization builds: they are not Developer ID signed, so the hardened
runtime does not apply and the elevated scan is disabled.

- Ships with the hardened runtime and library validation, with no
  entitlements beyond disabling the sandbox (the tool's purpose is reading
  system state the sandbox forbids). No `disable-library-validation`, no
  dyld environment variables, no unsigned executable memory.
- Installs no privileged helper, no launch daemon, and nothing persistent.
  Root is obtained only through the standard macOS administrator dialog,
  one scan at a time, and dropped when the scan ends.
- The elevated scan never executes anything user-writable as root. A
  drag-installed app bundle is owned by the user, so the root shell first
  copies the entire bundle into a fresh root-owned directory, verifies the
  copy's complete code signature (including the resource seal covering
  the embedded Python engine) pinned to the developer Team ID, and only
  then executes the copied engine. If the bundle was tampered with before
  or during the copy, verification fails and nothing runs. Builds without a
  Team ID signature (pre-notarization releases) have nothing to pin, so
  the elevated scan is disabled there entirely rather than run unverified
  code as root.
- Updates are delivered by Sparkle 2 over HTTPS with EdDSA-signed
  appcasts; a substituted feed cannot deliver an installable update
  without the signing key.
- The app's network requests are update checks and downloads, and
  license activation and validation for Pro, documented at
  https://macwatchdog.com/privacy/.

## Out of scope

- The score is a configuration audit, not a malware verdict; "my score was
  100 but the machine was compromised" is a documented limitation, not a
  vulnerability.
- Attacks requiring root, kernel, or physical access to begin with.
- Vulnerabilities in third-party tools the checks invoke read-only
  (`lsof`, `codesign`, `profiles`, ...).

## Supported versions

The latest release. Fixes are not backported.
