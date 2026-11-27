# agy-auth (offline Windows fork)

A small local session switcher for the official Google Antigravity Desktop app and CLI. Forked from [fikrilal/agy-auth](https://github.com/fikrilal/agy-auth), retaining its credential formats, encrypted token snapshots, registry and backups. Windows is the supported host; other platforms are build targets, not validated desktop environments.

**Read [the terms review](docs/terms-review.md) before using this. Offline operation does not mean Google permits a third-party account switcher.** Automated tests use fake sessions; live account validation is performed by the user.

## Build and run

Requires Go 1.24 or later to build. The resulting executable needs neither Node nor Go.

```powershell
go build -trimpath -ldflags="-s -w" -o bin/agy-auth.exe ./cmd/agy-auth
.\bin\agy-auth.exe help
```

## Initial setup

1. Close all `agy` CLI sessions. Save any work in Desktop before running the switcher; Desktop is closed before capture/switch. The add command reopens it if it was running; switching leaves it closed by default.
2. While account A is authenticated in official Antigravity, run `agy-auth add --alias personal`. This saves the shared credential and a stopped Desktop session.
3. Authenticate account B through official Antigravity, then run `agy-auth add --alias work`. The switcher never opens an OAuth flow or refreshes a token.
4. Run `agy-auth switch personal`, `agy-auth switch work`, or `agy-auth switch -` to toggle to the previous account.

Official logout may revoke the previous session. If that happens, a saved snapshot cannot restore access; authenticate again through the official app. Do not assume that logging in once will work forever. The first real setup must verify both accounts remain valid. If Google requires sign-in after a switch, use official authentication and capture that session again.

The authoritative credential and Desktop account metadata must identify the same account during capture. If they disagree, the tool stops instead of guessing. Credential Manager takes precedence; stale fallback mirrors from an earlier official login are ignored, then synchronized during switching. Standalone Desktop capture can use its fallback token even without a CLI token file, but requires a credential whose account identity matches Desktop metadata. Encrypted cookies alone are not sufficient identity evidence.

```text
agy-auth add --alias personal
agy-auth list
agy-auth list --json
agy-auth switch personal
agy-auth switch personal --relaunch
agy-auth switch -
agy-auth remove work
agy-auth status
agy-auth recover
```

After switching, open the normal Antigravity app from your taskbar, Start menu or desktop shortcut. It reads the selected account from the same default profile. Use `switch personal --relaunch` to launch it automatically instead. A shortcut configured with a custom profile must match the switcher's profile configuration.

`switch` with no selector prints a short numbered picker. Selectors accept a row number, alias, email or account ID. `remove` deletes the saved account, leaving the official live session and historical backups intact. Encrypted session backups retain the last five successful switches; encrypted active-token and metadata backups keep upstream retention. No plaintext credential export is provided.

## Shared credentials and targets

In normal coupled mode, default `--target all` switches the Desktop profile and CLI settings/installation ID together. `--target cli` skips Desktop profile restoration; `--target desktop` skips CLI installation-ID restoration. Both always update the shared OS credential, both configured token fallback files, and CLI account-specific GCP settings. They do not provide independent concurrent account identities. Use `all` for the two-account workflow. A later Desktop capture refuses a mismatched Desktop identity after a CLI-only switch.

No device or installation identifiers are invented. Existing official installation IDs and `.updaterId` are captured and restored. No quota monitoring, automatic account rotation, background polling, network OAuth, token refresh, telemetry, automatic updates, or API requests remain in the switcher. The official apps still communicate normally.

## Storage, backup and recovery

The default store is `%APPDATA%\agy-auth`. It contains encrypted account credentials and `.session` bundles, a DPAPI-protected AES key, a registry with account labels, and encrypted backups. Desktop bundles contain Network/root cookies, Local State, Preferences, app storage, user scope, Local Storage, Session Storage and the official updater ID. Conversation databases, caches and browser partitions are not account-isolated by this tool.

Before switching, current official credentials and Desktop state are saved. An encrypted `recovery.enc` journal records the exact original live stores before writes. Failed switches attempt rollback. Interrupted or incomplete switches block normal commands until `agy-auth recover` restores the original state. Recovery never treats unreadable Credential Manager entries as absent. A process lock prevents concurrent switcher instances; it cannot prevent another application from signing in while a switch is underway.

Back up the whole store using a secure Windows backup. DPAPI keys require the same Windows user/profile to decrypt; copying `encryption.key` to another machine/user is not a portable recovery strategy. Existing upstream plaintext AES keys are wrapped with DPAPI on first use. Existing upstream Desktop folders are not automatically imported: capture again with this version.

`AGY_AUTH_HOME` overrides the switcher store. Upstream path overrides remain available for isolated tests (`AGY_AUTH_STORAGE=file`, `AGY_AUTH_AGY_TOKEN_FILE`, `AGY_AUTH_DESKTOP_TOKEN_FILE`, `AGY_DESKTOP_HOME`, `AGY_DESKTOP_DATA_DIR`, `AGY_DESKTOP_BIN`). Keep the same configuration when recovering.

## Verification

```powershell
go run ./cmd/harness verify --profile fast
go run ./cmd/harness verify --profile full
go run ./cmd/harness verify --profile ci
```

Tests use fake sessions and temporary directories, including A/B/A, preservation of refreshed tokens, rollback, interrupted recovery, encryption, Windows ACLs/DPAPI, locks and mismatched accounts. Actual Google session validity, official refresh after expiry, and logout revocation cannot be established by these offline tests. See [security](SECURITY.md), [architecture decision](docs/adr/0006-offline-windows-switcher.md) and [terms review](docs/terms-review.md). Historical upstream documentation and plans describe the original tool and are superseded where they conflict with this README.

For a slow switch, run `agy-auth switch personal --timings` to print local stage durations. Timing output contains stage names and elapsed time, not credentials. Windows permissions are rechecked each time, but an already-correct protected ACL is not reapplied to descendants. Unchanged file contents are retained without a temp-file replacement while their permissions are still verified.

On Windows, background helpers are stopped directly once no visible Antigravity window remains. Visible app windows retain graceful closure. The switcher verifies process exit before copying authentication files.

## Separate Desktop and CLI accounts

`agy-auth cli-account pro` stages the saved Pro credential in the official CLI file store and enables separate mode. Stop existing CLI sessions before changing that binding. Run `scripts/enable-file-cli.ps1` from Windows PowerShell to route `agy` through the official executable with `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1` scoped to that invocation. Restart PowerShell after installing the function. HOME, existing CLI conversations and settings remain in their usual location.

Then `agy-auth switch ultra5x` changes Desktop only. Use `agy-auth switch ultra5x --with-cli` to switch both, or `agy-auth switch pro --target cli` to change only CLI. In separate mode, Desktop capture, writes and rollback exclude CLI credentials, settings and installation ID, so the separately authenticated CLI can remain running. Desktop keeps the shared Windows credential and its own fallback token; CLI uses its own file. `cli-account <alias>` explicitly changes the CLI binding. Combined switches require the CLI to be closed. CLI-only switches preserve the Desktop session. Current official CLI refresh results are saved before changing the CLI account.

Applications that launch agy.exe directly do not use the PowerShell function; configure the same environment option in those applications. This is an internal option verified in the installed official CLI, not a documented stable public interface. Verify the account header after starting a new CLI. The official app still owns authentication and refresh. Separate consumer accounts running concurrently are not established as permitted by Google's terms; see the terms review.
