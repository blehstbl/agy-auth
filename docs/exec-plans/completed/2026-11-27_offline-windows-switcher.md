# Offline Windows account switcher

Status: completed. Date: 2026-11-27.

## Objective
Retain local capture and switching for official Antigravity sessions, remove network authentication, quota, rotation and updates, and secure Windows storage.

## Scope and paths
Simplify internal/cli; retain agy, registry and backup parsers; add encrypted Desktop bundles and durable recovery. Add Windows ACL and DPAPI support. No live account mutation during development.

## Risks
Shared Credential Manager entry couples CLI and Desktop. Official logout may revoke saved refresh tokens. Desktop storage is private and version-dependent. Live CLI processes must exit before switching. Do not regenerate installation or updater identifiers.

## Acceptance criteria
- No production network clients or OAuth implementation.
- Encrypted Desktop sessions and rollback journal; current-user Windows protection.
- Capture only stopped Desktop state; reject mismatched identities.
- Save outgoing refreshed credentials; restore exact pre-switch stores on failure.
- Isolated A/B/A, failure/recovery, encryption and path safety tests.

## Verification plan
Run harness fast/full/ci, security-specific tests and standalone Windows build. Use fake credentials and temporary paths exclusively. Real two-account expiry verification remains a user setup step.

## Rollback
No automatic legacy Desktop migration. Preserve upstream history and existing token vault compatibility. Journal retains exact original state until successful completion or recovery.

## Completion

Implemented offline command surface, encrypted Desktop bundles, current-user Windows protection, exact recovery journal, stopped-process capture and identifier preservation. Removed online OAuth/refresh, quota, rotation and updates plus terminal/PTY dependencies. Fork: https://github.com/blehstbl/agy-auth.

Validation: fast and full profiles passed during development. The final source passed the ci profile locally on Windows, including go vet/build, contracts/lints/secrets/docs, short tests, fresh shuffled race tests, six-target cross-compilation, Node shim and npm pack. Standalone Windows x64 version/help smoke test passed. No production net/http, OAuth or usage package appears in the executable dependency graph. Windows ACL/DPAPI, A/B/A, official-refresh preservation, Desktop-only and CLI-only capture, retention of Desktop state during CLI operations, mismatch/path rejection, rollback, interrupted recovery and failed recovery retry all use isolated fake data.

Residual limits: no live account capture/switch, logout-revocation test, server refresh-after-expiry test or authenticated Google request was performed. Actual official-app compatibility still requires first-use validation with the user. The terms review identifies material compliance risk; offline operation is not a permission exception. No accounts, subscriptions or official authentication stores were changed.
