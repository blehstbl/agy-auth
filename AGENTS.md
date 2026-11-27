# Agent instructions ? offline Windows fork

This is a local-only Antigravity session switcher. Read README.md, SECURITY.md, docs/terms-review.md, docs/harness.md and docs/adr/0006-offline-windows-switcher.md before credential work. Historical upstream ADRs/plans are retained as history; the offline architecture supersedes online OAuth, quota and rotation behavior.

## Invariants

- No production network client, OAuth login, refresh, quota monitoring, device-ID generation, rotation or updater.
- Official applications own authentication. Shared credential service/account remain gemini / antigravity. Preserve unknown credential JSON fields.
- Capture and restore Desktop only when process enumeration confirms it is stopped. Windows language-server helpers count as Desktop processes. Reject linked paths.
- Before changing live state: preserve current official session, persist encrypted recovery journal, then write selected state. Commit registry last. Failed rollback retains the journal and blocks other commands. Never claim independent identities for shared credentials.
- Use internal/private for atomic writes, Windows ACLs and DPAPI. Never write plaintext session backups or leak tokens to output. Never export secrets.
- Tests use temporary paths and fake credentials. Do not touch real credentials or launch/stop real apps in tests. Inject ProcessOps and CheckCLI. Opt-in keyring round trips use a throwaway service only.
- Never commit sessions, keys, cookies or journals. Only internal/agy/storage.go imports go-keyring. No library output except through App writers.

## Workflow

Nontrivial changes require a plan in docs/exec-plans/active and an ADR for architecture/security changes. Move completed plans to completed. Use go run ./cmd/harness verify --profile fast for routine checks; full for credential changes; ci for all-target packaging. No skip flags. Report real-session validation separately from fake-session tests. Run meaningful recovery and security regression tests.

Retain version parity between package.json, internal/cli/app.go and CHANGELOG.md. npm metadata is private to prevent accidental publication. Preserve upstream MIT attribution.

Only commit when asked. Use Conventional Commits. The user is the only author; never add bot or co-author attribution. Do not change unrelated user work.
