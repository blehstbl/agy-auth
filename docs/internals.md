# Offline switcher internals

See [ADR 0006](adr/0006-offline-windows-switcher.md) and [security](../SECURITY.md). This supersedes the original online implementation.

- internal/agy retains raw token parsing, shared keyring/file storage, settings handling and AES-GCM vault. Keyring reads prefer the OS entry. Mutations are synchronous so a timed-out goroutine cannot overwrite a completed rollback. Windows keys are DPAPI-wrapped; legacy portable keys upgrade on read.
- internal/private handles atomic user-private writes, path-link rejection, Windows protected DACLs, DPAPI, and process locks. On Unix it uses private POSIX modes and advisory locks.
- internal/registry retains stable account IDs, aliases, token snapshots and metadata backups. Secrets are not embedded in the registry. Older Desktop profile directories are not imported.
- internal/desktop contains process lifecycle/discovery plus the explicit session whitelist. New capture uses versioned bundles, and callers encrypt them before disk writes. Cookies are captured under Network and legacy root locations, together with Local State, local/session storage and the official app metadata. No conversation databases or arbitrary profile directories are replaced.
- internal/cli has a small command dispatcher and session transaction coordinator. It saves current official credentials before switching, validates Desktop email against authoritative credentials, stores an encrypted exact rollback journal, applies selected state, backs up the original state and commits. Recovery is idempotent and uses only configured known locations. A configuration binding prevents restoring a journal into different paths.

Account session bundles and the recovery journal use the AES-GCM vault. The journal includes original shared keyring bytes, presence/absence and contents of live fallback files, settings, official installation IDs, Desktop bundle and registry. Targeted switching still changes shared credentials and mirrors; it cannot produce independent account identities. The current account is saved again on every switch, including a same-account switch.

The production import graph has no network clients. The offline-network lint prevents adding net or net/* imports to production packages. Historical harness fixtures use fake consumer/GCP credential documents and test preservation of the existing formats.
