# Architecture

The offline fork's current package map and credential flow are documented in [internals](../internals.md) and [ADR 0006](../adr/0006-offline-windows-switcher.md). Production packages are cli (commands and transactions), agy (official credential format and storage), registry (saved account metadata), desktop (profile bundles and process lifecycle), private (secure writes and key protection) and backup (retained upstream credential backups). OAuth and usage packages were removed.

All persisted session data uses the vault, while official live fallback files retain the official JSON format. The CLI owns IO and orchestration; the other packages do not print credentials. The repository harness is development-only and cannot be imported by production packages.
