# ADR 0006: Offline Windows account switcher

Status: Accepted. Supersedes online login, usage, rotation, export and update behavior in earlier ADRs.

Official applications own authentication and refresh. The switcher contains no network clients. Desktop capture uses encrypted versioned bundles including Network cookies, Local State and local storage, captured only after all Desktop processes exit. Capture verifies shared credential identity against Desktop metadata. No synthetic installation or updater identities are generated.

Every switch saves the outgoing session, writes an encrypted recovery journal before modifying live stores, restores selected state, and commits registry last. Failure restores original stores; interruption requires explicit recover. A store lock prevents concurrent mutations. Windows files use a protected DACL and AES keys are wrapped with current-user DPAPI. Existing portable keys are upgraded when read. CLI and Desktop share the OS credential, so target selection cannot promise independent identities.

Real logout revocation, server expiry and app compatibility must be verified with official sessions. Offline restoration cannot revive revoked credentials.

CI runs the canonical ci harness on both Windows and Linux. The npm package is private and ships the terms assessment and security guide; standalone Windows delivery remains the recommended path.
