# Security

This fork handles saved OAuth credentials and official Desktop session data. These are password-equivalent secrets. No credentials are sent to any network endpoint by the switcher; official Antigravity owns authentication, refresh and service access.

Snapshots, session bundles, recovery journals and session backups are AES-256-GCM encrypted. Windows stores the AES key using current-user DPAPI and protected DACLs granting the current user and LocalSystem access. Atomic replacement files receive private permissions before secret bytes are written. Existing portable keys are upgraded on read. Registry and registry backups contain account metadata, not tokens. Unix builds use 0600/0700 and a portable key file; Windows is the validated host.

This does not protect against malware running as your Windows user, privileged administrators, a compromised official app, or revocation by Google. Keep secure backups of the Windows profile and switcher store; DPAPI depends on that user profile. Session snapshots include browser session and local storage data and must not be uploaded or committed.

The switcher rejects linked storage paths and mismatched account identities. Capture and restore require stopped Desktop processes. The Windows process scanner includes the installed app's language-server helpers. Close all CLI sessions before operations. There is no guarantee against a user reopening the official apps during a switch, an app changing its private storage format, or hardware/power failure beyond the recovery journal. Validate a backup before relying on it.

Removal forgets saved account files but intentionally retains historical backups and the current official session. Old upstream Desktop snapshots are not retroactively encrypted by this fork; securely handle any existing upstream store before reuse. The switcher does not implement secure erasure on SSDs.

Report flaws privately through the fork's GitHub security channel. Do not include real tokens, encryption keys, browser cookies, or recovery bundles in issues or logs. Read [the terms review](docs/terms-review.md): technical security is not permission to use the tool under Google's terms.
