# Separate Desktop and CLI accounts

Status: completed.

Objective: Ultra in Desktop, Pro in official CLI. Keep original HOME and existing CLI settings/conversations. User requests cache removal only after configuration.

Evidence: installed official CLI contains AGY_CLI_FORCE_FILE_TOKEN_STORAGE. A fake-token isolated ACP probe with network access blocked confirmed the force-file log and local authentication. Google documents normal shared sign-in; this internal option is version-dependent.

Changes: cli-account seeds the CLI-only file with encrypted recovery, enables separate mode, and records CLI account metadata. Desktop switching defaults to desktop target and excludes CLI files from writes and rollback. A process-scoped launcher sets the official CLI flag, with PowerShell command routing. Never globally export this flag into Desktop or change HOME. Preserve normal coupled behavior when separate mode is not enabled.

Verification: lifecycle tests proving Desktop switch/rollback preserve a concurrently refreshed CLI file; setup recovery skips keyring. Full harness. Then configure requested live accounts and ask the user to verify the CLI header.

Risks: undocumented official flag can change; external clients launching the binary directly need their own environment setting. Parallel consumer accounts retain policy risk. No quota APIs or unofficial token refresh. Recovery journal prevents silent partial state.

Rollback: restore configuration backup and use the default official sign-in. Do not revoke either saved session.

Final scope: user requested default Desktop-only switching with an explicit --with-cli choice and optional --target cli. Install the process-scoped PowerShell agy launcher, keep existing HOME/settings/history, and configure initial Ultra Desktop / Pro CLI. Keep build caches temporary and remove them after final validation because the user already requested cache cleanup.

Completion: full harness passed, including race tests, isolated Desktop/CLI/combined switches, concurrent CLI-refresh preservation, correct installation-ID ownership, same-account combined normalization and keyring-free CLI setup recovery. The PowerShell launcher was tested against a fake executable to confirm child-only flag scope and restoration of the original parent environment. Installed the launcher for Windows PowerShell, configured Pro's CLI file and Ultra's Desktop credential, and verified both real stored identities through read-only parsing without printing tokens. One transient Desktop shutdown access error resolved on immediate retry; no recovery journal remained. Fresh PowerShell resolves agy as the scoped function. Actual Google refresh/model requests remain handled by official applications and were not exercised with real credentials by the agent. Temporary compilation caches are removed after packaging; source and runtime sessions remain intact.
