# ADR 0009: Separate official CLI file store

Status: Accepted. Extends ADR 0006.

The official CLI exposes internal AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1. Scope it to a launcher process, never the user's global environment. CLI keeps its standard profile so HOME, project tools, settings and conversations are unchanged. Its token file can hold Pro while the shared OS credential and Desktop fallback hold Ultra.

cli-account writes only CLI credential/settings/installation ID and registry, using a recovery journal explicitly marked to skip the OS credential. Separate mode changes default switching to Desktop-only; capture, writes and rollback exclude all CLI files. This permits an independently authenticated CLI to run during Desktop switching. --with-cli (or --target all) explicitly changes both bindings, requiring stopped CLI sessions. --target cli and cli-account explicitly change only the CLI binding; Desktop state and its OS credential are left alone. Default coupled behavior is retained for existing installations that have not enabled separate mode.

Internal flag support is verified against this installed binary using fake data, but is not a documented long-term Google interface. Shell wrappers do not affect apps launching the binary directly. This technical isolation does not resolve Google's restrictions on third-party tools or parallel consumer-account usage.
