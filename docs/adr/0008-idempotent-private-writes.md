# ADR 0008: Idempotent private writes on Windows

Status: Accepted.

Reapplying an inheritable Windows DACL can traverse thousands of files below a shared parent such as .gemini. Each private write now reads the current descriptor and skips SetNamedSecurityInfo only if the DACL is protected and every ACE exactly matches the expected current-user/System private ACL. No permission result is cached; externally weakened access is repaired. Unchanged file contents skip atomic replacement but still verify/repair file permissions. Changed contents retain private temporary files, fsync and atomic rename. Session formats, backups, rollback and no-relaunch behavior are unchanged.

Optional --timings reports stage names and elapsed durations without credential values. Isolated tests and synthetic before/after measurement validate this change; total live-switch latency is not inferred from the synthetic benchmark.

User-side timing confirmed the remaining delay was Desktop shutdown at 5.381 seconds (total 5.756 seconds). Windows now checks whether any matching process owns a visible top-level window. Only when no visible window remains, matching background helpers are terminated directly and process exit is verified; visible apps retain the existing graceful shutdown path. This avoids waiting for windowless helpers to acknowledge a window-close request.
