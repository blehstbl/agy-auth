# Manual launch after switching

Status: completed.

Objective: leave Desktop closed after switching by default, support explicit --relaunch, retain stopped-profile safety and recovery behavior. No alias changes.

Paths: internal/cli, README, changelog and ADR 0007.

Risks: a failed switch must still roll back and must not relaunch without an explicit request. Recovery must preserve the journal preference.

Acceptance: test switching while running/closed with and without --relaunch; default journal does not request restart. Build updated Windows executable and package. No live account mutation.

Verification: full harness and isolated process lifecycle regression tests. Rollback: revert launch policy; credential format is unchanged.

Completion: full harness passed, including race tests and package smoke checks. Four process-state/relaunch combinations passed with fake sessions and injected process operations. Rebuilt bin/agy-auth.exe and Windows package as 0.6.1. Confirmed the pinned taskbar shortcut uses the default Antigravity installation and no custom profile. No live account was switched.
