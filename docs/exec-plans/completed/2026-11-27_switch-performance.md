# Switch performance on Windows

Status: completed. Objective: remove redundant Windows security and file work without weakening rollback, encryption or access controls.

Evidence: read-only credential reads and session decrypts take milliseconds; .gemini contains over 12,000 files. The old private writer reapplies an inheritable parent DACL for each file, causing descendant traversal. Isolated 2,000-file reproduction costs about 255 ms per unchanged-parent write. Real account switching remains unexecuted by the agent.

Changes: compare protected DACLs before resetting them, skip unchanged file replacement while still verifying file protection, remove duplicate fallback writes and move outgoing Desktop merge outside the per-file loop. Add diagnostic stage timings for user-side confirmation if another delay remains.

Verify: isolated ACL repair/idempotence, atomic write and switch lifecycle tests; before/after synthetic performance run; full harness and Windows build. Keep no-relaunch default. No live account mutation or weakened ACLs, skipped fsyncs or removed backups.

Rollback: revert optimization; no persisted format change.

User-side evidence after file optimization: actual switch total 5.756 seconds, of which shutdown is 5.381 seconds. Added a Windows windowless-helper path that avoids the five-second graceful timeout only when no visible app window remains; process exit verification and visible-window graceful closure remain required.

Completion: full harness passed on Windows, including race tests, ACL repair, unchanged-file identity, credential-free stage timings, windowless-helper policy, and an actual isolated test worker terminated in 0.22 seconds without the five-second wait. Rebuilt installed executable and package as 0.6.2. Synthetic parent-write benchmark improved from roughly 255 ms to 10-12 ms for changing file contents under an already-protected 2,000-file parent. The user confirmed a faster real switch after the initial file optimization and supplied the 5.756-second trace identifying shutdown as the remaining delay. Final user-side timing after the shutdown fix is pending; the agent did not switch live accounts.
