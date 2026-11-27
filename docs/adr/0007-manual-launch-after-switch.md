# ADR 0007: Manual launch after switching

Status: Accepted. Updates the Desktop relaunch policy in ADR 0006.

Switching still closes Desktop before capture/restore, but leaves it closed by default. The user can launch the standard taskbar shortcut after switching. The --relaunch switch flag explicitly launches Desktop, including when it was initially closed. The recovery journal records whether a launch was requested; a default switch does not request a launch on recovery. Add retains its previous reopen-after-capture behavior. No alias commands are added.
