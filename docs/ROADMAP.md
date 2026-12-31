# AegisAV Roadmap and Status

Status as of Phase 5 (2026-12-31). Only phases marked Done are implemented; Phase 5 automated tests and UI verification are complete, with the live UAC/scan test pending separate approval.

| Phase | Scope | Status |
|---|---|---|
| 0 | Environment and repository inspection | Done |
| 1 | Foundation: WinUI 3 shell, Rust Core, NDJSON IPC, Mica/themes, settings, basic Dashboard | Done |
| 2 | GitHub and documentation | **Partially done** — this `docs/` folder and README exist; Git is not initialized, no GitHub repository, CI, or git identity configured yet (pending explicit approval) |
| 3 | GitHub profile | Not started |
| 4 | Defender integration: read-only overview, Protection page, Updates page, Dashboard upgrade | **Done** |
| 5 | Scan Manager (quick/full/custom/offline scan, real state, cancellation, history) | **Implemented (verification-stage)** — probe (`docs/SCAN-CAPABILITY-PROBE.md`), design (`docs/SCAN-MANAGER-DESIGN.md`), implementation and automated tests complete (101 Rust tests, WinUI 0 warnings/0 errors, live read-only UI verified); live UAC / real scan / real cancel test awaits separate approval. Offline scan and custom-path start are deliberately out of Phase 5; external custom scans are still monitored/historized. |
| 6 | Threat Center (paginated detections, remediation status) | Planned |
| 7 | Smart Protection (health assessment, Defender update orchestration + verification, intelligent scan selection, remediation tracking) | Planned |
| 8 | Emergency Cleanup (incident state machine, high-volume handling, unresolved threat analysis) | Planned |
| 9 | Application Recovery (affected files, app mapping, integrity check, repair/reinstall with consent, verification) | Planned |
| 10 | Startup Isolation (snapshot, selective temporary isolation with consent, exact restoration) | Planned |
| 11 | Notification Manager (event correlation, dedup, current-file verification) | Planned |
| 12 | Defender Stability Manager (bounded queues, virtualization, resource limits, crash resilience) | Planned |
| 13 | Action Center (action records, approvals, reversibility, recovery tracking) | Planned |
| 14 | Settings, Reports, packaging, performance and security audit, release | Planned |

## Phase 4 — Delivered (verified)

- Core: single fixed read-only PowerShell script combining `Get-MpComputerStatus` and selected `Get-MpPreference` fields; typed `DefenderOverview`/`DefenderStatus`/`DefenderPreferences`; 5 s TTL cache with `fromCache`; `forceRefresh`; 20 s timeout; single-flight coordinator; protocol version 2.
- Core tests: 21 unit + 12 integration tests passing (including live Defender overview, cache hit and forced refresh, invalid parameter rejection, malformed/oversized messages, settings persistence).
- App: shared `DefenderStore`, `DefenderViewModelBase`, upgraded Dashboard (cloud, last scans, running mode, cached transparency), new Protection page (engine, real-time components, cloud/sample submission/PUA/network protection with raw values, tamper, versions, "Open Windows Security"), new Updates page (freshness, versions, scan activity, honest auto-update note).
- WinUI build: 0 warnings, 0 errors; verified live on Windows 11 (real Defender data on all pages; Refresh updates captured timestamp; Core process and app exit cleanly on close).

## Known gaps after Phase 4

- No change operations on Defender (by design); "Open Windows Security" is the only action besides Refresh.
- No scan start/cancel; last scan timestamps are read-only.
- No update request/verification, update history, or update error reporting (comes with Phase 7).
- No persistent history/threat/action storage (SQLite) yet.
- No automated C# tests yet; UI verified manually.
- Git repository/CI not initialized.

## Phase 5 — Scan Manager implementation status

All eight approved stages are implemented and recorded in `docs/SCAN-MANAGER-DESIGN.md` (with AI/API docs in `docs/API-CONTRACTS.md` protocol v3):

1. **Storage:** SQLite (`rusqlite` bundled) `%LOCALAPPDATA%\AegisAV\aegis.db`, migrations, `scan_runs`, upsert merge by Scan ID, boot cleanup, pagination — 8+ storage tests. Fixed a merge bug found during UI QA: terminal events now clear stale error/stop-reason text and replayed `interrupted` starts never downgrade terminal rows.
2. **Monitor:** fixed read-only PowerShell `Get-WinEvent` worker (events 1000–1005, backlog ≤80, `ready`/`heartbeat` markers, JSON lines, idle shutdown, crash restart, kill on Core exit) — parser + script + live read-only monitor tests.
3. **State machine:** `ScanManager` (ElevationPending → Starting → Running ⇄ Paused; own vs external adoption; 15 s helper-exit grace; 90 s start warning; 60 s cancel timeout; single-flight; monitor health/idle-stop; debounced emissions; notices) — 29 fake-driven tests.
4. **Helper / Launcher:** strict `--elevated-scan start-quick|start-full|cancel` helper, fixed `MpCmdRun.exe` args (`-Scan -ScanType 1|2 -ReturnHR`, `-Scan -Cancel -ReturnHR`), version-sorted binary resolution, exit-code mapping, `ShellExecuteExW("runas")` launcher — 7 tests (no real UAC in tests).
5. **IPC v3:** `scan.get_status`, `scan.start`, `scan.cancel`, `scan.get_history`, `scan.status` event, 5 new error codes, strict consent/param validation — 3 param parser tests + 5 integration tests (read-only + invalid-request only).
6. **App UI:** Contracts v3 models; `CoreClient` scan methods/event; `ScanStore` (push events, 2 s poll only while active/pending, overview refresh on terminal); `ScanViewModel` (state text, elapsed timer, no percentage, notices, history paging); `ScanPage` with confirmation dialogs and access-limits card; Scan nav enabled. WinUI build 0 warnings / 0 errors; live UI verified (idle state, real history imported from Defender log, start dialog rendered and declined with no request sent).
7. **Docs / QA:** README, ARCHITECTURE, SECURITY, API-CONTRACTS (v3), ROADMAP updated.
8. **Final integration:** full test suite + build; live UAC/scan/cancel test **not run** — requires separate explicit user approval.

Total Rust tests: **101** (84 unit + 17 integration), all passing.

## Known gaps after Phase 5

- Live UAC elevation, real Quick/Full scan, and real cancellation remain unverified on this machine pending explicit approval.
- No scan percentage (not exposed by Windows); no pause/resume control; cancel is best-effort.
- Offline Scan, custom-path scan start, threat/detection results (Threat Center), update orchestration, recovery, and action history are later phases.
- No automated C# tests yet; UI verified manually (Windows-MCP).
- Git repository/CI not initialized (Phase 2/3 pending separate approval).

## Immediate next step

User decision: approve and run the live verification plan (design doc §13.4 — UAC decline, Quick scan via AegisAV, cancel, external scan monitoring, single-flight, close/reopen rediscovery), then proceed to Phase 6 (Threat Center) with a staged probe/design as before. Earlier phases 2/3 (Git, GitHub, CI, profile) remain pending separate approval.
