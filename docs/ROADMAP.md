# AegisAV Roadmap and Status

Status as of Phase 7 (2027-01-01). Autonomous development in progress; only phases marked Done/Implemented are real. Live UAC/scan/cancel/signature-update operations remain pending separate explicit approval.

| Phase | Scope | Status |
|---|---|---|
| 0 | Environment and repository inspection | Done |
| 1 | Foundation: WinUI 3 shell, Rust Core, NDJSON IPC, Mica/themes, settings, basic Dashboard | Done |
| 2 | GitHub and documentation | **In progress** — docs/README/CHANGELOG/PROJECT-STATUS exist; local Git repository initialized (main, repo-local identity); GitHub remote, CI, release pipeline being prepared (public visibility awaits approval) |
| 3 | GitHub profile | Not started |
| 4 | Defender integration: read-only overview, Protection page, Updates page, Dashboard upgrade | **Done** |
| 5 | Scan Manager (quick/full/custom/offline scan, real state, cancellation, history) | **Implemented (verification-stage)** — probe (`docs/SCAN-CAPABILITY-PROBE.md`), design (`docs/SCAN-MANAGER-DESIGN.md`), implementation and automated tests complete (101 Rust tests, WinUI 0 warnings/0 errors, live read-only UI verified); live UAC / real scan / real cancel test awaits separate approval. Offline scan and custom-path start are deliberately out of Phase 5; external custom scans are still monitored/historized. |
| 6 | Threat Center (paginated detections, remediation status) | **Done** — cached read-only snapshot (SQLite v2), background refresh with 900 s timeout, `threats.*` IPC v4, ThreatCenterPage; live-verified against the real Defender store (61 unique threats / 2,479 detections; 221 s–3 m 41 s) |
| 7 | Smart Protection (health assessment, Defender update orchestration + verification, intelligent scan selection, remediation tracking) | **Implemented (automated tests + read-only UI verified)** — `smart.*` IPC v5, transparent 7-factor health assessment, consented signature update helper `update-signatures` with before/after verification, recommendations, unresolved-threat tracking; live UAC/update run awaits explicit approval |
| 8 | Emergency Cleanup (incident state machine, high-volume handling, unresolved threat analysis) | Planned |
| 9 | Application Recovery (affected files, app mapping, integrity check, repair/reinstall with consent, verification) | Planned |
| 10 | Startup Isolation (snapshot, selective temporary isolation with consent, exact restoration) | Planned |
| 11 | Notification Manager (event correlation, dedup, current-file verification) | Planned |
| 12 | Defender Stability Manager (bounded queues, virtualization, resource limits, crash resilience) | Planned |
| 13 | Action Center (action records, approvals, reversibility, recovery tracking) | **Foundation implemented** — SQLite v3 `actions` table + `actions.list` IPC + ActionCenterPage; scan start/cancel and signature update actions recorded with honest outcomes; reversal flows (startup restore, etc.) arrive with their phases |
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

## Phase 6 / 7 / 13-foundation — delivered (2027-01-01)

- **Phase 6 Threat Center:** `threats` module + fixed CIM script (`MSFT_MpThreat`, `MSFT_MpThreatDetection`), 900 s background refresh, dedupe/flatten parser, SQLite schema v2, `threats.get_overview/refresh/list/list_detections` + `threats.status`, ThreatCenterPage (summary tiles, only-active filter, paginated threats/detections, per-threat drill-down, slow-query honesty, Windows Security guidance). Live read-only verification: 1,232 provider rows → 61 unique threats, 2,479 detections; query 221 s–3 m 41 s. Bugs found live and fixed: nested PowerShell resource arrays; duplicate ThreatID rows.
- **Phase 13 foundation Action Center:** SQLite schema v3 `actions`, `ActionLog`, `actions.list`, ActionCenterPage; `ScanManager` records start/cancel actions; `SmartService` records signature-update actions.
- **Phase 7 Smart Protection:** `smart` module + `actions` hooks, fixed elevated `update-signatures` helper (fixed `Update-MpSignature` script, 180 s timeout, exit code 15 timeout), health assessment (7 weighted factors; 25/20/20/10/5/10/10), recommendations, unresolved-threat tracking, before/after signature verification; `smart.get_health/get_update_status/update_signatures` + `smart.update_status`; SmartProtectionPage. Read-only UI verified with real data (90/100 "Needs attention"; 841 detections with `ActionSuccess=false` reported honestly). Live UAC/update run awaits explicit approval.
- **Tests:** 146 Rust tests (125 unit + 21 integration) passing, zero warnings; WinUI build 0 warnings / 0 errors.

## Immediate next step

Continue autonomous development: Phase 8 (Emergency Cleanup), Phase 9 (Application Recovery), Phase 10 (Startup Isolation), Phase 11 (Notification Manager), Phase 12 (Stability Manager), then Phase 14 (Settings/Reports/packaging/release) plus GitHub CI/profile preparation. Live UAC/scan/cancel/signature-update tests still require explicit user approval.
