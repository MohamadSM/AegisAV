# Changelog

All notable changes to AegisAV are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Planned
- Phase 8 — Emergency Cleanup; Phase 9 — Application Recovery; Phase 10 — Startup Isolation; Phase 11 — Notification Manager; Phase 12 — Defender Stability Manager; Phase 14 — Settings, Reports, packaging, release.
- GitHub Actions CI/release workflows, release packaging, profile README.

## [0.7.0] - 2027-01-01

### Added
- **Smart Protection (Phase 7)**:
  - Core `smart` module: transparent 7-factor health assessment (real-time protection 25, threats/remediation 20, signatures 20, tamper 10, running mode 5, quick-scan recency 10, full-scan recency 10), deterministic score/band, recommendations, unresolved-threat tracking, honest `unknown` scoring for missing data.
  - Consented signature update orchestration: before snapshot → real UAC helper action `update-signatures` running a fixed `Update-MpSignature` script (180 s timeout, exit code 15 on timeout) → forced after snapshot → verified/unchanged/unverified reporting.
  - IPC protocol **v5**: `smart.get_health`, `smart.get_update_status`, `smart.update_signatures {consent:true}`, event `smart.update_status`.
  - App: `SmartProtectionPage` (score, band, factor breakdown, recommendations, update status with before/after/verified, remediation tracking, consent dialog) + navigation to Scan/Threat Center/Windows Security.
- **Action Center foundation (Phase 13)**:
  - SQLite schema **v3**: `actions` table (type, target, status `pending|succeeded|failed|declined`, timestamps, outcome, error code, reversible, undo info).
  - Core `actions` module (`ActionLog`) + IPC `actions.list` (paging, type filter).
  - `ScanManager` records scan start/cancel actions with real outcomes (UAC declined, launch failed, start observed, helper failure/unconfirmed, cancel accepted/failed, scan-ended-first).
  - App `ActionCenterPage` (paginated audit trail, honest empty state).
- **Threat Center live verification fixes**: PowerShell resource arrays flattened, Rust parser defensively flattens nested arrays, duplicate ThreatID/DetectionID rows merged (`1,232` provider rows → `61` unique threats), `INSERT OR REPLACE` defensively, timeout raised to 900 s after measuring 221 s–3 m 41 s provider latency.

### Changed
- Protocol version 4 → 5; core/app version 0.6.0 → 0.7.0.
- Threat snapshot timeout 420 s → 900 s.

### Tests
- 146 Rust tests passing (125 unit + 21 integration); WinUI build 0 warnings / 0 errors. Threat Center refresh verified live read-only; Smart Protection UI verified live with real data (90/100 "Needs attention").

## [0.6.0] - 2027-01-01

### Added
- **Threat Center (Phase 6)**: read-only Defender threat and detection inventory with cached SQLite snapshot and background refresh.
  - Core `threats` module: fixed read-only CIM script (`MSFT_MpThreat` + `MSFT_MpThreatDetection`), tolerant JSON parser, 900 s background timeout, single-flight `busy` guard, `threats.status` events, paginated queries.
  - IPC protocol **v4**: `threats.get_overview`, `threats.refresh`, `threats.list`, `threats.list_detections` (+ strict parameter validation) and event `threats.status`.
  - SQLite schema **v2**: `threat_snapshot_meta`, `threats`, `threat_detections`; atomic snapshot replacement; v1 databases upgrade in place without losing scan history.
  - App: `ThreatCenterPage` + `ThreatCenterViewModel`; summary tiles (total/active/executed threats, detections, failed actions), "only active" filter, paginated threats and detections, per-threat detection drill-down, honest slow-query progress and failure notices, remediation/limits card with "Open Windows Security".
- `docs/THREAT-CENTER.md` with data source, measured Defender provider timings (up to ~8.5 min total on this machine) and honest label mappings.
- `PROJECT-STATUS.md` for durable progress/recovery tracking.

### Changed
- Protocol version 3 → 4; core/app version 0.5.x → 0.6.0.
- Live-environment integration tests are CI-tolerant: strict assertions about live Defender scan history/events are gated by `AEGIS_REQUIRE_LIVE_DEFENDER=1`.

### Tests
- 121 Rust tests passing (102 unit + 19 integration). WinUI build 0 warnings / 0 errors.

## [0.5.0] - 2026-12-31

### Added
- Phase 5 — Scan Manager per `docs/SCAN-MANAGER-DESIGN.md`:
  - SQLite scan history (`rusqlite` bundled, `%LOCALAPPDATA%\AegisAV\aegis.db`, schema v1 `scan_runs`).
  - Persistent fixed PowerShell event-log monitor for Defender scan events 1000–1005 (`ready`/`heartbeat` lines, idle stop after 120 s, crash restart with backoff, shutdown kill).
  - `ScanManager` state machine (ElevationPending → Starting → Running ⇄ Paused; own/external/scheduled scans; 15 s helper-exit grace; 90 s start warning; 60 s cancel timeout; single-flight; debounced `scan.status` events; pre-boot unmatched starts marked `interrupted`).
  - Single-purpose elevated helper `aegis-core.exe --elevated-scan start-quick|start-full|cancel` launched via real UAC (`ShellExecuteExW("runas")`) only after explicit confirmation + `consent: true`; fixed `MpCmdRun.exe` arguments; no auto-elevation, no stored credentials.
  - IPC protocol **v3**: `scan.get_status`, `scan.start`, `scan.cancel`, `scan.get_history`, event `scan.status`, error codes `scan_in_progress`, `no_active_scan`, `scan_not_cancellable`, `monitoring_unavailable`, `storage_unavailable`.
  - App: `ScanStore`, `ScanViewModel`, `ScanPage` (honest state + elapsed time, no percentage, explicit consent dialogs, access-limits card, history paging with Load more, Windows Security fallback).
- Phase 5 docs: `docs/SCAN-MANAGER-DESIGN.md`, protocol v3 in `docs/API-CONTRACTS.md`, `docs/SCAN-CAPABILITY-PROBE.md`.
- Fixed in live QA: terminal scan events clear stale error/stop-reason fields; replayed `interrupted` starts cannot downgrade terminal rows.

### Baseline before 0.5.0 (no public commits)
- Phase 4 — read-only Defender overview (`defender.get_overview`, IPC v2, Protection & Updates pages, 5 s cache, single-flight).
- Phase 1 — WinUI 3 shell, Rust Core, NDJSON IPC, Mica/themes, settings, Dashboard.
- Phase 0 — environment and capability inspection.

### Known limitations at 0.5.0
- Live UAC elevation / real scan / real cancel not executed automatically (requires explicit user approval per action).
- No Offline Scan, custom-path scan start, pause/resume control, or percentage progress.
