# Changelog

All notable changes to AegisAV are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Planned
- Post-1.0 items tracked as GitHub issues (#10–#17): WinUI automated tests, custom-path scans and pause/resume, Offline Scan, machine-scope startup isolation, verified-source application repair, desktop notifications, MSIX packaging, Windows App SDK / SDK BuildTools patch upgrades.

## [1.0.0] - 2027-01-01

Stable release. The 1.0.0-rc.1 candidate passed live verification on Windows 11 against Microsoft Defender; see below.

### Verified live on Windows 11 (2027-01-01)

- **Startup Isolation round-trip (user scope, no elevation):** on a disposable HKCU Run value, Disable removed the value and stored a backup in SQLite; Restore put back the exact `REG_SZ` value and data; `startup.disable` and `startup.restore` actions succeeded; all 18 real Run values and the user Startup folder were verified unchanged afterwards and the test value was removed.
- **Real Quick scan:** started from the Scan page after confirmation and UAC approval; Defender ran it to completion (5 min 59 s) and AegisAV adopted it as its own scan (`aegisav`, On demand).
- **Real scan cancellation:** Quick scan started (UAC approved), cancel requested immediately (second UAC approved); AegisAV showed "Cancel requested; waiting for Defender to stop the scan.", Defender reported the scan stopped after 5 s (`Aborted by the client`), and `scan.start` / `scan.cancel` actions were recorded as succeeded.
- **Declined UAC paths:** scan start and signature update attempts whose UAC prompt was not approved were recorded as `declined` with `elevation_cancelled`, showed honest notices, and started nothing.
- **Real signature update:** confirmed update → UAC approved → elevated helper ran `Update-MpSignature` → verification observed 1.469.72.0 → 1.469.74.0 → action `update.signatures` succeeded with "Signatures updated and verified: 1.469.72.0 → 1.469.74.0 (age 0 day(s))."

### Fixed
- Scan event-log monitor idle stop now emits `scan.status` (`monitoringOk=false`), so a restarted monitor's ready state is delivered to clients instead of being suppressed by a stale last-emitted snapshot.
- The Scan page refreshes read-only scan status every 30 s while the page is open, keeping the event-log monitor available and the page's control state accurate; the timer stops when the page unloads.
- Smart update tests hand out fake launcher callbacks strictly in order, removing a race that could fail `update_launch_failed_and_helper_failure_record_failed_actions` intermittently.

### Changed
- Version 1.0.0-rc.1 → 1.0.0. Git history author metadata for four GitHub merge commits rewritten to the noreply identity; History: all commits use the GitHub noreply identity.

### Tests
- 175 Rust tests passing (151 unit + 24 integration; five consecutive local runs), `cargo fmt --check` and `cargo clippy --all-targets -- -D warnings` clean, WinUI Debug/Release builds 0 warnings / 0 errors, GitHub Actions CI green.

## [1.0.0-rc.1] - 2027-01-01

Release Candidate consolidating Phases 8–14 on top of 0.7.0. Protocol version 5 → **7**. Core/app version → **1.0.0-rc.1**.

### Added

- **Emergency Cleanup (Phase 8)**
  - Core `emergency` module: deterministic incident levels (`normal`/`watch`/`elevated`/`critical`) from protection, active-threats, signatures, scans and tamper signals; unresolved-threat summary (up to 50); high-volume history note; ordered guidance steps with navigation hints only — no automatic remediation or cleanup.
  - IPC `emergency.get_status` (worker thread, read-only). App `EmergencyCleanupPage` with incident card, signals, guided steps, unresolved threats and navigation buttons (`Open Windows Security`, `Open Threat Center`, `Open Scan page`, `Open Smart Protection`).
- **Application Recovery (Phase 9)**
  - Core `recovery` module: read-only mapping of unresolved-threat resource paths to installed applications (uninstall registry scan via fixed PowerShell script, 25 s timeout, cached 300 s), file existence/metadata checks, longest-prefix install-location matching, affected files (≤200) and affected apps (≤100) with notes.
  - IPC `recovery.get_overview` (worker thread, read-only). App `ApplicationRecoveryPage` (affected apps, affected files integrity table, notes & limits). Guided-only: no repair, reinstall, uninstall, or file modification.
- **Startup Isolation (Phase 10)**
  - Core `startup` module: inventory of HKCU Run, HKLM Run (64/32-bit views, read-only), user Startup folder and all-users Startup folder (read-only); direct Win32 registry FFI backend (`advapi32`) behind a `StartupBackend` trait with a fake backend for tests.
  - User-scope `startup.disable` / `startup.restore` with explicit `consent: true`, registry-value+kind or file backup under `<data>/startup-backup/`, SQLite isolation records (schema **v4** `startup_isolations`), rollback if the isolation record cannot be written, `conflict` refusal instead of overwriting on restore, and `startup.disable`/`startup.restore` action records. Machine-scope entries are refused with `not_supported`. No elevation.
  - IPC `startup.list`, `startup.disable`, `startup.restore`. App `StartupIsolationPage` with scope & safety card, entries list, and disable/restore confirmation dialogs.
- **History & Alerts (Phase 11)**
  - Core `notifications` module: correlated local feed merging recent detections (200), scan records (200) and actions (100), newest first, deduplicated, paged; detection items on the returned page get current-file verification (`present`/`missing`). No desktop notifications or cloud service.
  - IPC `notifications.get_feed`. App `HistoryPage` with feed items, kind/severity labels and verification detail.
- **Diagnostics & Reports (Phase 14)**
  - Core `diagnostics` module (`system.get_diagnostics`): local-only runtime and storage counters (version, protocol, PID, uptime, DB size, row counts, active isolations, threat snapshot state).
  - Core `reports` module (`reports.generate`, worker thread): Markdown or JSON snapshot report from health, diagnostics, recent scans (10) and actions (10) with UTC file naming. App `ReportsPage`: diagnostics card, Generate Markdown/JSON, report preview, Save via `FileSavePicker`, Copy to clipboard, privacy note.
- **Action Center (Phase 13 completion)**: `startup.disable` and `startup.restore` actions recorded with honest outcomes.
- **Settings**: About AegisAV and local data card (app version, Core version/protocol/DB size, data location note) with navigation to Reports and Action Center.
- **Packaging and CI/CD**: `scripts/build-release.ps1` (version consistency check, Release build, portable staging, zip + SHA-256); GitHub Actions `ci.yml` (Rust fmt/clippy/tests, `cargo audit`, NuGet vulnerability scan, Release WinUI build) and `release.yml` (tag-driven GitHub Release with zip, checksum and notes); `.github` issue templates, PR template, dependabot; `scripts/build.ps1` falls back to `cargo` from `PATH` when the GNU toolchain is absent.
- **Docs/community**: README rewrite (features, architecture diagram, verified screenshots, install/build, roadmap, limitations), `docs/BUILDING.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, root `SECURITY.md`, `THIRD-PARTY-NOTICES.md`; updated ARCHITECTURE, API-CONTRACTS (v7), SECURITY, ROADMAP, PROJECT-STATUS.
- **New IPC error codes**: `not_supported`, `conflict`.

### Changed
- Protocol version 5 → 7 (25 allowlisted methods). Core/app version 0.7.0 → 1.0.0-rc.1.
- SQLite schema v3 → v4 (`startup_isolations`); existing databases upgrade in place.
- Navigation: Application Recovery, Startup Isolation, History & Alerts, Reports enabled; all planned placeholder items removed.
- Stale "later phase" copy removed from Action Center, Updates and Settings pages.
- `MonitorLine::Event` now boxes the scan event (clippy `large_enum_variant`); `ScanStatus` derives `Default`; clippy clean at `-D warnings`.
- Dependency updates: CommunityToolkit.Mvvm 8.4.0 → 8.4.2; GitHub Actions checkout v7, setup-dotnet v6, cache v6. Windows App SDK and SDK BuildTools patch bumps (dependabot #5/#6) are intentionally deferred until after the RC.

### Fixed
- `ReportsPage` XAML: `TextBox` scrollbar attributes now use the attached-property form (`ScrollViewer.VerticalScrollBarVisibility` / `HorizontalScrollBarVisibility`); the direct-property form caused a silent Windows App SDK XAML compiler crash.
- `ReportsViewModel` diagnostics state wiring warning removed (build is 0 warnings / 0 errors).

### Tests
- **175 Rust tests passing** (151 unit + 24 integration), `cargo fmt --check` clean, `cargo clippy --all-targets -- -D warnings` clean; WinUI Debug and Release builds 0 warnings / 0 errors.
- Release portable zip extracted and smoke-tested: app launches, Core connects (protocol 7, version 1.0.0-rc.1), Settings/Reports render.
- Live read-only UI verification of new pages via off-screen capture: Startup Isolation (31 entries), History & Alerts (234 feed items with current-file verification), Application Recovery (415 installed apps scanned), Reports (Markdown report generated), Emergency Cleanup (Elevated incident with 841 failed detections), Settings About card.

### Not done / known limitations at 1.0.0-rc.1
- Live UAC scan start/cancel, real signature update, and real startup isolate/restore round-trip were **not** executed (require explicit owner approval); automated tests use fakes/read-only inputs.
- No Defender Offline Scan, custom-path scan start, pause/resume, machine-scope startup isolation, automatic app repair, automatic remediation, desktop toast notifications, MSIX packaging, or automated C# tests.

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
