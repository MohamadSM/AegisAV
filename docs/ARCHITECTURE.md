# AegisAV Architecture

## Principles

- **Automatic in protection, cautious with system changes, transparent in operation, respectful of user control.**
- Microsoft Defender remains the detection/remediation engine. AegisAV is a management and visibility layer built only on supported interfaces.
- The UI never touches Defender or storage directly; the Rust Core owns Defender integration and persisted application data.
- Every automatic behavior is bounded (timeouts, caches, single-flight) and reports real state; nothing is fabricated.

## Components

### `src/AegisAV.App` (WinUI 3, C#, MVVM)

- `Views/` — `DashboardPage`, `ProtectionPage`, `SmartProtectionPage`, `ScanPage`, `ThreatCenterPage`, `EmergencyCleanupPage`, `ApplicationRecoveryPage`, `StartupIsolationPage`, `ActionCenterPage`, `HistoryPage`, `UpdatesPage`, `ReportsPage`, `SettingsPage` (XAML + code-behind). `ScanPage` owns the explicit confirmation dialogs for starting/cancelling a scan; `SmartProtectionPage` owns the signature-update consent dialog; `StartupIsolationPage` owns the disable/restore confirmation dialogs; `EmergencyCleanupPage` and `ApplicationRecoveryPage` request in-app navigation to the relevant page. No request is sent unless the user confirms and no elevation happens unless the user approves UAC. `ReportsPage` uses a `FileSavePicker` only when the user clicks Save.
- `ViewModels/` — `DefenderViewModelBase` (shared connection/refresh/error state), `DashboardViewModel`, `ProtectionViewModel`, `ScanViewModel` (scan state text, client-side elapsed timer, honest no-percentage caption, notice/error InfoBars, history paging), `ThreatCenterViewModel` (snapshot refresh state, summary, paginated threats/detections, per-threat filter, Windows Security guidance), `SmartProtectionViewModel`, `EmergencyCleanupViewModel` (incident level, signals, guided steps, unresolved threats), `StartupIsolationViewModel` (inventory, disable/restore), `ApplicationRecoveryViewModel` (affected apps/files, notes), `ActionCenterViewModel`, `HistoryViewModel` (correlated feed paging, file verification display), `UpdatesViewModel`, `ReportsViewModel` (diagnostics, Markdown/JSON report generation), `SettingsViewModel` (theme, About/data info), `DefenderFormat` (display formatting of raw values).
- `Services/CoreClient` — launches and supervises `aegis-core.exe`; NDJSON request/response client; request timeouts, cancellation, heartbeat, controlled restart, graceful shutdown; parses `scan.status`, `threats.status` and `smart.update_status` push events.
- `Services/DefenderStore` — single shared cache of the latest `DefenderOverview` for all pages; subscribes to Core connection state, clears stale data on disconnect, refreshes on reconnect, and exposes honest error messages.
- `Services/ScanStore` — connection-aware cache of `ScanStatus` shared with `ScanViewModel`; applies `scan.status` push events, polls `scan.get_status` every 2 s only while a scan is active or a control action is pending, and triggers a Defender overview refresh when a scan ends so last-scan times update.
- `Services/ThemeService` — applies System/Light/Dark to the window root and title bar.

### `src/AegisAV.Contracts` (C#, net10.0)

UI-independent wire contracts: `IpcRequest`, `IpcMessage`, `IpcError`, `IpcErrorCodes`, `IpcProtocol` (version 7 + method/event names), `JsonDefaults`, request records (`ScanStartRequest`, `ScanCancelRequest`, `ScanHistoryRequest`, `ThreatListRequest`, `ThreatDetectionsRequest`, `ActionListRequest`, `StartupMutationRequest`, `NotificationFeedRequest`, `ReportGenerateRequest`), and domain models (`DefenderOverview`, `DefenderStatus`, `DefenderPreferences`, `CoreHealth`, `UiSettings`, `AppTheme`, `ScanStatus`, `ActiveScan`, `ScanNotice`, `ScanRecord`, threat/smart/action models, `EmergencyStatus`, `StartupEntry`, `StartupInventory`, `RecoveryOverview`, `NotificationItem`, `NotificationFeed`, `Diagnostics`, `ReportDocument`, enums).

### `src/aegis-core` (Rust)

| Module | Responsibility |
|---|---|
| `main.rs` | CLI dispatch: `--stdio` (normal Core) or `--elevated-scan <action>` (single-purpose elevated helper mode). |
| `ipc/protocol.rs` | Envelope parsing, line-size limit (64 KiB), error/response/event builders. |
| `ipc/server.rs` | Stdin NDJSON loop, dispatch allowlist (25 methods), bounded reader, worker threads for Defender/threat/health/emergency/recovery/report work, strict per-method parameter parsers, push events (`scan.status`, `threats.status`, `smart.update_status`), shutdown of workers and services. |
| `scan/types.rs` | IPC-facing scan models (`ScanStatus`, `ActiveScan`, `ScanNotice`, `ScanRecord`, enums). |
| `scan/event.rs` | Parses monitor JSON lines into typed Defender scan events (1000–1005), scan-type/initiator/time mapping. |
| `scan/monitor.rs` | Persistent fixed PowerShell event-log monitor (`Get-WinEvent` on the Defender Operational log, scan event IDs only), emits JSON lines with `recordId`/`timeUnixMs`, `ready` marker, and `heartbeat` liveness; idle stop, crash restart with backoff, shutdown kill. |
| `scan/manager.rs` | `ScanManager`: state machine (ElevationPending → Starting → Running ⇄ Paused), external/scheduled scan adoption, 15 s helper-exit grace, 90 s start warning, 60 s cancel timeout, single-flight guards, monitor health/restart/idle-stop, debounced `scan.status` emission, history persistence. |
| `scan/elevation.rs` | Fixed helper actions (`start-quick`, `start-full`, `cancel`, `update-signatures`), strict arg validation, `MpCmdRun.exe` resolution + fixed argument arrays + exit-code mapping, fixed `Update-MpSignature` script (180 s timeout), and `ShellElevatedLauncher` (`ShellExecuteExW("runas")` on the current exe, worker thread wait + exit code, `ERROR_CANCELLED` handling). |
| `storage/mod.rs` | SQLite (`rusqlite` bundled) database `%LOCALAPPDATA%\AegisAV\aegis.db`; WAL; migrations v1 (`scan_runs`), v2 (`threat_snapshot_meta`, `threats`, `threat_detections`), v3 (`actions`), v4 (`startup_isolations`); scan upsert merge + pagination + orphaned-running boot cleanup; atomic threat-snapshot replacement, paginated threat/detection queries, action log, startup isolation records, database size/counts. |
| `emergency/mod.rs` | `EmergencyService`: deterministic incident level (`normal`/`watch`/`elevated`/`critical`) from protection/active-threats/signatures/scans/tamper signals, guided cleanup steps (no automatic remediation), unresolved-threat summary (≤50), high-volume note. |
| `startup/mod.rs`, `startup/types.rs`, `startup/registry.rs` | `StartupService`: startup inventory (HKCU Run, HKLM Run 64/32 read-only, user/machine Startup folders read-only), user-scope disable/restore with exact backups, registry FFI backend (`StartupBackend` trait, fake backend in tests), action log + SQLite isolation records, conflict/rollback handling. |
| `recovery/mod.rs` | `RecoveryService`: read-only affected-file analysis from unresolved threats, installed-app registry scan (fixed PowerShell script, cached 300 s), file metadata checks, longest-prefix app mapping, affected apps/files with notes. |
| `notifications/mod.rs` | `build_feed`: merges recent detections (200), scans (200) and actions (100) into one paged feed, dedupes, verifies current file existence for returned detection items only. |
| `diagnostics.rs` | `collect`: local runtime/storage counters (version, protocol, pid, uptime, DB size, row counts, active isolations, threat snapshot state). |
| `reports/mod.rs` | `generate`: local Markdown/JSON snapshot report from health, diagnostics, recent scans (10) and actions (10); UTC file naming. |
| `threats/mod.rs`, `threats/types.rs` | `ThreatService`: cached threat snapshot with background refresh (`MSFT_MpThreat` + `MSFT_MpThreatDetection` via fixed `Get-CimInstance` script, 900 s timeout, 64 MiB cap, 16 KiB stderr cap), tolerant JSON parsing (array/object/null/single-string resources, nested arrays flattened, duplicate ThreatID/DetectionID rows merged), `busy` single-flight guard, `threats.status` events, paginated list/detection queries, unresolved-threat query, injected `ThreatFetcher` for tests. |
| `actions/mod.rs`, `actions/types.rs` | `ActionLog`: durable record of every sensitive operation AegisAV initiates (`scan.start`, `scan.cancel`, `update.signatures`, future `startup.*`/`app.repair`) with status `pending`/`succeeded`/`failed`/`declined`, outcome, error code, reversibility, undo info; paginated listing with type filter. |
| `smart/mod.rs`, `smart/types.rs` | `SmartService`: transparent health assessment (7 weighted factors, deterministic score/band, recommendations, unresolved-threat tracking, honest unknown handling when overview/threat snapshot is missing) and consented signature-update orchestration (before snapshot → UAC helper `update-signatures` running fixed `Update-MpSignature` script → after snapshot verification via forced overview query → action record + `smart.update_status` events). |
| `defender/powershell.rs` | Runs one fixed script via `powershell.exe -NoProfile -NonInteractive -Command -` with piped stdin, `CREATE_NO_WINDOW`, capped stdout/stderr readers, hard timeout, kill + wait on timeout/shutdown. |
| `defender/provider.rs` | Compile-time PowerShell script (`Get-MpComputerStatus` + selected `Get-MpPreference` fields), typed models, parsing, timestamping. |
| `defender/mod.rs` | `DefenderCoordinator` (single-flight) and `DefenderService` (5 s TTL cache, `forceRefresh` bypass, `fromCache` flag). |
| `settings/mod.rs` | UI settings JSON store under `%LOCALAPPDATA%\AegisAV\settings.json` (atomic write via temp + rename); tests override with `AEGIS_DATA_DIR`. |
| `system/mod.rs` | Protocol version, health payload, epoch time helper. |
| `error.rs`, `log.rs` | Structured wire errors + stderr-only logging (`[aegis-core] level=... event=...`). |

## IPC and process lifecycle

- App spawns `core\aegis-core.exe --stdio` next to the app executable (`AppContext.BaseDirectory`).
- Transport: one JSON object per line on stdin/stdout (UTF-8, `\n`). **stdout is protocol-only**; logs go to stderr.
- Core emits `core.ready` on startup with `protocolVersion` and `coreVersion`.
- UI sends `{id, method, params}`; Core replies `{id, ok, result|error}`. Pending requests are keyed by id with per-call timeouts; the UI never blocks.
- Core→UI events use `{type:"event", event, payload}`.
- UI heartbeat: `system.health` every 5 s with a 3 s timeout; two failures kill the Core process and trigger controlled restart (backoff 1 s/2 s/4 s, max 3 attempts), after which the UI shows Disconnected with a manual Reconnect.
- Graceful shutdown: UI sends `system.shutdown`, waits up to 2 s, closes stdin and terminates if needed. Core also exits on stdin EOF and cancels any in-flight Defender query (killing PowerShell).
- Protocol version is checked on `core.ready`; mismatched versions are rejected.

## Defender query flow (Phase 4)

1. Page data is requested through `DefenderStore.RefreshAsync(forceRefresh)`.
2. Store calls `defender.get_overview` with `{forceRefresh}` (explicit Refresh buttons use `true`; automatic refresh on reconnect uses `false`).
3. Core checks its 5-second cache unless `forceRefresh` is true; cache hits are returned immediately with `fromCache: true` and the original `capturedAtUnixMs`.
4. On a cache miss, `DefenderCoordinator` ensures a single query runs at a time (concurrent requests get `busy`, retryable). The worker runs the fixed script with a 20 s timeout.
5. The script returns nested JSON `{status, preferences}`; `preferences` is `null` if `Get-MpPreference` fails, so status still works. Core adds `capturedAtUnixMs` and `fromCache`.
6. Any failure (timeout, missing cmdlet/policy failure, unexpected output) is returned as a structured error (`defender_unavailable`, `timeout`, `busy`, `shutting_down`). The UI clears displayed Defender values and shows the error instead of stale or guessed data.

## Scan Manager flow (Phase 5)

1. Opening the Scan page calls `scan.get_status` (starts the event-log monitor lazily) and `scan.get_history`. The monitor's first pass emits the latest ≤80 scan events, which reconcile running scans and bootstrap history from the real Defender event log. Each event has a `RecordId`; duplicates are ignored, upserts merge by canonical Scan ID.
2. **Read-only monitoring:** event 1000 creates/updates the active scan (`source: external` unless adopted from our own accepted helper); 1001/1002/1005 finalize the record (completed/stopped/failed); 1003/1004 flip paused/running. Unmatched starts older than the last system boot become `interrupted`, never "running".
3. **Start:** UI confirmation dialog → `scan.start {scanType, consent:true}` → Core validates, waits for monitor readiness, refuses if a scan is active (`scan_in_progress`) or an action is pending (`busy`), then launches the elevated helper asynchronously. UAC declined → `elevationCancelled` notice, nothing runs. Accepted → phase `starting`; a matching 1000 within the window adopts the scan as `aegisav`; helper exit before any 1000 is finalized after a 15 s grace (`startFailed` record or `startUnconfirmed` notice).
4. **Cancel:** UI confirmation dialog → `scan.cancel {consent:true}` → helper runs `MpCmdRun.exe -Scan -Cancel -ReturnHR`. Exit 0 marks `cancelRequested`; only event 1002 (stopped) or 1001 (finished first) ends the scan. A 60 s timeout produces an honest warning and monitoring continues.
5. Status changes are pushed as `scan.status` events (debounced 120 ms so same-batch pairs like the scheduled-scan skip never flash "running") and can always be re-read with `scan.get_status`. Terminal events invalidate the Defender overview cache so the next overview query shows updated last-scan times.
6. Closing AegisAV kills the monitor only; an elevated helper and the Defender scan continue, and the next launch rediscovers the scan from the event log.

## Threat Center flow (Phase 6)

1. `threats.get_overview` / `threats.list` / `threats.list_detections` only read the local SQLite snapshot (fast, non-blocking). No endpoint runs Defender's threat provider implicitly.
2. The UI opens the page; when no snapshot exists it shows honest guidance and calls `threats.refresh`, which returns immediately with `refreshState: "running"`. Core starts one background worker (single-flight; a second request returns `busy`).
3. The worker runs the fixed read-only script against `root/Microsoft/Windows/Defender` (`MSFT_MpThreat` then `MSFT_MpThreatDetection`), converts rows to compact objects and emits JSON. Measured on the development machine (1,232 threats, 2,479 detections): provider fetch time varies widely (threats ~156–308 s, detections ~75–190 s; total ~4–8.5 min); PowerShell conversion/JSON (~7 s, ~1.7 MB) is negligible. The timeout is 900 s; the query is killed on Core shutdown.
4. On success the snapshot replaces the previous tables atomically in one SQLite transaction (`threat_snapshot_meta`, `threats`, `threat_detections`) and `threats.status` is pushed (`idle`, loaded, summary counts, duration). On failure the previous snapshot is kept, `refreshState: "failed"` and `lastError` are reported honestly; the UI keeps showing the saved snapshot with its capture time and notes the failed refresh.
5. The page renders summary tiles (total/active/executed threats, detections, failed actions), a "only active" filter, paginated threats (active first, severity desc, name), paginated detections (newest first) with per-threat drill-down, and a remediation/limits card that points to Windows Security. No remediation, quarantine, allow, or restore action exists in this phase.

## Data ownership

- Core owns all persisted data: `%LOCALAPPDATA%\AegisAV\settings.json` (theme), `%LOCALAPPDATA%\AegisAV\aegis.db` (SQLite; WAL; schema v4: `scan_runs`, `threat_snapshot_meta`, `threats`, `threat_detections`, `actions`, `startup_isolations`), and `%LOCALAPPDATA%\AegisAV\startup-backup\` (backups of isolated user startup entries). `AEGIS_DATA_DIR` overrides the data directory (used by tests and QA).

## Smart Protection and Action Center flow (Phase 7)

1. `smart.get_health` (async worker) reads the Defender overview (5 s cache) and the cached threat snapshot, then evaluates 7 weighted factors (real-time protection 25, threats/remediation 20, signatures 20, tamper 10, running mode 5, quick-scan recency 10, full-scan recency 10). Score = earned weights; band = `healthy` (≥85, no warnings), `at_risk` (<60 or critical failure), else `attention`. Missing data yields `unknown` (0 points) plus recommendations instead of a healthy claim.
2. Recommendations are derived only from failed/warned factors and real Defender state; the UI offers explicit buttons (Update signatures, Scan page, Threat Center, Windows Security) — no automatic action.
3. `smart.update_signatures {consent:true}` → phase `requestingApproval` → captures before signature state → real UAC helper `--elevated-scan update-signatures` (fixed `Update-MpSignature` script, 180 s timeout) → `updating` → helper exit 0 → `verifying` (forced `Get-MpComputerStatus`) → `idle` with before/after/verified/message. UAC decline (`declined`), launch failure, helper error, unchanged signatures and verification failure are all reported distinctly. Every attempt is recorded in `actions` and pushed via `smart.update_status`.
4. Scan start/cancel actions are recorded by `ScanManager` in the same action log: `pending` on acceptance, then `declined` (UAC), `failed` (launch/helper/grace/unconfirmed/scan-ended-first) or `succeeded` (scan started observed via event 1000; cancel request accepted by Defender).
5. Action Center lists records newest first with paging; it is an append-style local audit trail and performs no operations itself.
- UI never accesses Defender, the registry, or the Core data directory directly.
- Tests use `AEGIS_DATA_DIR` to isolate settings and never touch the real user settings file.

## Emergency Cleanup, Startup Isolation, Recovery, History and Reports (Phases 8–14)

1. **Emergency Cleanup** (`emergency.get_status`, worker thread): reuses the Defender overview, cached threat snapshot and unresolved-threat query; derives 5 signals (`protection`, `active_threats`, `signatures`, `scans`, `tamper`) and a deterministic incident level (`critical` if any critical signal, `elevated` if any warning, `watch` if any unknown, else `normal`). Produces ordered guidance steps with `actionKind` navigation hints only; never executes cleanup or remediation.
2. **Startup Isolation** (`startup.list/disable/restore`): `startup.list` reads HKCU Run, HKLM Run (64/32 read-only), user Startup folder and all-users Startup folder (read-only), plus active isolation records. `startup.disable` accepts only user-scope ids (`hkcu-run:`, `user-startup:`), requires explicit confirmation + `consent: true`, snapshots the original value+kind or moves the file into `<data>/startup-backup/<sanitized-id>_<hash>/`, records a `startup.disable` action, and rolls back the registry delete if the SQLite record cannot be written. `startup.restore` rewrites the original value/kind or moves the file back, refusing with `conflict` if the target already exists or the backup is missing. No elevation is involved.
3. **Application Recovery** (`recovery.get_overview`, worker thread): maps paths from unresolved threats (active threats or failed detections) to installed apps by longest normalized install-location prefix; installed-app metadata comes from a cached (300 s) read-only registry script; file existence/size/last-modified are checked with `fs::metadata` only. No repair, reinstall or file modification exists.
4. **History & Alerts** (`notifications.get_feed`): merges recent detections, scan records and actions into one deduplicated, newest-first feed; for detection items on the returned page only, checks whether the referenced local path currently exists (`present`/`missing`). No desktop toasts or network services.
5. **Diagnostics & Reports** (`system.get_diagnostics`, `reports.generate`): local-only counters and a Markdown/JSON report containing health score/band, factor table, recommendations, unresolved threats, recent scans (10), recent actions (10) and diagnostics. Reports are generated in memory; the UI saves via a user-chosen file picker or copies to the clipboard.
6. **Action Center** now also records `startup.disable` / `startup.restore` actions; guided-only flows never create action records.

## Stability and resource bounds (Phase 12)

- Every external process call has a hard timeout, capped stdout/stderr, kill+wait cleanup, and is cancelled on Core shutdown/idle.
- Defender overview uses a 5 s cache + single-flight; threat snapshot uses a 900 s background worker + single-flight; installed-apps scan uses a 300 s cache; event-log monitor stops after 120 s idle and restarts with bounded backoff (1/2/4 s).
- All list endpoints are paginated with strict limit/offset validation; UI lists page with "Load more" instead of loading full histories; the notification feed merges capped sources.
- SQLite runs in WAL mode; snapshots are replaced transactionally; the database is opened with bundled SQLite and survives interrupted operations via boot-time cleanup (orphaned running scans become `interrupted`, pending actions remain visible as pending).

## Build notes

- Rust uses the existing GNU toolchain with `rust-lld` and `link-self-contained=yes` (`.cargo/config.toml`, toolchain bin prepended to PATH by `scripts/build.ps1`). `rusqlite` `bundled` compiles SQLite's C source with the machine's LLVM-MinGW `gcc`.
- Repository root is a Cargo workspace (`members = ["src/aegis-core"]`) with `target-dir = "src/aegis-core/target"` so existing build paths and rust-analyzer (rooted at the repo) both work.
- WinUI project: `net10.0-windows10.0.22621.0`, `WindowsSdkPackageVersion=10.0.22621.57`, unpinned `WindowsPackageType=None` (unpackaged), framework-dependent Windows App SDK 1.7, `EnablePriGenTooling=false`, `EnableCoreMrtTooling=false`, `EnableMsixTooling=true` to use the package-bundled Msix/PRI build tasks.
- Windows App SDK 1.7's XAML compiler exits silently with MSB3073 on malformed XAML (e.g., property elements placed after content children) and on C# compile errors. Keep property elements first and verify C# compilation when diagnosing.
