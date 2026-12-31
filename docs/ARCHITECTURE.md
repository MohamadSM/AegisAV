# AegisAV Architecture

## Principles

- **Automatic in protection, cautious with system changes, transparent in operation, respectful of user control.**
- Microsoft Defender remains the detection/remediation engine. AegisAV is a management and visibility layer built only on supported interfaces.
- The UI never touches Defender or storage directly; the Rust Core owns Defender integration and persisted application data.
- Every automatic behavior is bounded (timeouts, caches, single-flight) and reports real state; nothing is fabricated.

## Components

### `src/AegisAV.App` (WinUI 3, C#, MVVM)

- `Views/` — `DashboardPage`, `ProtectionPage`, `ScanPage`, `UpdatesPage`, `SettingsPage` (XAML + code-behind). `ScanPage` owns the explicit confirmation dialogs for starting/cancelling a scan; no request is sent unless the user confirms and no elevation happens unless the user approves UAC.
- `ViewModels/` — `DefenderViewModelBase` (shared connection/refresh/error state), `DashboardViewModel`, `ProtectionViewModel`, `ScanViewModel` (scan state text, client-side elapsed timer, honest no-percentage caption, notice/error InfoBars, history paging), `UpdatesViewModel`, `SettingsViewModel`, `DefenderFormat` (display formatting of raw values).
- `Services/CoreClient` — launches and supervises `aegis-core.exe`; NDJSON request/response client; request timeouts, cancellation, heartbeat, controlled restart, graceful shutdown; parses `scan.status` push events.
- `Services/DefenderStore` — single shared cache of the latest `DefenderOverview` for all pages; subscribes to Core connection state, clears stale data on disconnect, refreshes on reconnect, and exposes honest error messages.
- `Services/ScanStore` — connection-aware cache of `ScanStatus` shared with `ScanViewModel`; applies `scan.status` push events, polls `scan.get_status` every 2 s only while a scan is active or a control action is pending, and triggers a Defender overview refresh when a scan ends so last-scan times update.
- `Services/ThemeService` — applies System/Light/Dark to the window root and title bar.

### `src/AegisAV.Contracts` (C#, net10.0)

UI-independent wire contracts: `IpcRequest`, `IpcMessage`, `IpcError`, `IpcErrorCodes`, `IpcProtocol` (version 3 + method/event names), `JsonDefaults`, request/response records (`ScanStartRequest`, `ScanCancelRequest`, `ScanHistoryRequest`, `ScanAcceptedResult`, `ScanHistoryResult`), and domain models (`DefenderOverview`, `DefenderStatus`, `DefenderPreferences`, `CoreHealth`, `UiSettings`, `AppTheme`, `ScanStatus`, `ActiveScan`, `ScanNotice`, `ScanRecord`, scan enums).

### `src/aegis-core` (Rust)

| Module | Responsibility |
|---|---|
| `main.rs` | CLI dispatch: `--stdio` (normal Core) or `--elevated-scan <action>` (single-purpose elevated helper mode). |
| `ipc/protocol.rs` | Envelope parsing, line-size limit (64 KiB), error/response/event builders. |
| `ipc/server.rs` | Stdin NDJSON loop, dispatch allowlist (9 methods), bounded reader, worker threads for Defender queries, scan method wiring, `scan.status` push events, shutdown of workers + scan manager. |
| `scan/types.rs` | IPC-facing scan models (`ScanStatus`, `ActiveScan`, `ScanNotice`, `ScanRecord`, enums). |
| `scan/event.rs` | Parses monitor JSON lines into typed Defender scan events (1000–1005), scan-type/initiator/time mapping. |
| `scan/monitor.rs` | Persistent fixed PowerShell event-log monitor (`Get-WinEvent` on the Defender Operational log, scan event IDs only), emits JSON lines with `recordId`/`timeUnixMs`, `ready` marker, and `heartbeat` liveness; idle stop, crash restart with backoff, shutdown kill. |
| `scan/manager.rs` | `ScanManager`: state machine (ElevationPending → Starting → Running ⇄ Paused), external/scheduled scan adoption, 15 s helper-exit grace, 90 s start warning, 60 s cancel timeout, single-flight guards, monitor health/restart/idle-stop, debounced `scan.status` emission, history persistence. |
| `scan/elevation.rs` | Fixed helper actions (`start-quick`, `start-full`, `cancel`), strict arg validation, `MpCmdRun.exe` resolution + fixed argument arrays + exit-code mapping, and `ShellElevatedLauncher` (`ShellExecuteExW("runas")` on the current exe, worker thread wait + exit code, `ERROR_CANCELLED` handling). |
| `storage/mod.rs` | SQLite (`rusqlite` bundled) database `%LOCALAPPDATA%\AegisAV\aegis.db`; `schema_migrations` + `scan_runs` table; upsert merge by Scan ID, pagination, orphaned-running boot cleanup. |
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

## Data ownership

- Core owns all persisted data: `%LOCALAPPDATA%\AegisAV\settings.json` (theme) and `%LOCALAPPDATA%\AegisAV\aegis.db` (SQLite scan history; WAL; schema v1 `scan_runs`). Future phases add tables to the same database.
- UI never accesses Defender, the registry, or the Core data directory directly.
- Tests use `AEGIS_DATA_DIR` to isolate settings and never touch the real user settings file.

## Build notes

- Rust uses the existing GNU toolchain with `rust-lld` and `link-self-contained=yes` (`.cargo/config.toml`, toolchain bin prepended to PATH by `scripts/build.ps1`). `rusqlite` `bundled` compiles SQLite's C source with the machine's LLVM-MinGW `gcc`.
- Repository root is a Cargo workspace (`members = ["src/aegis-core"]`) with `target-dir = "src/aegis-core/target"` so existing build paths and rust-analyzer (rooted at the repo) both work.
- WinUI project: `net10.0-windows10.0.22621.0`, `WindowsSdkPackageVersion=10.0.22621.57`, unpinned `WindowsPackageType=None` (unpackaged), framework-dependent Windows App SDK 1.7, `EnablePriGenTooling=false`, `EnableCoreMrtTooling=false`, `EnableMsixTooling=true` to use the package-bundled Msix/PRI build tasks.
- Windows App SDK 1.7's XAML compiler exits silently with MSB3073 on malformed XAML (e.g., property elements placed after content children) and on C# compile errors. Keep property elements first and verify C# compilation when diagnosing.
