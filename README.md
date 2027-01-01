# AegisAV

A lightweight, modern Windows Defender management and recovery application built with WinUI 3 and Rust.

Current status: **Phase 7 — Smart Protection** (with Threat Center and Action Center foundations). The app reads live protection, configuration, threat, and update freshness data from Microsoft Defender, monitors Defender scans read-only from the event log, starts/cancels Quick and Full scans and updates security intelligence through real UAC elevation prompts with explicit consent, assesses protection health transparently, and keeps persistent scan/threat/action history. AegisAV never modifies Defender settings or removes threats automatically.

## Implemented pages

- **Dashboard** — overall status, real-time protection, cloud-delivered protection, tamper protection, security intelligence, engine/platform versions, running mode, Defender flags, last scan timestamps, and Core connection state. Explicit Refresh forces a fresh Defender query.
- **Protection** — Defender engine/service state, running mode, real-time components (behavior monitoring, IOAV, network inspection), cloud & sample submission settings with raw values (`MAPSReporting`, `CloudBlockLevel`, `SubmitSamplesConsent`), PUA and network protection (`PUAProtection`, `EnableNetworkProtection`), tamper protection, and an "Open Windows Security" button for changes.
- **Scan** — real scan state from Defender's event log (own, external, scheduled, paused), client-side elapsed timer with no fabricated percentage, Start Quick/Full Scan and Cancel with explicit confirmation dialogs + real UAC elevation, honest notices for UAC decline/errors/timeouts, access-limitation guidance with "Open Windows Security", and persistent scan history with paging (SQLite).
- **Threat Center** — cached read-only snapshot of Defender threats and detections (`MSFT_MpThreat` / `MSFT_MpThreatDetection`), honest background refresh (the query can take minutes on large histories; 900 s timeout), summary tiles, "only active" filter, paginated threats and detections, per-threat drill-down, raw Defender IDs alongside conservative labels, and remediation guidance via Windows Security.
- **Smart Protection** — transparent health assessment (7 weighted factors, deterministic 0–100 score and band, recommendations, honest `unknown` when data is missing), unresolved-threat / remediation tracking, and consented security-intelligence update with before/after verification of signature version and update time.
- **Action Center** — durable local audit trail of every sensitive operation AegisAV initiates (scan start/cancel, signature update) with honest status (`pending`/`succeeded`/`failed`/`declined`), outcome, error code, and reversibility.
- **Updates** — security intelligence version/freshness, engine/platform versions, recent scan activity, and scan/restart flags, with a note that Defender's own update mechanism handles updates.
- **Settings** — theme (System/Light/Dark) persisted by Core in `%LOCALAPPDATA%\AegisAV\settings.json`.

Other navigation entries (Application Recovery, History, Reports) remain disabled and are planned for later phases. Defender Offline Scan is deliberately not offered yet (it requires a restart and cannot be cancelled; planned for Emergency Cleanup with explicit consent).

## Architecture

- `src/AegisAV.App` — WinUI 3 (Windows App SDK 1.7) desktop app, MVVM, Mica backdrop, NavigationView shell. `DefenderStore` shares the Defender overview between pages, `ScanStore` shares scan status and applies `scan.status` push events; `CoreClient` handles the IPC process lifecycle.
- `src/AegisAV.Contracts` — UI-independent IPC contracts (protocol v5: requests, responses, models, errors, scan/threat/smart/action contracts) using `System.Text.Json`.
- `src/aegis-core` — Rust Core process. Newline-delimited JSON over stdin/stdout (`--stdio`); all logs go to stderr. Defender data is read with fixed, allowlisted, read-only PowerShell scripts (`Get-MpComputerStatus` + selected `Get-MpPreference` fields; `Get-CimInstance` threat snapshot; event-log monitor) with hard timeouts, process cleanup, single-flight coordination, and caches. SQLite (`rusqlite` bundled, `%LOCALAPPDATA%\AegisAV\aegis.db`, schema v3) stores scan history, threat snapshot, and actions. The `scan` module drives the scan state machine and launches `aegis-core.exe --elevated-scan <start-quick|start-full|cancel|update-signatures>` via `ShellExecuteExW("runas")` after explicit user consent; the elevated helper runs fixed `MpCmdRun.exe` arguments or the fixed `Update-MpSignature` script only. `smart` computes the health assessment and orchestrates signature updates with verification.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/API-CONTRACTS.md](docs/API-CONTRACTS.md), [docs/SECURITY.md](docs/SECURITY.md), [docs/SCAN-CAPABILITY-PROBE.md](docs/SCAN-CAPABILITY-PROBE.md), [docs/SCAN-MANAGER-DESIGN.md](docs/SCAN-MANAGER-DESIGN.md), and [docs/ROADMAP.md](docs/ROADMAP.md).

## Build

Requirements (present on the development machine):

- Windows 11, .NET SDK 10
- Windows App SDK 1.7 (NuGet cache) and Windows App Runtime 1.7 (installed)
- GNU Rust toolchain at `%USERPROFILE%\.rustup\toolchains\stable-x86_64-pc-windows-gnu` (used with `rust-lld` and `link-self-contained=yes` via `.cargo/config.toml`)

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\run.ps1
```

Tests (run from the repository root; 125 unit + 21 integration tests):

```powershell
$env:Path = "$env:USERPROFILE\.rustup\toolchains\stable-x86_64-pc-windows-gnu\bin;$env:Path"
cargo test
```

The integration tests only use read-only endpoints and invalid-parameter rejection (including `threats.*` reads, `actions.list`, `smart.get_health`/`get_update_status`, and invalid `smart.update_signatures` requests). They never trigger a real UAC prompt, real scan, real cancellation, or real signature update. Live-environment checks that need Defender scan history/events are gated by `AEGIS_REQUIRE_LIVE_DEFENDER=1`.

Rust workspace / IDE tooling: the repository root has a `Cargo.toml` workspace (`members = ["src/aegis-core"]`, `resolver = "2"`) and `.cargo/config.toml` keeps `target-dir = "src/aegis-core/target"` so existing build paths are unchanged. `rust-analyzer` 1.99.1 (matching the GNU toolchain) is installed as a rustup component and the official `rust-analyzer-lsp@claude-plugins-official` plugin is enabled for Claude Code.

The WinUI project sets `EnablePriGenTooling=false`, `EnableCoreMrtTooling=false`, and `EnableMsixTooling=true` so it uses the Windows App SDK's bundled Msix/PRI build tasks; the legacy Visual Studio-dependent AppxPackage tasks are not installed on this machine.

Build note: the Windows App SDK 1.7 XAML compiler exits with code 1 and no diagnostics on certain malformed XAML (for example, a property element such as `<Grid.RowDefinitions>` placed after a content child, or any C# compile error in the project). Keep property elements before content children, and make sure C# compiles when investigating MSB3073.

## Security guardrails (current phase)

- No Defender configuration changes, exclusions, quarantine operations, remediation, or startup modifications. Scan control only starts/cancels Quick and Full scans through Defender's own `MpCmdRun.exe`; Defender performs any threat actions under its own settings.
- Both PowerShell scripts (overview query and event-log monitor) are fixed compile-time constants; no user input is ever interpolated into them. No arbitrary command execution from the UI; IPC methods are a fixed allowlist.
- Core and UI stay unelevated. Starting or cancelling a scan happens only in a single-purpose elevated helper launched via a real UAC prompt after an explicit confirmation dialog and the literal `consent: true` parameter; declining UAC starts nothing and is never retried automatically. No UAC bypass, no stored credentials.
- Scan state is reported only from Defender's event log; there is no percentage progress. Cancellation is reported stopped only on Defender's stopped/finished events; timeouts and failures are shown honestly.
- Signature updates run only through the consented UAC helper (`Update-MpSignature` fixed script); AegisAV verifies the result by re-reading Defender's signature version and update time and reports unchanged/failed verification honestly.
- Threat Center is read-only: it never removes, quarantines, allows, or restores anything. Defender's slow WMI provider is queried only by a background refresh with a 900 s timeout; page reads use the local SQLite snapshot.
- Unavailable data is shown as unavailable; no fabricated security values. Health factors score missing data as `unknown` (0) rather than healthy.
- "Open Windows Security" only launches the official Windows Security app; AegisAV does not change settings itself.

## Known limitations

- Scan percentage progress is not available from Windows APIs; the UI shows state + elapsed time only.
- Cancellation is best-effort (`MpCmdRun.exe -Scan -Cancel`); pause/resume control, custom-path scans, and Offline Scan are not offered in this phase (offline scan is planned for Emergency Cleanup with explicit consent).
- Live UAC / real scan / real cancel / real signature-update behavior is pending a separate approved manual test; automated tests cover the state machine, health/update orchestration, monitor, storage, IPC validation, and UI with fake/read-only inputs only. Threat Center refresh was verified live read-only (real 1,232-row/2,479-detection Defender store; 61 unique threats after deduplication).
- No Emergency Cleanup, Application Recovery, Startup Isolation, Notification Manager, desktop notifications, or Reports yet (later phases); Action Center is read-only (no undo operations yet).
- Update history/results/errors are not collected yet; the Updates page reports Defender's current freshness and version state only.
- App is unpackaged and framework-dependent on Windows App Runtime 1.7; MSIX packaging is planned for the release phase.
- C# UI/ViewModel automated tests are not set up yet (Rust Core tests cover IPC, parsing, caching, settings, scan state machine, event monitor, storage, and helper logic).
