# AegisAV

A lightweight, modern Windows Defender management and recovery application built with WinUI 3 and Rust.

Current status: **Phase 5 — Scan Manager** (automated tests and UI verified; live UAC/scan test pending separate approval). The app reads live protection, configuration, and update freshness data from Microsoft Defender, monitors Defender scans read-only from the event log, can start/cancel Quick and Full scans through a real UAC elevation prompt with explicit consent, and keeps persistent scan history. AegisAV never modifies Defender settings.

## Implemented pages

- **Dashboard** — overall status, real-time protection, cloud-delivered protection, tamper protection, security intelligence, engine/platform versions, running mode, Defender flags, last scan timestamps, and Core connection state. Explicit Refresh forces a fresh Defender query.
- **Protection** — Defender engine/service state, running mode, real-time components (behavior monitoring, IOAV, network inspection), cloud & sample submission settings with raw values (`MAPSReporting`, `CloudBlockLevel`, `SubmitSamplesConsent`), PUA and network protection (`PUAProtection`, `EnableNetworkProtection`), tamper protection, and an "Open Windows Security" button for changes.
- **Scan** — real scan state from Defender's event log (own, external, scheduled, paused), client-side elapsed timer with no fabricated percentage, Start Quick/Full Scan and Cancel with explicit confirmation dialogs + real UAC elevation, honest notices for UAC decline/errors/timeouts, access-limitation guidance with "Open Windows Security", and persistent scan history with paging (SQLite).
- **Updates** — security intelligence version/freshness, engine/platform versions, recent scan activity, and scan/restart flags, with a note that Defender's own update mechanism handles updates.
- **Settings** — theme (System/Light/Dark) persisted by Core in `%LOCALAPPDATA%\AegisAV\settings.json`.

Other navigation entries (Smart Protection, Threat Center, Application Recovery, Action Center, History, Reports) remain disabled and are planned for later phases. Defender Offline Scan is deliberately not offered in this phase (it requires a restart and cannot be cancelled; planned for Emergency Cleanup with explicit consent).

## Architecture

- `src/AegisAV.App` — WinUI 3 (Windows App SDK 1.7) desktop app, MVVM, Mica backdrop, NavigationView shell. `DefenderStore` shares the Defender overview between pages, `ScanStore` shares scan status and applies `scan.status` push events; `CoreClient` handles the IPC process lifecycle.
- `src/AegisAV.Contracts` — UI-independent IPC contracts (protocol v3: requests, responses, models, errors, scan contracts) using `System.Text.Json`.
- `src/aegis-core` — Rust Core process. Newline-delimited JSON over stdin/stdout (`--stdio`); all logs go to stderr. Defender data is read with one fixed, allowlisted, read-only PowerShell query (`Get-MpComputerStatus` + selected `Get-MpPreference` fields) with a hard timeout, process cleanup, single-flight coordination, and a 5-second cache. The `scan` module monitors Defender's Operational event log (fixed PowerShell monitor script), drives the scan state machine, persists history in SQLite (`rusqlite` bundled, `%LOCALAPPDATA%\AegisAV\aegis.db`), and launches `aegis-core.exe --elevated-scan <start-quick|start-full|cancel>` via `ShellExecuteExW("runas")` after explicit user consent. The elevated helper runs fixed `MpCmdRun.exe` arguments only.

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

Tests (run from the repository root; 84 unit + 17 integration tests):

```powershell
$env:Path = "$env:USERPROFILE\.rustup\toolchains\stable-x86_64-pc-windows-gnu\bin;$env:Path"
cargo test
```

The integration tests only use read-only scan methods (`scan.get_status`, `scan.get_history`, invalid-parameter rejection, helper argument validation). They never trigger a real UAC prompt, real scan, or real cancellation; those live checks require separate explicit approval.

Rust workspace / IDE tooling: the repository root has a `Cargo.toml` workspace (`members = ["src/aegis-core"]`, `resolver = "2"`) and `.cargo/config.toml` keeps `target-dir = "src/aegis-core/target"` so existing build paths are unchanged. `rust-analyzer` 1.99.1 (matching the GNU toolchain) is installed as a rustup component and the official `rust-analyzer-lsp@claude-plugins-official` plugin is enabled for Claude Code.

The WinUI project sets `EnablePriGenTooling=false`, `EnableCoreMrtTooling=false`, and `EnableMsixTooling=true` so it uses the Windows App SDK's bundled Msix/PRI build tasks; the legacy Visual Studio-dependent AppxPackage tasks are not installed on this machine.

Build note: the Windows App SDK 1.7 XAML compiler exits with code 1 and no diagnostics on certain malformed XAML (for example, a property element such as `<Grid.RowDefinitions>` placed after a content child, or any C# compile error in the project). Keep property elements before content children, and make sure C# compiles when investigating MSB3073.

## Security guardrails (current phase)

- No Defender configuration changes, exclusions, quarantine operations, remediation, or startup modifications. Scan control only starts/cancels Quick and Full scans through Defender's own `MpCmdRun.exe`; Defender performs any threat actions under its own settings.
- Both PowerShell scripts (overview query and event-log monitor) are fixed compile-time constants; no user input is ever interpolated into them. No arbitrary command execution from the UI; IPC methods are a fixed allowlist.
- Core and UI stay unelevated. Starting or cancelling a scan happens only in a single-purpose elevated helper launched via a real UAC prompt after an explicit confirmation dialog and the literal `consent: true` parameter; declining UAC starts nothing and is never retried automatically. No UAC bypass, no stored credentials.
- Scan state is reported only from Defender's event log; there is no percentage progress. Cancellation is reported stopped only on Defender's stopped/finished events; timeouts and failures are shown honestly.
- Unavailable data is shown as unavailable; no fabricated security values.
- "Open Windows Security" only launches the official Windows Security app; AegisAV does not change settings itself.

## Known limitations

- Scan percentage progress is not available from Windows APIs; the UI shows state + elapsed time only.
- Cancellation is best-effort (`MpCmdRun.exe -Scan -Cancel`); pause/resume control, custom-path scans, and Offline Scan are not offered in this phase (offline scan is planned for Emergency Cleanup with explicit consent).
- Live UAC / real scan / real cancel behavior is pending a separate approved manual test; automated tests cover the state machine, monitor, storage, IPC validation, and UI with fake/read-only inputs only.
- No manual/automatic update orchestration, threat list, recovery, or action history yet (later phases).
- Update history/results/errors are not collected yet; the Updates page reports Defender's current freshness and version state only.
- App is unpackaged and framework-dependent on Windows App Runtime 1.7; MSIX packaging is planned for the release phase.
- C# UI/ViewModel automated tests are not set up yet (Rust Core tests cover IPC, parsing, caching, settings, scan state machine, event monitor, storage, and helper logic).
