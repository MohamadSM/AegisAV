# AegisAV

**A lightweight, modern Windows Defender management and recovery application built with WinUI 3 and Rust.**

[![CI](https://github.com/MohamadSM/AegisAV/actions/workflows/ci.yml/badge.svg)](https://github.com/MohamadSM/AegisAV/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Platform: Windows 11 x64](https://img.shields.io/badge/platform-Windows%2011%20x64-0078D4)

> **Status: 1.0.0 (Stable).** Local-only, no account, no telemetry, no cloud service. Live-verified on Windows 11 against Microsoft Defender (real Quick scan start/complete, real cancellation, real signature update with before/after verification, and a real user-scope startup isolate/restore round-trip).

AegisAV sits beside Microsoft Defender — it does not replace it. Defender stays the detection and remediation engine; AegisAV makes its state understandable and gives you careful, consented control where Windows allows it, with a durable local history of everything it does.

**Our guardrails:** automatic in protection · cautious with system changes · transparent in operation · respectful of user control.

![AegisAV Dashboard](docs/images/dashboard.png)

## What AegisAV does

| Page | What it gives you |
|---|---|
| **Dashboard** | Overall protection status, real-time/cloud/tamper protection, security intelligence version and age, engine/platform versions, Defender flags, last scan times. |
| **Protection** | Full read-only breakdown of Defender state: engine/service, real-time components, cloud & sample submission (`MAPSReporting`, `CloudBlockLevel`, `SubmitSamplesConsent`), PUA and network protection, tamper protection. |
| **Smart Protection** | Transparent 7-factor health assessment (0–100 score and band, never hides missing data), recommendations, unresolved-threat tracking, and a consented security-intelligence update with before/after signature verification. |
| **Scan** | Real scan state from Defender's event log (own, external, scheduled, paused), elapsed time with **no fabricated percentage**, consented Quick/Full scan start and best-effort cancel through a real UAC prompt, and persistent scan history. |
| **Threat Center** | Cached read-only snapshot of Defender threats and detections with honest background refresh (can take minutes on large histories), summary tiles, active-only filter, pagination and per-threat drill-down. |
| **Emergency Cleanup** | Deterministic incident level (`normal`/`watch`/`elevated`/`critical`) from protection signals, unresolved-threat analysis, high-volume handling, and guided cleanup steps. **Guidance only** — AegisAV never removes or quarantines anything. |
| **Application Recovery** | Read-only analysis that maps affected files from unresolved threats to installed applications, checks whether those files still exist, and points to Windows Security / official sources. No automatic repair or reinstall. |
| **Startup Isolation** | Lists startup entries (HKCU/HKLM Run keys and Startup folders). User-scope entries can be isolated and restored exactly from a local backup with explicit confirmation; machine-scope entries are read-only. No elevation required. |
| **Action Center** | Append-style local audit trail of every sensitive operation AegisAV initiates (scan start/cancel, signature update, startup disable/restore) with honest status (`pending`/`succeeded`/`failed`/`declined`), outcome and error code. |
| **History & Alerts** | One correlated local feed of recent Defender detections, scan history and recorded actions, with current-file verification (present/missing) for detections. No desktop notifications or cloud service. |
| **Updates** | Security intelligence freshness, engine/platform versions, recent scan activity and scan/restart flags. |
| **Reports** | Local runtime/storage diagnostics and on-demand Markdown or JSON snapshot reports (health, factors, recommendations, unresolved threats, recent scans/actions) that you save or copy yourself. |
| **Settings** | System/Light/Dark theme stored locally, plus app/Core version and local data information. |

### Verified screenshots

Real captures of the running application against Windows Defender on Windows 11 (1.0.0 release build):

| | |
|---|---|
| ![Smart Protection](docs/images/smart-protection.png) Smart Protection — transparent factor breakdown | ![Threat Center](docs/images/threat-center.png) Threat Center — cached Defender snapshot |
| ![Scan](docs/images/scan.png) Scan — real state, no percentage | ![Emergency Cleanup](docs/images/emergency-cleanup.png) Emergency Cleanup — guidance only |
| ![Application Recovery](docs/images/application-recovery.png) Application Recovery — read-only analysis | ![Reports](docs/images/reports.png) Reports — local diagnostics and export |

More: [Protection](docs/images/protection.png) · [Updates](docs/images/updates.png) · [Settings](docs/images/settings.png) · [Action Center](docs/images/action-center.png)

## Architecture

```mermaid
flowchart LR
  UI["AegisAV.App<br/>WinUI 3 · C# · MVVM"] <-->|"NDJSON IPC over stdin/stdout<br/>protocol v7 · 25 allowlisted methods"| Core["aegis-core<br/>Rust · single process"]
  Core -->|"fixed read-only PowerShell scripts<br/>timeouts · output caps · kill on exit"| Defender["Microsoft Defender<br/>Get-MpComputerStatus · Get-MpPreference<br/>Operational event log · MSFT_MpThreat"]
  Core -->|"ShellExecuteExW runas + consent:true"| Helper["aegis-core --elevated-scan<br/>MpCmdRun.exe · Update-MpSignature"]
  Core <-->|"WAL · schema v4"| DB[("SQLite aegis.db<br/>scans · threats · actions · isolations")]
  Core <-->|"read-only + user-scope writes"| Startup["Startup locations<br/>HKCU/HKLM Run · Startup folders"]
```

- **`src/AegisAV.App`** — WinUI 3 (Windows App SDK 1.7) desktop app, C#/.NET 10, MVVM with CommunityToolkit.Mvvm, Mica backdrop, NavigationView shell. `CoreClient` supervises the Core process and IPC; `DefenderStore`/`ScanStore` share live state across pages.
- **`src/AegisAV.Contracts`** — UI-independent wire contracts (protocol v7: requests, models, errors).
- **`src/aegis-core`** — Rust Core process. Owns Defender integration, PowerShell invocation, elevation helper, SQLite storage, health/emergency/recovery logic, reports, and structured logging (stderr only; stdout is protocol-only).

**Stack:** WinUI 3 · Windows App SDK 1.7 · .NET 10 · C# 13 · CommunityToolkit.Mvvm 8.4 · Rust (edition 2021) · serde · rusqlite (bundled SQLite, WAL) · NDJSON IPC · GitHub Actions CI/release.

Deeper reading: [Architecture](docs/ARCHITECTURE.md) · [IPC API Contracts (v7)](docs/API-CONTRACTS.md) · [Security model](docs/SECURITY.md) · [Roadmap](docs/ROADMAP.md) · [Threat Center notes](docs/THREAT-CENTER.md) · [Scan Manager design](docs/SCAN-MANAGER-DESIGN.md) · [Scan capability probe](docs/SCAN-CAPABILITY-PROBE.md) · [Building](docs/BUILDING.md).

## Installation

### Option A — Portable release (recommended)

1. Download `AegisAV-<version>-win-x64.zip` (and `.sha256`) from [Releases](https://github.com/MohamadSM/AegisAV/releases).
2. Verify the SHA-256 checksum, then extract the zip to any folder.
3. Requirements: Windows 11 x64 (build 19041 or later), the [.NET 10 Desktop Runtime](https://dotnet.microsoft.com/download/dotnet/10.0), and the [Windows App Runtime 1.7 (x64)](https://learn.microsoft.com/windows/apps/windows-app-sdk/downloads).
4. Run `AegisAV.App.exe`.

The app is portable and unpackaged: no installer and no admin rights are needed to run it. Local data lives in `%LOCALAPPDATA%\AegisAV` (`aegis.db`, `settings.json`, `startup-backup/`); delete the extracted folder and that data folder to remove it completely.

### Option B — Build from source

Requirements:

- Windows 11 x64 with .NET SDK 10
- Rust toolchain (stable). The development machine uses `stable-x86_64-pc-windows-gnu` with `rust-lld` (configured in `.cargo/config.toml`); on GitHub's Windows runners the default MSVC toolchain works unchanged.
- Windows App Runtime 1.7 installed to run the app

```powershell
git clone https://github.com/MohamadSM/AegisAV.git
cd AegisAV

# Debug build (Rust core + WinUI app, copies core next to the app)
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\run.ps1

# Release build + portable zip + SHA-256 in artifacts\
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build-release.ps1

# Tests (from the repository root)
cargo fmt --all -- --check
cargo clippy --manifest-path src/aegis-core/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path src/aegis-core/Cargo.toml
```

See [docs/BUILDING.md](docs/BUILDING.md) for toolchain details, test gating (`AEGIS_REQUIRE_LIVE_DEFENDER=1`), and known WinUI/XAML compiler pitfalls.

## Safety and privacy

- **Read-only by default.** Defender state, threat snapshots, scan events, installed apps, and startup inventory are read with fixed, allowlisted, read-only PowerShell scripts or Win32 read APIs. No user input is ever interpolated into a script, and there is no arbitrary command execution.
- **Elevation only when you ask for it.** Starting/cancelling a scan and updating signatures launch a single-purpose helper (`aegis-core.exe --elevated-scan start-quick|start-full|cancel|update-signatures`) via `ShellExecuteExW("runas")` — a real Windows UAC prompt — only after an explicit confirmation dialog and the literal `consent: true` parameter. Declining UAC is a normal, recorded outcome. No UAC bypass, no stored credentials, no service or scheduled task.
- **Never silent system changes.** AegisAV never changes Defender settings, exclusions, policies, or quarantine; never removes, quarantines, allows, or restores threats; never repairs or reinstalls applications; and never touches machine-scope startup entries. Emergency Cleanup and Application Recovery are guidance and analysis only.
- **Reversible startup isolation.** Only user-scope entries (HKCU Run values, files in your Startup folder) can be isolated. The original registry value + kind or file is backed up under `%LOCALAPPDATA%\AegisAV\startup-backup\` first, every change is recorded in Action Center, and restore refuses (`conflict`) instead of overwriting if the original target already exists.
- **Local-only data.** No account, no telemetry, no network calls. Reports and exports are generated locally and saved only where you choose; the UI warns that reports can contain threat names and local paths.
- **Honest reporting.** Missing data is shown as unknown/unavailable and scores 0 in health — never as healthy. Scan progress has no percentage because Windows does not expose one. Timeouts, declined UAC, failed verification, and pending actions after a crash are displayed as they are.

Full details: [SECURITY.md](SECURITY.md) and [docs/SECURITY.md](docs/SECURITY.md). To report a vulnerability privately, use GitHub's security advisory feature — please do not open a public issue.

## Testing and CI

- **175 Rust tests** (151 unit + 24 integration) cover storage/migrations, IPC parsing and strict validation, settings persistence, Defender overview parsing/caching, scan event parsing, the scan state machine, event-log monitor, elevation helper argument/exit-code logic, threat snapshot parsing/dedupe, smart health and update orchestration, emergency levels, startup isolation with an injected fake backend, recovery mapping, the notification feed, diagnostics, reports, and IPC contract checks.
- **Live verification (2027-01-01, Windows 11, real Microsoft Defender):** Quick scan started from the Scan page with UAC approval and completed; a second Quick scan was started and cancelled (UAC ×2) with Defender reporting "Aborted by the client"; a signature update ran in the elevated helper and was verified 1.469.72.0 → 1.469.74.0; UAC-declined attempts were recorded as `declined`/`elevation_cancelled`; a disposable user-scope HKCU Run value was isolated and restored exactly (backup in SQLite, real startup entries untouched). Details are in `CHANGELOG.md` and `PROJECT-STATUS.md`.
- Integration tests **never** run a real scan, real cancel, UAC prompt, signature update, or startup mutation — they use read-only endpoints and invalid-request rejection only. Live-environment checks are gated by `AEGIS_REQUIRE_LIVE_DEFENDER=1`.
- [`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs on every push/PR: `cargo fmt --check`, `cargo clippy -D warnings`, `cargo test`, `cargo audit` dependency vulnerability check, `dotnet list package --vulnerable`, and a Release WinUI build.
- [`.github/workflows/release.yml`](.github/workflows/release.yml) runs on version tags (`v*`): builds and tests, produces `AegisAV-<version>-win-x64.zip` + `.sha256`, and publishes a GitHub Release with the artifact and notes.

## Roadmap

| Phase | Scope | Status (1.0.0) |
|---|---|---|
| 0 | Environment and capability inspection | Done |
| 1 | Foundation: WinUI 3 shell, Rust Core, NDJSON IPC, themes, settings | Done |
| 2 | GitHub repository, CI/CD, release pipeline, documentation | Done — public repository, CI, GitHub Release workflow |
| 3 | GitHub profile README | Done — profile README published |
| 4 | Defender read-only overview, Protection & Updates pages | Done |
| 5 | Scan Manager (monitor, Quick/Full start & cancel, history) | Done — live-verified: Quick scan start/complete, cancel, declined UAC |
| 6 | Threat Center | Done, live-verified read-only |
| 7 | Smart Protection (health assessment, consented signature update + verification) | Done — live-verified signature update (1.469.72.0 → 1.469.74.0), declined UAC |
| 8 | Emergency Cleanup (incident levels, guidance, high-volume handling) | Done (backend + UI, tested) |
| 9 | Application Recovery (affected-file → app mapping, integrity check) | Done read-only/guided (automatic repair not implemented by design) |
| 10 | Startup Isolation (inventory, user-scope isolate/restore) | Done user-scope (machine-scope read-only) |
| 11 | Notification Manager (correlated local feed, current-file verification) | Done in-app feed (no desktop toasts) |
| 12 | Stability Manager (bounds, timeouts, caches, paging, crash resilience) | Done (documented in ARCHITECTURE.md) |
| 13 | Action Center (audit trail, outcomes, startup actions) | Done |
| 14 | Settings, Reports, packaging, security audit, release | Done — 1.0.0 Stable released with portable zip + SHA-256 |

Remaining items and known limitations are tracked in `CHANGELOG.md`, `PROJECT-STATUS.md`, and GitHub issues.

## Known limitations

- **Live verification was performed on one Windows 11 machine** (real UAC scan start/complete/cancel, real signature update with verification, real user-scope startup isolate/restore, declined-UAC handling). Other Windows editions/Defender versions are expected to behave the same through the same fixed interfaces but are not individually verified.
- **Offline Scan and custom-path scan start are not offered.** Offline scan reboots into a separate environment and cannot be cancelled; custom-path scanning is not exposed.
- Scan progress percentage, pause/resume control, and custom scans are not available; cancellation is best-effort and confirmed only by Defender's own events.
- **Machine-scope startup entries are read-only.** Disabling HKLM Run or all-users Startup entries would require administrator rights and is not implemented.
- **Application Recovery is read-only/guided.** No automatic repair, reinstall, or file replacement is performed.
- **Emergency Cleanup is guidance only.** No automatic remediation or cleanup is performed.
- **No desktop toast notifications** and no background tray agent; History & Alerts is an in-app feed.
- Defender's threat WMI provider is slow and variable (measured 221 s – 3 m 41 s for a full snapshot on the development machine); snapshots are refreshed only on demand in the background and read from SQLite.
- If Core crashes mid-operation, pending action rows remain `pending` in Action Center (no silent rewrite).
- The app is unpackaged and framework-dependent on the .NET 10 Desktop Runtime and Windows App Runtime 1.7; MSIX packaging is not provided in this release.
- Automated tests cover the Rust Core; the WinUI layer is verified by build cleanliness and manual/off-screen UI checks.

## Contributing

Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). Security-sensitive changes get extra scrutiny and must preserve the guardrails above.

## License

[MIT](LICENSE) © 2026 AegisAV contributors. Third-party components are listed in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
