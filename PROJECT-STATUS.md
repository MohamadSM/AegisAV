# AegisAV — Project Status

> Recovery/progress file for autonomous development. Read this first in any new session.
> Last updated: 2026-12-31 (Session 2: autonomous product completion started)

## Quick facts

- Workspace: `G:\PYTHON\PYTHON\AegisAV` (Windows 11, standard user `MohamadSM`, no admin).
- Stack: WinUI 3 (C#/.NET 10, Windows App SDK 1.7) + Rust Core (`aegis-core`, GNU toolchain 1.99.1 + rust-lld) + NDJSON IPC (protocol v3) + SQLite (`rusqlite` bundled).
- Build: `powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build.ps1` (0 warnings / 0 errors baseline).
- Tests: `cargo test` from repo root (101 tests: 84 unit + 17 integration at Phase 5 close).
- Core version: `0.5.0` (SemVer aligned with phase; see `CHANGELOG.md`).
- Live UAC / real Defender scan / real cancel / remediation: **NOT run** — require explicit user approval per action (see Security gates).

## Phase status

| Phase | Scope | Status | Notes |
|---|---|---|---|
| 0 | Environment inspection | Done | GNU toolchain, standard user, Defender data volume |
| 1 | Foundation: WinUI shell, Rust Core, IPC, themes, settings | Done | Protocol v0/v1 history |
| 2 | GitHub and documentation | **In progress (this session)** | Git initialized locally; CI, remote (private), release pipeline |
| 3 | GitHub profile | **In progress (this session)** | Prepare locally; publish only after user approval |
| 4 | Defender integration (read-only overview) | Done | IPC v2, Protection/Updates pages |
| 5 | Scan Manager | Implemented; verified with automated tests + read-only UI; live UAC/scan test pending approval | 101 tests at close |
| 6 | Threat Center | In progress | Probe + implement read-only threat/detection inventory |
| 7 | Smart Protection | Planned | Health assessment, update orchestration+verification, scan recommendation, remediation tracking |
| 8 | Emergency Cleanup | Planned | Incident state machine, high-volume handling, unresolved threat analysis |
| 9 | Application Recovery | Planned | Affected-file → app mapping, integrity check, consented repair, verification |
| 10 | Startup Isolation | Planned | Startup inventory, snapshot, selective isolation, exact restoration |
| 11 | Notification Manager | Planned | Event correlation, dedup, current-file verification |
| 12 | Defender Stability Manager | Planned | Bounded queues, virtualization, resource limits, crash resilience, perf metrics |
| 13 | Action Center | Planned | Persistent action records, approvals, reversibility, recovery tracking |
| 14 | Settings, Reports, packaging, audit, release | Planned | Reports export, installer/portable release, CI/CD, security audit, RC |

## Implemented capabilities (as of Phase 5)

- Read-only Defender overview (`defender.get_overview`, IPC v2/v3): status, selected preferences, 5 s cache, force refresh, single-flight.
- Scan Manager (`scan.*` IPC v3): read-only event-log monitoring (own/external/scheduled/paused scans), start Quick/Full via explicit consent + real UAC helper (`--elevated-scan`), best-effort cancel, SQLite scan history with paging, honest notices/timeouts, no percentage progress.
- UI pages: Dashboard, Protection, Scan, Updates, Settings (theme). Mica backdrop.
- Docs: README, ARCHITECTURE, SECURITY, API-CONTRACTS (v3), ROADMAP, SCAN-CAPABILITY-PROBE, SCAN-MANAGER-DESIGN, LICENSE (MIT).

## Integrated autonomous plan (Phases 6–14)

Order chosen by dependency and risk:

1. **Phase 6 — Threat Center**: probe `Get-MpThreat`/`Get-MpThreatDetection`/CIM latency; Core `threats` module with bounded snapshot + SQLite cache; IPC `threats.get_overview`/`threats.list`; Threat Center page (filters, details, honest slow-query handling). No remediation without consent.
2. **Phase 7 — Smart Protection**: transparent health assessment from real signals; signature update via consented elevated helper action + before/after verification; scan recommendation (Quick/Full) from real ages/overdue; Smart Protection page.
3. **Phase 13 — Action Center foundation** (early because Phases 7–10 record actions): SQLite `actions` table, Core action recorder, `actions.list`, Action Center page; every sensitive operation recorded with honest status + reversibility.
4. **Phase 8 — Emergency Cleanup**: incident state machine from real signals (active threats, RTP/tamper, scan/signature staleness), unresolved-threat view, high-volume bounded queries, guided actions (consented scan/update/Windows Security).
5. **Phase 9 — Application Recovery**: affected files from detections → app mapping (uninstall registry, read-only), integrity checks (existence/Authenticode), guided/consented repair path (winget when available) with post-verification.
6. **Phase 10 — Startup Isolation**: startup inventory (HKCU/HKLM Run keys + Startup folders), snapshot, selective disable with consent (user-level full support; machine-level via elevated helper only if safely fixed), exact restore, Action Center records.
7. **Phase 11 — Notification Manager**: correlate/dedup Defender detections + scan/update/action events; current-file verification; bounded notification store + UI.
8. **Phase 12 — Stability Manager**: bounded queues/caches, list virtualization, query timing metrics, crash resilience, perf panel/telemetry (local).
9. **Phase 14 — Settings/Reports/packaging/release**: settings expansion, local report export (Markdown/JSON), portable release build, versioning (1.0.0-rc.1), CHANGELOG, docs, GitHub Actions CI/release, security audit, screenshots, SECURITY/CONTRIBUTING/CODE_OF_CONDUCT, issue/PR templates, milestones/issues.
10. **GitHub & profile**: private repo push, CI validation, prepare profile README locally; report to user before making AegisAV public or publishing profile.

## Test status

- Rust: 84 unit + 17 integration = **101 passing** (baseline; updated after each phase).
- WinUI: build 0 warnings / 0 errors (baseline).
- C# automated tests: none yet (candidate: add xUnit test project for pure formatting/view-model logic if packages available offline).
- Live-sensitive tests: never run automatically (UAC, real scan, cancel, remediation, registry/startup changes on real system).

## Known issues / notes

- Live UAC elevation + `MpCmdRun.exe` elevated behavior + `ShellExecuteEx` cross-elevation handle remain unverified pending user approval (design doc §13.4).
- CI live-environment tests must tolerate runners without Defender scan history/events (gate strict live assertions by env var).
- Windows App SDK 1.7 XAML compiler gotcha: property elements before children; C# errors cause silent MSBX3073.
- rusqlite bundled compiles with LLVM-MinGW gcc (already verified).
- App is unpackaged/framework-dependent; portable ZIP release is the pragmatic artifact; MSIX needs signing certificate (document).
- GitHub CLI keyring handle shows `mohamadsm313m-prog` but API identity is `MohamadSM` (id 242466135). Git commits use repo-local noreply email `242466135+MohamadSM@users.noreply.github.com`.
- No GitHub `user` profile-edit token scope; profile README repository approach used (repo `MohamadSM/MohamadSM`).

## Security gates (require explicit user approval)

- Real Defender scan start/cancel, UAC elevation, remediation/quarantine/removal, Defender/Windows security settings changes, destructive ops.
- Making the first public release (visibility change) and publishing GitHub profile content — report and get approval first.
- Never make existing private repos (`vexar`) public without permission; never delete other repos' data.

## Next step

Phase 6: probe Defender threat APIs latency and design storage/IPC/UI for Threat Center.
