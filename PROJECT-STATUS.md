# AegisAV — Project Status

> Recovery/progress file for autonomous development. Read this first in any new session.
> Last updated: 2027-01-01 (Session 2: Phase 6 + Phase 7 + Action Center foundation delivered)

## Quick facts

- Workspace: `G:\PYTHON\PYTHON\AegisAV` (Windows 11, standard user `MohamadSM`, no admin).
- Stack: WinUI 3 (C#/.NET 10, Windows App SDK 1.7) + Rust Core (`aegis-core`, GNU toolchain 1.99.1 + rust-lld) + NDJSON IPC (protocol v5) + SQLite (`rusqlite` bundled, schema v3: `scan_runs`, `threat_snapshot_meta`, `threats`, `threat_detections`, `actions`).
- Build: `powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build.ps1` (0 warnings / 0 errors baseline).
- Tests: `cargo test` from repo root — **146 tests** (125 unit + 21 integration) passing, zero warnings.
- Core/App version: `0.7.0` (SemVer aligned with phase; see `CHANGELOG.md`).
- Git: local repo initialized on `main`; first commit `e5779d5` (Phase 5 baseline). Repo-local identity `MohamadSM <242466135+MohamadSM@users.noreply.github.com>`. No GitHub remote yet.
- Live UAC / real Defender scan / real cancel / real signature update / remediation: **NOT run** — require explicit user approval per action. Threat Center refresh WAS verified live read-only.

## Phase status

| Phase | Scope | Status | Notes |
|---|---|---|---|
| 0 | Environment inspection | Done | GNU toolchain, standard user, Defender data volume |
| 1 | Foundation: WinUI shell, Rust Core, IPC, themes, settings | Done | Protocol history v0/v1 |
| 2 | GitHub and documentation | **In progress** | Local git + docs; remote (private), CI, release workflow, screenshots, templates next |
| 3 | GitHub profile | **In progress** | Prepare locally; publish only after user approval |
| 4 | Defender integration (read-only overview) | Done | IPC v2, Protection/Updates pages |
| 5 | Scan Manager | Implemented; automated tests + read-only UI; live UAC/scan test pending approval | 101 tests at close |
| 6 | Threat Center | **Done** (live-verified read-only) | Real Defender store: 1,232 rows → 61 unique threats, 2,479 detections; query 221 s–3 m 41 s; 900 s timeout |
| 7 | Smart Protection | **Implemented** (automated tests + read-only UI verified); live UAC/update pending approval | Health assessment 90/100 on real data; verified signature update orchestration + verification |
| 8 | Emergency Cleanup | Next | Incident state machine, high-volume handling, unresolved threat analysis |
| 9 | Application Recovery | Planned | Affected-file → app mapping, integrity check, consented repair, verification |
| 10 | Startup Isolation | Planned | Startup inventory, snapshot, selective isolation, exact restoration |
| 11 | Notification Manager | Planned | Event correlation, dedup, current-file verification |
| 12 | Defender Stability Manager | Planned | Bounded queues, virtualization, resource limits, crash resilience, perf metrics |
| 13 | Action Center | **Foundation done** | SQLite `actions` + `actions.list` + ActionCenterPage + scan/update hooks; reversal flows arrive with their phases |
| 14 | Settings, Reports, packaging, audit, release | Planned | Reports export, portable release, CI/CD, security audit, RC |

## Implemented capabilities

- **Dashboard / Protection / Updates / Settings** (read-only Defender overview IPC v2 semantics, 5 s cache, single-flight, themes).
- **Scan Manager (Phase 5)**: read-only event-log monitoring (own/external/scheduled/paused), consented UAC helper for Quick/Full start + best-effort cancel, SQLite scan history paging, honest notices/timeouts, no percentage.
- **Threat Center (Phase 6)**: cached snapshot + background refresh (`MSFT_MpThreat`/`MSFT_MpThreatDetection`, 900 s timeout, 64 MiB cap), tolerant/flattening parser, dedupe by ThreatID/DetectionID, SQLite v2 tables, `threats.get_overview/refresh/list/list_detections` + `threats.status`, ThreatCenterPage with summary tiles, only-active filter, paged lists, per-threat drill-down, raw IDs + conservative labels, Windows Security guidance.
- **Smart Protection (Phase 7)**: `smart.get_health` (7 weighted factors → score/band, recommendations, unresolved threats, unknown-not-healthy), `smart.get_update_status`, `smart.update_signatures {consent:true}` (UAC helper action `update-signatures` running fixed `Update-MpSignature` script, 180 s timeout, exit code 15), before/after signature verification, `smart.update_status` events, SmartProtectionPage with consent dialog.
- **Action Center (Phase 13 foundation)**: `actions` table, `ActionLog`, `actions.list`, ActionCenterPage; scan start/cancel and signature-update actions recorded (`pending`/`succeeded`/`failed`/`declined`, outcome, error code, reversible, undo info).

## Live verification results (2026-12-31 / 2027-01-01)

- **Threat refresh (real, read-only)**: completed in 221 s and 3 m 41 s on different runs; 1,232 raw threat rows → **61 unique threats**; 2,479 detections; 0 active; 10 executed; 841 detections with `ActionSuccess=false`. Persistent snapshot stored in a temp data dir; UI verified via QA copy (Threat Center loaded snapshot, Smart Protection 90/100 "Needs attention", Action Center empty).
- **Bugs found live and fixed**: PowerShell `Get-Resources` produced nested arrays → flat arrays in script + parser flattens nested arrays defensively; duplicate ThreatID rows → parser dedupes and merges resources, detections dedupe by uppercase DetectionID, SQLite uses `INSERT OR REPLACE`; timeout raised 420 → 900 s after measuring provider latency.
- **UI verification without stealing focus**: off-screen `PrintWindow` captures + UI Automation selection were used while the user worked in VS Code (no mouse/keyboard stealing).

## Test status

- Rust: **146 passing** (125 unit + 21 integration), zero warnings. (`cargo test`)
- WinUI: build 0 warnings / 0 errors (`scripts/build.ps1` or `dotnet build`).
- Integration tests never call valid `scan.start`, `scan.cancel`, `smart.update_signatures`, or the elevated helper with valid actions (invalid params only; helper invalid args exit 20). Live checks gated by `AEGIS_REQUIRE_LIVE_DEFENDER=1`.
- Live-sensitive operations never run automatically.

## Known issues / notes

- Live UAC elevation + `MpCmdRun.exe` elevated behavior + `ShellExecuteEx` cross-elevation handle + `Update-MpSignature` elevated behavior remain unverified pending user approval (design doc §13.4 + Phase 7 update flow).
- Defender threat provider latency is highly variable (221 s–505 s observed for full snapshot); always background + cached + 900 s timeout.
- Action rows stay `pending` if Core crashes mid-operation (honest; no silent rewrite).
- App is unpackaged/framework-dependent; portable ZIP release planned; MSIX needs signing certificate (document).
- GitHub CLI keyring handle shows `mohamadsm313m-prog` but API identity is `MohamadSM` (id 242466135); token scopes: gist, read:org, repo, workflow (no `user`).
- Existing GitHub repos: QuickLook (fork), segah (fork), CoinHuntAR, NeonShooter (public), vexar (private — never make public without permission). No profile README repo.

## Security gates (require explicit user approval)

- Real Defender scan start/cancel, UAC elevation, real signature update, remediation/quarantine/removal, Defender/Windows security settings changes, destructive ops.
- Making the first public release (visibility change) and publishing GitHub profile content — report and get approval first.
- Never make existing private repos (`vexar`) public without permission; never delete other repos' data.

## Next steps

1. Phase 8 — Emergency Cleanup (incident state machine + high-volume handling + unresolved threat analysis, building on SmartHealth/unresolved query).
2. Phase 9 — Application Recovery (affected-file → app mapping, integrity check, consented repair/verification).
3. Phase 10 — Startup Isolation (inventory/snapshot/consent-based isolation/exact restore; user-level first, HKLM via approved helper design).
4. Phase 11 — Notification Manager; Phase 12 — Stability Manager; Phase 14 — Settings/Reports/packaging/release.
5. GitHub: private repo create + push, CI workflow (fmt/clippy/test/build/audit), release workflow, issue/PR templates, milestones/issues, screenshots, profile README (local), SECURITY/CONTRIBUTING/CODE_OF_CONDUCT at root; report before making public/publishing profile.
