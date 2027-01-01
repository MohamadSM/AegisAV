# AegisAV — Project Status

> Recovery/progress file for autonomous development. Read this first in any new session.
> Last updated: 2027-01-01 (Session 2 continued: Phases 8–14 complete, Release Candidate 1.0.0-rc.1 packaged)

## Quick facts

- Workspace: `G:\PYTHON\PYTHON\AegisAV` (Windows 11, standard user, no admin).
- Stack: WinUI 3 (C#/.NET 10, Windows App SDK 1.7) + Rust Core (`aegis-core`, GNU toolchain 1.99.1 + rust-lld locally; MSVC on CI) + NDJSON IPC (**protocol v7**, 25 allowlisted methods) + SQLite (`rusqlite` bundled, WAL, **schema v4**: `scan_runs`, `threat_snapshot_meta`, `threats`, `threat_detections`, `actions`, `startup_isolations`).
- Version: **1.0.0-rc.1** (`src/aegis-core/Cargo.toml`, `src/AegisAV.App/AegisAV.App.csproj`; `scripts/build-release.ps1` enforces they match).
- Build: `powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build.ps1` → **0 warnings / 0 errors** (Debug and Release).
- Package: `scripts\build-release.ps1` → `artifacts\AegisAV-1.0.0-rc.1-win-x64.zip` + `.sha256` (12.0 MB, 60 files; latest hash `752fa760c02487337cb8f658ff09cd45ff0f265eb1f343859067805eff08eef8`; extracted and smoke-tested — app launches, Core connects, Settings shows App/Core 1.0.0-rc.1 and protocol 7, clean close). The GitHub Release workflow rebuilds the artifact on tag push, so the CI-built hash may differ (timestamps); the attached `.sha256` always matches its zip. Local path: `G:\PYTHON\PYTHON\AegisAV\artifacts\` (gitignored).
- Rust checks: `cargo fmt --all -- --check` clean; `cargo clippy --manifest-path src/aegis-core/Cargo.toml --all-targets -- -D warnings` clean; **175 tests passing** (151 unit + 24 integration), zero warnings.
- Git: local repo on `main`; commits `e5779d5` (Phase 5 baseline), `5ad083c` (Phases 6/7/13-base), plus the Phase 8–14 RC commit. Repo-local identity `MohamadSM <242466135+MohamadSM@users.noreply.github.com>`.
- GitHub: repository `MohamadSM/AegisAV` created **private** and pushed; CI workflow status tracked in the GitHub section below. Public visibility requires owner approval.
- Live UAC / real Defender scan / real cancel / real signature update / real startup isolate-restore: **NOT run** — require explicit owner approval per action. Threat Center refresh WAS verified live read-only.

## Phase status

| Phase | Scope | Status | Notes |
|---|---|---|---|
| 0 | Environment inspection | Done | GNU toolchain, standard user, Defender data volume |
| 1 | Foundation: WinUI shell, Rust Core, IPC, themes, settings | Done | Protocol v0/v1 |
| 2 | GitHub and documentation | Done (private repo + CI/CD); public release awaits approval | README, docs, CHANGELOG, PROJECT-STATUS, .github workflows/templates, dependabot, build-release packaging |
| 3 | GitHub profile | Prepared locally; publishing awaits approval | Profile README + pinned-repo suggestions in `G:\PYTHON\PYTHON\github-profile` |
| 4 | Defender integration (read-only overview) | Done | IPC v2, Protection/Updates pages |
| 5 | Scan Manager | Implemented + automated tests + read-only UI; live UAC/scan/cancel pending approval | IPC v3; 15 s helper grace, 90 s warning, 60 s cancel timeout, 900 s threat timeout elsewhere |
| 6 | Threat Center | Done (live-verified read-only) | 1,232 rows → 61 unique threats, 2,479 detections; query 221 s–3 m 41 s; 10 executed; 841 detections `ActionSuccess=false` |
| 7 | Smart Protection | Implemented + automated tests + read-only UI verified; live UAC/update pending approval | Health 90/100 "Needs attention" on real data; consented `update-signatures` helper + verification |
| 8 | Emergency Cleanup | Done (backend + UI + tests + live read-only UI check) | Incident levels, 5 signals, guided steps only, unresolved threats ≤50, high-volume note |
| 9 | Application Recovery | Done read-only/guided (no automatic repair by design) | 415 installed apps scanned live; affected-file → app mapping; file metadata check |
| 10 | Startup Isolation | Done user-scope (HKLM/machine read-only) | Live read-only UI check: 31 entries (23 user-level, 0 isolated); disable/restore with backups, consent, actions, rollback/conflict; tested with fake backend + read-only HKCU read |
| 11 | Notification Manager | Done as in-app History & Alerts feed | Live check: 234 items, current-file verification present/missing; no desktop toasts |
| 12 | Defender Stability Manager | Done | Bounds/timeouts/caches/paging/WAL documented in ARCHITECTURE.md |
| 13 | Action Center | Done | `actions` table + `actions.list` + UI; scan start/cancel, update.signatures, startup.disable/restore recorded |
| 14 | Settings, Reports, packaging, audit, release | Done (RC) | Diagnostics, Markdown/JSON reports, Settings About/data card, portable zip, CI/CD, license audit, 1.0.0-rc.1 |

## Implemented capabilities (1.0.0-rc.1)

- **Pages (13):** Dashboard, Protection, Smart Protection, Scan, Threat Center, Emergency Cleanup, Application Recovery, Startup Isolation, Action Center, History & Alerts, Updates, Reports, Settings.
- **Core modules:** defender (overview), scan (event monitor, state machine, elevation helper incl. `update-signatures`), threats (snapshot/refresh/paging), actions (action log), smart (health + update orchestration), emergency, startup (registry FFI + backups), recovery (installed-app mapping), notifications (feed + file verification), diagnostics, reports (markdown/json), settings, storage (SQLite v4), system, ipc.
- **IPC v7 methods (25):** `system.health`, `system.shutdown`, `system.get_diagnostics`, `defender.get_overview`, `settings.get`, `settings.set_theme`, `scan.get_status`, `scan.start`, `scan.cancel`, `scan.get_history`, `threats.get_overview`, `threats.refresh`, `threats.list`, `threats.list_detections`, `actions.list`, `smart.get_health`, `smart.get_update_status`, `smart.update_signatures`, `emergency.get_status`, `startup.list`, `startup.disable`, `startup.restore`, `recovery.get_overview`, `notifications.get_feed`, `reports.generate`. Events: `core.ready`, `scan.status`, `threats.status`, `smart.update_status`.
- **Error codes added:** `not_supported`, `conflict`.

## Live verification results (2027-01-01, read-only)

- Threat refresh (real, read-only): 61 unique threats / 2,479 detections, 0 active, 10 executed, 841 failed detections; UI loaded snapshot, Smart Protection 90/100 "Needs attention", Emergency Cleanup "Elevated", History & Alerts 234 items with current-file verification, Application Recovery 415 apps scanned / 0 affected files (no unresolved active/failed-resource files), Startup Isolation 31 entries (23 user-level), Reports Markdown generated (3,578 chars), Settings About shows App/Core 1.0.0-rc.1 + protocol 7.
- Release artifact extracted and launched: Settings/Reports captured with version 1.0.0-rc.1; Core protocol 7; clean close (0 leftover processes).
- UI verification technique: off-screen `PrintWindow` + UI Automation selection (does not steal focus/mouse); screenshots in `docs/images/` are real captures from the Release build with personal paths excluded (Startup Isolation and History & Alerts screens intentionally not published because they contain local usernames/paths).

## Test status

- Rust: **175 passing** (151 unit + 24 integration), zero warnings. `cargo fmt --check` and `cargo clippy --all-targets -- -D warnings` clean.
- WinUI: Debug and Release builds 0 warnings / 0 errors.
- Integration tests never call valid `scan.start`, `scan.cancel`, `smart.update_signatures`, `startup.disable`, `startup.restore`, or the elevated helper with valid actions (invalid params only; helper invalid args exit 20). Live checks gated by `AEGIS_REQUIRE_LIVE_DEFENDER=1`.
- Automated C# tests: none (documented limitation).
- Live-sensitive operations never run automatically.

## Known issues / notes

- Live UAC elevation + `MpCmdRun.exe` elevated behavior + `Update-MpSignature` elevated behavior + real user-scope startup isolate/restore round-trip remain unverified pending owner approval.
- Defender threat provider latency variable (221 s–505 s observed); background refresh + cache + 900 s timeout.
- Action rows stay `pending` if Core crashes mid-operation (honest; no silent rewrite).
- Application Recovery and Emergency Cleanup are guidance/analysis only; no automatic repair/cleanup. Machine-scope startup entries read-only. No desktop toasts, no MSIX, no offline/custom scans.
- App unpackaged/framework-dependent on .NET 10 Desktop Runtime + Windows App Runtime 1.7.
- GitHub CLI keyring handle shows `mohamadsm313m-prog` but API identity is `MohamadSM` (id 242466135); token scopes: gist, read:org, repo, workflow (no `user`).
- Existing GitHub repos: QuickLook (fork), segah (fork), CoinHuntAR, NeonShooter (public), vexar (private — never make public without permission). No profile README repo yet.

## Architecture decisions (durable)

- Defender access only through fixed compile-time read-only PowerShell scripts or fixed `MpCmdRun.exe`/`Update-MpSignature` helper actions; no user input interpolated; stdout protocol-only, logs stderr.
- Elevation only via `ShellExecuteExW("runas")` on `aegis-core.exe --elevated-scan <action>` after UI confirm dialog + literal `consent: true`.
- Startup Isolation operates in Core with direct `advapi32` registry FFI behind `StartupBackend` trait (fake in tests); user-scope only; backups under `<data>/startup-backup/`; rollback on DB failure; restore refuses `conflict` instead of overwriting.
- Threat snapshot dedupes ThreatID/DetectionID and flattens nested resource arrays; SQLite `INSERT OR REPLACE`.
- Reports/diagnostics/notifications are local-only; reports generated in memory and saved only via user picker.
- Settings About card displays app version from `AssemblyInformationalVersion` (`IncludeSourceRevisionInInformationalVersion=false`) and Core version/DB size from `system.get_diagnostics`.
- CI uses MSVC Rust toolchain on windows-latest (`.cargo/config.toml` GNU-specific linker flags are target-scoped); local dev uses GNU toolchain + rust-lld; `build.ps1` falls back to PATH cargo when GNU toolchain absent.
- Release packaging: `scripts/build-release.ps1` (version consistency check, Release build, portable stage, zip + `.sha256` via .NET SHA256 — `Get-FileHash` is unavailable in this machine's PowerShell host).
- WinUI XAML gotchas: property elements before content children; silent XAML compiler crash on `TextBox` direct `VerticalScrollBarVisibility`/`HorizontalScrollBarVisibility` (use `ScrollViewer.*` attached properties); silent exit 1 on C# compile errors.

## GitHub status

- Repo: `MohamadSM/AegisAV` — created **private** via `gh` on 2027-01-01; description and topics (`winui3`, `windows-defender`, `rust`, `dotnet`, `security`, `antivirus`, `privacy`, `desktop-app`, `windows-11`) set; `main` pushed with full history (`e5779d5`, `5ad083c`, `4d11614` + dependabot merges).
- Workflows: `.github/workflows/ci.yml` (windows-latest: cargo fmt/clippy/test/audit, NuGet vulnerability check, Release dotnet build), `.github/workflows/release.yml` (tags `v*` or manual: verify tag/version, tests, build-release.ps1, checksum verify, GitHub Release with zip + sha256 + CHANGELOG notes, `--prerelease` for hyphenated versions). **Release workflow not yet exercised** (tag `v1.0.0-rc.1` creation awaits owner approval).
- Templates/labels: bug report, feature request (non-blank issues, private vuln report link), PR template, dependabot (cargo, nuget, actions).
- CI results: run `53076657176` on `main` **success** — Rust job: fmt, clippy `-D warnings`, 151 unit + 24 integration tests passed on the runner, `cargo audit` clean; App job: .NET 10 restore, "no vulnerable packages", Release build success. Run `53077745428` after the dependabot merges also **success** (validates checkout@v7 / setup-dotnet@v6 / cache@v6 and CommunityToolkit.Mvvm 8.4.2).
- Dependabot: PRs #1–#4 merged (actions/setup-dotnet 6, actions/checkout 7, actions/cache 6, CommunityToolkit.Mvvm 8.4.2 — local Debug build re-verified 0 warnings/0 errors). PRs #5 (Windows.SDK.BuildTools 10.0.28000.3231) and #6 (WindowsAppSDK 1.7.260224002) left open with a comment: deferred until after RC until XAML/runtime verification.
- Private vulnerability reporting API (`PUT .../private-vulnerability-reporting`) returned 404 while the repo is private; enable it when the repo becomes public (with owner approval).
- Owner identity via API is `MohamadSM`; `gh` keyring handle label is `mohamadsm313m-prog` (token scopes: gist, read:org, repo, workflow).
- **Issues/milestones created:** milestones `1.0.0 Stable` (#1) and `Post-1.0` (#2); labels added `release`, `core`, `ui`. Issues: #7 live UAC scan/cancel/signature-update verification; #8 live startup isolate/restore round-trip; #9 public release + enable private vulnerability reporting + tag v1.0.0; #10 WinUI automated tests; #11 custom-path scan + pause/resume; #12 Offline Scan; #13 machine-scope startup isolation; #14 application repair from verified sources; #15 desktop notifications; #16 MSIX packaging/signing; #17 evaluate WindowsAppSDK/BuildTools patch upgrades (PRs #5/#6 held).
- **Pre-public-release hygiene finding (needs owner approval):** the four merge commits created through `gh pr merge` (`1500c33`, `8fa1930`, `21e2800`, `f0d6e44`) carry the author email `mohamads.m313m@gmail.com` (GitHub records the account's primary email for API-created merges). All other commits use the GitHub noreply identity. No secrets were found anywhere in the full history (`git log --all -p` scan). The personal email must not be published: the fix is a history rewrite of those commit author fields to `242466135+MohamadSM@users.noreply.github.com` plus a force-push to the private repo *before* making it public. Auto mode blocked `git filter-branch` as a destructive history rewrite, so this awaits explicit owner approval. Until then, any future PR merges should be done locally with the repo-local noreply identity, not via `gh pr merge`.
- GitHub profile review & draft README (unpublished): `G:\PYTHON\PYTHON\github-profile\README.md` and `PROFILE-NOTES.md` (outside the repo). Findings: public profile has no bio/profile repo; 4 public repos — NeonShooter (original HTML/JS/Java game), CoinHuntAR (original, default branch currently empty), QuickLook and segah (forks, no own commits found). **Security finding in existing public repo NeonShooter (not modified):** release keystore and its plain-text password are committed/published; recommend rotating the key and cleaning history only with owner approval.

## Security gates (require explicit owner approval)

- Real Defender scan start/cancel, UAC elevation, real signature update, real startup isolate/restore (any real system mutation), remediation/quarantine/removal, Defender/Windows security settings changes, destructive ops.
- Making `MohamadSM/AegisAV` public, pushing tag `v1.0.0-rc.1` / creating the first public GitHub Release.
- Publishing GitHub profile README/pinned repos.
- Never make existing private repos (`vexar`) public without permission; never delete other repos' data.

## Next steps

1. Await owner approval for: (a) live UAC/scan/cancel/signature-update + startup isolate/restore tests (#7, #8), (b) rewriting the 4 merge commits to remove the personal email and force-pushing the private repo, (c) making the repo public + enabling private vulnerability reporting + first release (#9), (d) publishing the profile README/pinned repos, (e) optional NeonShooter keystore cleanup.
2. After approvals and live verification: tag `v1.0.0` (release workflow produces Stable release), verify the downloaded artifact, publish profile, final report.
3. Optional pre-public nicety: create the GitHub Release workflow test via `workflow_dispatch` with tag `v1.0.0-rc.1` only after approval (it publishes a release, so it is gated).
