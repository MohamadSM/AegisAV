# AegisAV Roadmap and Status

Status as of **1.0.0 (Stable)** — 2027-01-01. Only phases marked Done are real; live elevation and system-mutation paths were verified on Windows 11 against Microsoft Defender on 2027-01-01 (details in `CHANGELOG.md` and `PROJECT-STATUS.md`).

| Phase | Scope | Status |
|---|---|---|
| 0 | Environment and repository inspection | **Done** |
| 1 | Foundation: WinUI 3 shell, Rust Core, NDJSON IPC, Mica/themes, settings, Dashboard | **Done** |
| 2 | GitHub and documentation | **Done** — public repository `MohamadSM/AegisAV`, git history cleaned of personal email, README/docs/CHANGELOG/PROJECT-STATUS, CI (`ci.yml`), Release workflow (`release.yml`), issue/PR templates, dependabot |
| 3 | GitHub profile | **Done** — profile README published at `MohamadSM/MohamadSM` |
| 4 | Defender integration: read-only overview, Protection page, Updates page, Dashboard upgrade | **Done** (IPC v2) |
| 5 | Scan Manager (Quick/Full start, real event-log state, cancel, history) | **Done — live-verified**: Quick scan started and completed, second Quick scan cancelled with Defender reporting "Aborted by the client", declined UAC recorded honestly. Offline Scan and custom-path start are deliberate non-goals |
| 6 | Threat Center (paginated detections, remediation status) | **Done — live-verified read-only** (61 unique threats / 2,479 detections; 221 s–3 m 41 s refresh) — IPC v4 |
| 7 | Smart Protection (health assessment, consented signature update + verification) | **Done — live-verified**: elevated `Update-MpSignature` run verified 1.469.72.0 → 1.469.74.0; declined UAC recorded honestly — IPC v5 |
| 8 | Emergency Cleanup (incident levels, high-volume handling, unresolved threats, guided steps) | **Done** — guidance only, no automatic remediation |
| 9 | Application Recovery (affected files, installed-app mapping, integrity check, guidance) | **Done** read-only/guided — no automatic repair/reinstall by design |
| 10 | Startup Isolation (inventory, backup, selective isolation, exact restoration) | **Done — live-verified** for user scope (HKCU Run value isolated with backup in SQLite and restored with exact type/data; real entries untouched); machine scope read-only by design |
| 11 | Notification Manager (event correlation, dedup, current-file verification) | **Done** as in-app History & Alerts feed (no desktop toast notifications) |
| 12 | Defender Stability Manager (bounded queues, timeouts, caches, paging, crash resilience) | **Done** — documented in ARCHITECTURE.md; idle-stop and restart behavior covered by tests |
| 13 | Action Center (action records, outcomes, reversibility, recovery tracking) | **Done** — scan start/cancel, signature update, startup disable/restore recorded with real outcomes |
| 14 | Settings, Reports, packaging, performance/security audit, release | **Done** — diagnostics, Markdown/JSON reports, Settings About/data, portable release zip + SHA-256 via tag-driven release workflow, CI/CD, license audit, 1.0.0 Stable |

## Delivered in the 1.0.0 cycle (Phases 8–14)

- **IPC protocol v7** (25 allowlisted methods; error codes include `not_supported`, `conflict`).
- **SQLite schema v4**: `startup_isolations` added to `scan_runs`, threat snapshot tables, and `actions`; older databases upgrade in place.
- **Core modules**: `emergency`, `startup` (Win32 registry FFI behind a testable backend), `recovery`, `notifications`, `diagnostics`, `reports`; `actions` extended for startup operations; `storage` extended with counts/size and isolation records.
- **App pages**: Emergency Cleanup, Application Recovery, Startup Isolation, History & Alerts, Reports; Action Center/Updates/Settings copy updated; Settings About/data card.
- **Stability fixes found during live verification**: event-log monitor idle-stop now emits `scan.status` and delivers restarted readiness; Scan page keeps status fresh while open; flaky test harness race fixed.
- **Packaging and CI**: `scripts/build-release.ps1`, GitHub Actions CI (fmt, clippy, tests, `cargo audit`, NuGet vulnerability check, Release build) and tag-driven Release workflow with portable zip + SHA-256.
- **Docs and community**: README with verified screenshots, ARCHITECTURE, API-CONTRACTS (v7), SECURITY (docs + root policy), ROADMAP, BUILDING, THIRD-PARTY-NOTICES, CONTRIBUTING, CODE_OF_CONDUCT, CHANGELOG, PROJECT-STATUS.

## Live verification record (2027-01-01, Windows 11 x64, real Microsoft Defender)

- Startup Isolation: disposable HKCU Run (`REG_SZ`) value isolated and restored exactly; backup stored in SQLite; `startup.disable`/`startup.restore` actions succeeded; 18 real Run values and user Startup folder verified unchanged; test value removed.
- Scan: Quick scan started with UAC approval and completed (5 min 59 s); another Quick scan started and cancelled (UAC ×2) — Defender reported stopped after 5 s ("Aborted by the client"); `scan.start`/`scan.cancel` succeeded.
- Declined UAC: scan start and signature update attempts auto-cancelled when the prompt was not approved → actions recorded `declined` / `elevation_cancelled`, nothing ran.
- Signature update: UAC approved → elevated helper ran `Update-MpSignature` → verification observed 1.469.72.0 → 1.469.74.0 → `update.signatures` action succeeded.

## Deliberate non-goals / deferred items (tracked as GitHub issues)

- Defender Offline Scan (requires reboot into offline environment; cannot be cancelled) — #12.
- Custom-path scan start and pause/resume controls — #11.
- Machine-scope startup isolation via consented UAC helper — #13.
- Application repair using verified official sources with post-change verification — #14.
- Desktop notifications / background tray agent — #15.
- MSIX packaging and code signing — #16.
- Automated WinUI ViewModel/page tests — #10.
- Windows App SDK 1.7.260224002 and SDK BuildTools 10.0.28000.3231 upgrades — #17 (dependabot PRs held).
- Automatic threat remediation/quarantine/removal — never; Defender performs remediation and AegisAV never does.

## Known gaps after 1.0.0

- Live verification was performed on one Windows 11 machine with the installed Defender version; other editions/versions use the same fixed interfaces but are not individually verified.
- Defender threat provider latency is variable (221 s–505 s observed); snapshot refresh is background + cached + 900 s timeout.
- Action rows stay `pending` if Core crashes mid-operation (honest; no silent rewrite).
- The app is unpackaged and framework-dependent on .NET 10 Desktop Runtime and Windows App Runtime 1.7.
