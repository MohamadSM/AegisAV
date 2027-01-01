# AegisAV Roadmap and Status

Status as of **1.0.0-rc.1** (2027-01-01). Only phases marked Done/Implemented are real; live UAC/scan/cancel/signature-update operations remain pending explicit owner approval for a final Stable release.

| Phase | Scope | Status |
|---|---|---|
| 0 | Environment and repository inspection | **Done** |
| 1 | Foundation: WinUI 3 shell, Rust Core, NDJSON IPC, Mica/themes, settings, Dashboard | **Done** |
| 2 | GitHub and documentation | **Done** — git history, README/docs/CHANGELOG/PROJECT-STATUS, CI (`ci.yml`), release workflow (`release.yml`), issue/PR templates, dependabot, private GitHub repository pushed and CI verified; public visibility awaits owner approval |
| 3 | GitHub profile | **Prepared locally** (profile README + pinned-repo suggestions); publishing awaits owner approval |
| 4 | Defender integration: read-only overview, Protection page, Updates page, Dashboard upgrade | **Done** (IPC v2) |
| 5 | Scan Manager (Quick/Full start, real event-log state, cancel, history) | **Implemented; live UAC/scan/cancel test pending approval** — design `docs/SCAN-MANAGER-DESIGN.md`, probe `docs/SCAN-CAPABILITY-PROBE.md`; IPC v3; Offline Scan and custom-path start deliberately not offered |
| 6 | Threat Center (paginated detections, remediation status) | **Done** (live-verified read-only: 61 unique threats / 2,479 detections, 221 s–3 m 41 s) — IPC v4 |
| 7 | Smart Protection (health assessment, consented signature update + verification, recommendations, remediation tracking) | **Implemented; live UAC/update test pending approval** — IPC v5 |
| 8 | Emergency Cleanup (incident levels, high-volume handling, unresolved threats, guided steps) | **Done** (backend + UI; guidance only, no automatic remediation) |
| 9 | Application Recovery (affected files, installed-app mapping, integrity check, guidance) | **Done read-only/guided** (no automatic repair/reinstall by design) |
| 10 | Startup Isolation (inventory, snapshot/backup, selective isolation, exact restoration) | **Done for user scope** (HKCU Run + user Startup folder, no elevation, reversible); machine scope read-only by design |
| 11 | Notification Manager (event correlation, dedup, current-file verification) | **Done** as in-app History & Alerts feed (no desktop toast notifications) |
| 12 | Defender Stability Manager (bounded queues, timeouts, caches, paging, crash resilience) | **Done** — bounds documented in ARCHITECTURE.md; library-driven fake tests cover monitor restart/idle stop and state machine |
| 13 | Action Center (action records, outcomes, reversibility, recovery tracking) | **Done** — schema v3 `actions`, scan start/cancel, signature update, startup disable/restore; no automated undo beyond `startup.restore` |
| 14 | Settings, Reports, packaging, performance/security audit, release | **Done (RC)** — diagnostics, Markdown/JSON reports, Settings About/data, portable release zip + SHA-256, CI/CD, security/license audit, 1.0.0-rc.1 |

## Delivered in the 1.0.0-rc.1 cycle (Phases 8–14)

- **IPC protocol v7** (25 allowlisted methods; new error codes `not_supported`, `conflict`).
- **SQLite schema v4**: `startup_isolations` table added to `scan_runs`, threat snapshot tables, and `actions`; v1–v3 databases upgrade in place.
- **Core modules added**: `emergency`, `startup` (+ Win32 registry FFI backend and fake test backend), `recovery`, `notifications`, `diagnostics`, `reports`; `actions` extended for startup actions; `storage` extended with counts/size and isolation records.
- **App pages added**: Emergency Cleanup, Application Recovery, Startup Isolation, History & Alerts, Reports; Action Center/Updates/Settings copy updated; Settings gained an About/data card with app/Core version and quick navigation.
- **Packaging and CI**: `scripts/build-release.ps1`, GitHub Actions CI (fmt, clippy, tests, `cargo audit`, NuGet vulnerability check, Release build) and tag-driven Release workflow with portable zip + SHA-256.
- **Docs and community**: rewritten README with screenshots, ARCHITECTURE, API-CONTRACTS (v7), SECURITY (docs + root policy), ROADMAP, BUILDING, THIRD-PARTY-NOTICES, CONTRIBUTING, CODE_OF_CONDUCT, CHANGELOG, PROJECT-STATUS.

## Deliberate non-goals / deferred items (tracked as issues)

- Defender Offline Scan (requires reboot into offline environment; cannot be cancelled).
- Custom-path / custom scan start and pause/resume.
- Machine-scope startup isolation (requires administrator rights).
- Automatic application repair/reinstall or file replacement (guided-only; would need verified official sources and post-change verification).
- Automatic threat remediation/quarantine/removal (Defender performs remediation; AegisAV never does).
- Desktop toast notifications / background tray agent.
- MSIX packaging (needs code-signing certificate; portable zip is the RC artifact).
- Automated C# tests (Rust Core is covered by 175 tests; UI is verified by build + manual/off-screen checks).

## Path to Stable (1.0.0)

1. Owner-approved live verification on Windows 11: real Quick scan start (UAC accept), real cancel, real signature update, and a real user-scope startup isolate/restore round-trip on a disposable entry; record outcomes in `PROJECT-STATUS.md`.
2. Address any defects found during live verification; re-run full test suite, clippy/fmt, Release build, and CI.
3. Owner approval to make the GitHub repository public and publish the 1.0.0 release (tag `v1.0.0`) from the release workflow.
4. Publish the approved GitHub profile content (Phase 3).

## Known gaps after 1.0.0-rc.1

- Live UAC elevation, real scan start/cancel, real signature update, and real startup isolate/restore remain unverified on this machine pending explicit owner approval (automated tests cover state machines, helpers, parsing, storage, and validation with fakes/read-only inputs).
- Defender threat provider latency is variable (221 s–505 s observed for a full snapshot); snapshot refresh is background + cached + 900 s timeout.
- Action rows stay `pending` if Core crashes mid-operation (honest; no silent rewrite).
- App is unpackaged and framework-dependent on .NET 10 Desktop Runtime and Windows App Runtime 1.7.
