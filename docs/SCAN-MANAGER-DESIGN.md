# Phase 5 — Scan Manager Design

Status: **Implemented and verified with automated tests + read-only UI checks (2026-12-31).** The live UAC / real scan / real cancel test plan (§13.4) has NOT been run and requires separate explicit user approval. This document is the Step 2 design based on the Step 1 capability probe in [`SCAN-CAPABILITY-PROBE.md`](SCAN-CAPABILITY-PROBE.md).

Implementation notes (deviations from the original design text, all documented below):

- The monitor's JSON lines carry `timeUnixMs` (epoch milliseconds computed by PowerShell) instead of an ISO `timeUtc` string — avoids an ISO parser dependency.
- The monitor emits `{"ready":true}` after its first backlog pass and `{"heartbeat":true}` on idle poll cycles; these drive reconciliation-readiness and the 15 s silence health check.
- `scan.start` while a cancel/start control action is already pending returns `busy`; `scan.cancel` while the start is still `elevationPending`/`starting` returns `scan_not_cancellable` (or `busy` while a pending action exists).
- History rows merge by Scan ID: terminal events overwrite/clear stop-reason and error fields; replayed pre-boot `interrupted` starts never downgrade terminal rows.
- `ScanMonitor` idle-stops after 120 s without `scan.*` requests and no active/pending scan; any new request restarts it lazily.

Elevation approach chosen by the user (hybrid):

1. Read-only monitoring of existing scans **without elevation**.
2. Optional elevation request with a **real Windows UAC prompt** and explicit user consent — never automatic, never bypassed.
3. No UAC bypass, no automatic execution of administrator commands.
4. Accurate display of access limitations in the UI.
5. Guide the user to **Windows Security** when an operation is not possible through AegisAV.

---

## 1. Scope

### In scope (Phase 5 implementation, after approval)

- Start **Quick Scan** and **Full Scan** through Defender, with explicit user consent and a real UAC prompt.
- Read-only monitoring of scans (own, external, scheduled) without elevation, driven by the Defender Operational event log.
- Best-effort cancellation of ongoing Quick/Full scans through `MpCmdRun.exe -Scan -Cancel` (elevated, explicit consent), with honest result reporting.
- Reflect pause/resume if Defender emits events 1003/1004 (no pause/resume control).
- Persistent scan history (SQLite) that survives event-log rotation and Core restarts.
- Honest state-based UI: state, elapsed time, initiator/trigger, limitations, errors. **No percentage progress.**
- Single-flight control: one scan start/cancel operation at a time; no start while a scan is already active.

### Out of scope (explicitly not in Phase 5)

- **Offline scan** (`Start-MpWDOScan`) — requires reboot, cannot be cancelled, no progress; deferred to Emergency Cleanup (Phase 8) with its own explicit-consent design. The UI explains this limitation.
- **Custom scan** (path selection) — the event model and history support `custom` for externally started custom scans, but the UI/Core will not offer starting one in Phase 5.
- Threat/detection results, remediation, quarantine, Defender setting changes, exclusions, update orchestration (later phases).
- Automatic/scheduled scanning initiated by AegisAV (Smart Protection, Phase 7).
- Pause/Resume control (only reflected, not initiated).

---

## 2. Evidence base and constraints (from the probe)

| Finding | Design consequence |
|---|---|
| Standard user is not an administrator. Defender scan CLI/cmdlets require elevation (docs; non-elevated `MpCmdRun -Scan -Cancel` returned `0x80070005`). | Scan control always goes through an explicit, consented UAC elevation path. Core and UI stay unelevated. |
| No documented progress or percentage API exists for Quick/Full scans. | UI shows state + elapsed time only. Indeterminate ring while pending/starting; no percentage bar ever. |
| Event log `Microsoft-Windows-Windows Defender/Operational` has structured events: 1000 started (Scan ID, Scan Parameters, User, Trigger), 1001 finished (Scan Time H/M/S), 1002 stopped (Stop Reason), 1003/1004 paused/resumed, 1005 error (Error Code/Description). Filtered query ~150 ms. | Event log is the authoritative state source. State machine is event-driven. |
| Log is circular (16 MiB) and rotates under heavy detection volume. | AegisAV persists its own scan history in SQLite. |
| `MpCmdRun.exe -Scan -Cancel` is the only documented cancellation path; no `Stop-MpScan` cmdlet exists. | Cancel is best-effort, elevated, and confirmed by waiting for event 1002/1001 — not by the cancel command's exit code alone. |
| Scheduled maintenance can emit 1000 + 1002 within the same second ("Scheduled scan was skipped because the last successful scan was within the last 7 days"). | Both events must be processed as one Stopped record; no "Running" flash for same-batch pairs, honest stop reason in history. |
| `Get-MpComputerStatus` provides last scan start/end times and overdue flags; `defender.get_overview` already exposes them. | After a terminal scan event, Core invalidates the overview cache and the UI refreshes the existing Defender data. |
| Event XML `EventData` field names were inspected on this machine, e.g. `Scan ID`, `Scan Parameters`, `Scan Parameters Index`, `Domain`, `User`, `SID`, `Scan Trigger`, `Scan Time Hours/Minutes/Seconds`, `Stop Reason`, `Stop Reason Index`, `Scan Resources`. | Event parser maps these exact names with index fallbacks and text mapping. |

Example XML field mapping (from real events on this machine):

- **1000**: `Scan ID` (GUID with braces), `Scan Parameters` ("Quick Scan" / "Full Scan" / "Custom Scan"), `Scan Parameters Index` (1/2/3), `Domain` + `User`, `SID`, `Scan Resources`, `Scan Trigger` + `Scan Trigger Index`.
- **1001**: same identity fields + `Scan Time Hours`, `Scan Time Minutes`, `Scan Time Seconds`.
- **1002**: same identity fields + `Stop Reason`, `Stop Reason Index`.
- **1005** (from probe docs): `Error Code`, `Error Description` + identity fields.
- **1003/1004**: identity fields; treated as pause/resume signals only.

---

## 3. Architecture

```
┌──────────────────────── AegisAV.App (WinUI 3, unelevated) ────────────────────────┐
│ MainWindow / ScanPage (code-behind: confirmation ContentDialogs)                   │
│   └─ ScanViewModel (state text, elapsed timer, buttons, notice, history)          │
│        └─ ScanStore (shared state, subscribes to client events, 2 s poll while    │
│                      active/pending, connection-aware)                            │
│             └─ ICoreClient / CoreClient (NDJSON IPC, protocol v3)                 │
└─────────────────────────────────────────┬─────────────────────────────────────────┘
                                          │ stdin/stdout NDJSON
┌─────────────────────────────────────────▼─────────────────────────────────────────┐
│ aegis-core (Rust, unelevated, --stdio)                                             │
│  ipc/server.rs ── scan.get_status | scan.start | scan.cancel | scan.get_history   │
│        │  events: scan.status (ScanStatus snapshots)                              │
│  scan/mod.rs — ScanManager (state machine, single-flight, notices, reconciliation)│
│     ├─ scan/monitor.rs — ScanMonitor: persistent fixed PowerShell event-log worker│
│     │      (spawned on demand, emits JSON lines for events 1000-1005, auto-stop)  │
│     ├─ scan/elevation.rs — ElevatedLauncher: ShellExecuteExW("runas") on own exe, │
│     │      worker thread, wait + exit code, ERROR_CANCELLED mapping               │
│     └─ storage/mod.rs — SQLite (rusqlite bundled): scan_runs + migrations         │
│  main.rs: normal `--stdio` mode OR `--elevated-scan <action>` helper mode         │
└─────────────────────────────────────────┬─────────────────────────────────────────┘
                                          │ (helper mode only)
                  ShellExecuteExW "runas" → UAC → aegis-core.exe --elevated-scan <action>
                                          │ fixed args only
                                   MpCmdRun.exe -Scan -ScanType 1|2 -ReturnHR   (start)
                                   MpCmdRun.exe -Scan -Cancel -ReturnHR         (cancel)
```

New Rust modules: `src/aegis-core/src/scan/{mod.rs,monitor.rs,elevation.rs,event.rs}` and `src/aegis-core/src/storage/mod.rs`. New dependency: `rusqlite` with `bundled` feature (official SQLite compiled in; no system DLL). No new App NuGet package is planned (`System.Text.Json` already present).

### Responsibility split

- **Core** owns all state, validation, elevation launching, event monitoring, persistence, and single-flight decisions. The UI never runs PowerShell, never touches the event log, and never elevates.
- **App** owns presentation and explicit user confirmation dialogs; it sends `consent: true` only after the user confirms the dialog, and only for the action they confirmed.
- **Elevated helper** is a separate short-lived mode of the same `aegis-core.exe` binary. It does not speak IPC, reads no stdin, writes no files, accepts only three fixed action arguments, runs one fixed `MpCmdRun.exe` command, and exits with a code.

---

## 4. State machine

The ScanManager holds one `active: Option<ActiveScan>`, one `pending_action: Option<PendingAction>`, one `notice: Option<ScanNotice>`, and `last_scan: Option<ScanRecord>`. State is derived from Defender event-log events plus control-operation outcomes.

### Enums

```
ScanType        = quick | full | custom | unknown
ActiveScanPhase = elevationPending | starting | running | paused
ScanSource      = aegisav | external
PendingAction   = startQuick | startFull | cancel
RecordStatus    = running | completed | stopped | failed | startFailed | interrupted
NoticeSeverity  = info | warning | error
```

### ActiveScan phases

| Phase | Meaning | Entered when |
|---|---|---|
| `elevationPending` | User confirmed; UAC prompt is on screen / helper launch in progress. No `scanId` yet. | `scan.start` accepted (pending_action = startQuick/startFull). |
| `starting` | Elevated helper launched (UAC accepted); waiting for Defender event 1000. `pending_action` cleared. | `ShellExecuteExW("runas")` returned a process handle. |
| `running` | Event 1000 observed for the active Scan ID. | Event 1000 (own helper or external). |
| `paused` | Event 1003 observed while running. | Event 1003. |

`cancel_requested: bool` is set on the active scan once a cancel request is accepted (helper launched); it does not change the phase. `pending_action = cancel` while the cancel UAC prompt / helper launch is in flight.

### Transitions

```
Idle
 ├─ scan.start(quick|full) accepted ─────────────► ElevationPending  [pending_action=startX, active{scanId:null}]
 │      ├─ ShellExecuteEx error/declined ────────► Idle + notice elevationCancelled / elevationFailed
 │      └─ helper launched ──────────────────────► Starting         [pending_action=null, phase=starting]
 │             ├─ event 1000 (new Scan ID) ──────► Running
 │             ├─ helper exits nonzero, no 1000
 │             │    within 15 s grace ───────────► Idle + record startFailed + notice startFailed
 │             ├─ helper exits 0, no 1000
 │             │    within 15 s grace ───────────► Idle + notice startUnconfirmed
 │             └─ 90 s without 1000 (helper alive) ► stay Starting + notice startTimeoutWarning
 ├─ event 1000 (while Idle) ─────────────────────► Running [source=external]
 └─ startup reconciliation finds unmatched 1000
          after system boot ─────────────────────► Running [source=external or aegisav if adopted]

Running
 ├─ event 1003 ──────────────────────────────────► Paused
 ├─ event 1001 (same Scan ID) ───────────────────► Idle + record completed
 ├─ event 1002 (same Scan ID) ───────────────────► Idle + record stopped (stopReason)
 ├─ event 1005 (same Scan ID) ───────────────────► Idle + record failed (errorCode/message)
 └─ scan.cancel accepted (quick/full, not requested, no pending_action)
          [pending_action=cancel] ───────────────► pending_action cleared:
               helper exit 0 ────────────────────► Running/Paused with cancel_requested=true + notice cancelRequested
               helper fail/UAC decline ──────────► Running/Paused + notice cancelFailed / elevationCancelled
               (terminal event may arrive at any time; it wins)

Paused
 ├─ event 1004 ──────────────────────────────────► Running
 └─ terminal events as Running (1001/1002/1005)

CancelRequested (flag on Running/Paused)
 └─ 60 s without terminal event ─────────────────► stay + notice cancelTimeout (still monitored)
```

### Rules

- **Once a Scan ID is known, events for that Scan ID are authoritative.** Helper exit codes never override a terminal event; they only explain failures when no event arrived.
- **Own vs external attribution:** an event-1000 Scan ID not seen before, arriving within 15 s after our elevated helper was launched and matching the requested type, is `source = aegisav`. All other 1000 events are `source = external` (including scheduled maintenance and Windows Security UI scans). If a 1000 arrives while our start is `elevationPending`/`starting` and its type does not match, it is adopted as `external` and a `scanAlreadyRunning` info notice is recorded; the helper's outcome is still reported when it exits.
- **Stale pre-boot starts:** on monitor bootstrap, an unmatched 1000 (no 1001/1002/1005 for the same Scan ID) is treated as active only if its time is after the current system boot time. Older unmatched starts are marked `interrupted` in history ("System restarted before Defender reported the scan finished") and never shown as running.
- **Terminal events without a known start** (log rotated): a record is still written from the terminal event (scan ID, type, user, start time `null`, end time = event time, result), so nothing is silently dropped.
- **1000+1002 in one batch** (scheduled skip): processed in order within the same reconciliation; the record becomes `stopped` with the stop-reason text, and no Running state is emitted.
- **Duplicate events** (same RecordId) are ignored by monotonically increasing RecordId tracking; history upserts by canonical Scan ID (trim + uppercase, e.g. `{589D9EBD-...}`).
- **Terminal transition side effects:** update/insert SQLite record, set `last_scan`, clear `active` and pending start state, invalidate the `defender.get_overview` cache (so the next overview reflects new last-scan timestamps), emit `scan.status`.
- **Single-flight:** `scan.start` is rejected with `scan_in_progress` if `active` exists, and with `busy` if `pending_action` exists. Before launching elevation, Core performs a fresh synchronous event-log reconciliation to catch a scan started while the monitor was asleep.

---

## 5. Scan lifecycle

### 5.1 Start Quick/Full scan (AegisAV-initiated)

1. User opens **Scan** page. UI calls `scan.get_status` and `scan.get_history`.
2. User clicks **Start Quick Scan** or **Start Full Scan**. The page shows a confirmation `ContentDialog` (explicit, plain-language):
   - Scan type and what it covers; duration varies and can take from minutes to hours.
   - Windows will show a **UAC elevation prompt** because Defender scan control requires administrator privileges; AegisAV does not run as administrator and stores no admin rights.
   - Defender performs the scan with its current settings; AegisAV does not change Defender settings and does not delete anything.
   - The scan continues even if AegisAV is closed.
   - Buttons: **Continue** (primary) / **Cancel** (close).
3. On Continue only, UI sends `scan.start { "scanType": "quick", "consent": true }`.
4. Core validates params and `consent === true`; rejects if busy/active; ensures monitor health; reconciles current events; re-checks active; sets `pending_action` + `active{phase:elevationPending, scanId:null, scanType}`; emits `scan.status`; spawns worker; returns `{ "accepted": true }` immediately (the UAC prompt may stay on screen for minutes — no IPC request blocks on it).
5. Worker calls `ShellExecuteExW` with verb `runas` on the current `aegis-core.exe` path (resolved via `GetModuleFileNameW`, never PATH lookup), parameters `--elevated-scan start-quick` (or `start-full`), `SW_HIDE`, `SEE_MASK_NOCLOSEPROCESS`.
   - `ERROR_CANCELLED` (1223, user declined UAC) → active cleared, `pending_action` cleared, notice `elevationCancelled`; **no scan started, no retry**.
   - Other failure (e.g., no admin credentials available) → notice `elevationFailed` with the Windows error text; no retry.
   - Success → phase `starting`, `pending_action` cleared; worker waits on the helper process handle (`WaitForSingleObject`) and reads its exit code, then reconciles.
6. Elevated helper validates it received exactly `--elevated-scan <action>` with an allowlisted action; resolves `MpCmdRun.exe` (newest `%ProgramData%\Microsoft\Windows Defender\Platform\<version>\MpCmdRun.exe`, fallback `%ProgramFiles%\Windows Defender\MpCmdRun.exe`); runs **without a shell**:
   - Quick: `MpCmdRun.exe -Scan -ScanType 1 -ReturnHR`
   - Full: `MpCmdRun.exe -Scan -ScanType 2 -ReturnHR`
   - `CREATE_NO_WINDOW`; helper blocks until `MpCmdRun` exits (the scan runs server-side in Defender; the helper is only the elevated client). `MpCmdRun` exit code/HRESULT is mapped to a helper exit code (section 8.3).
7. Monitor receives event 1000 for the new Scan ID (normally within seconds) → `active.scanId`, `startedAtUnixMs`, `initiator`, `trigger` populated from the event, phase → `running`, source `aegisav`; record inserted as `running`; emits `scan.status`.
8. Scan proceeds for minutes/hours. UI shows state, start time, elapsed timer (computed client-side from `startedAtUnixMs`), initiator, trigger, cancel button. No percentage is shown.
9. Terminal event:
   - 1001 → `completed` (scanTimeSeconds from H/M/S fields), endedAt = event time.
   - 1002 → `stopped` with stopReason text.
   - 1005 → `failed` with errorCode/errorMessage.
   Record finalized, `last_scan` updated, active cleared, overview cache invalidated, `scan.status` emitted; UI refreshes history and Defender overview.
10. Helper exit reconciliation: helper normally exits when `MpCmdRun` returns (at scan end). If the helper exits nonzero **before** any 1000 was observed and no 1000 appears within a 15 s grace period → active cleared, record `startFailed`, notice `startFailed` (mapped reason). If the helper exits 0 without any 1000 in the grace period → active cleared, notice `startUnconfirmed`. If events already arrived, exit code is only logged (events win).

**Closing AegisAV while a scan runs:** Core shutdown kills the unelevated monitor and exits; the elevated helper/Defender scan is **not** killed and continues. On next launch, the monitor's backlog rediscovers the running scan from event 1000 (source `external`, since the in-memory ownership is gone) and monitoring continues. The start dialog tells the user the scan continues if AegisAV is closed. If a UAC prompt is still unanswered when Core exits, the pending request is abandoned; if the user approves it afterwards the helper may still launch the scan — this edge is documented, not hidden.

### 5.2 Cancel scan

1. Cancel button is enabled only when the active scan is `quick`/`full`, phase `running`/`paused`, `cancel_requested == false`, and `pending_action == null` (applies to external scans too).
2. Confirmation dialog: cancellation is **best-effort** (Defender may finish first), requires a UAC prompt, changes no settings, and AegisAV does not delete anything. Continue/Cancel.
3. On Continue only, UI sends `scan.cancel { "consent": true }`.
4. Core validates: active exists (else `no_active_scan`); type quick/full and not already requested (else `scan_not_cancellable`); no pending action (else `busy`). Sets `pending_action = cancel`, returns `{ "accepted": true }`, emits state.
5. Worker launches `--elevated-scan cancel` via the same UAC path; helper runs `MpCmdRun.exe -Scan -Cancel -ReturnHR`.
   - Helper exit 0 (cancel attempt accepted by Defender) → `pending_action` cleared, `cancel_requested = true`, notice `cancelRequested` (info: "Cancel requested; waiting for Defender to stop the scan.").
   - UAC declined → notice `elevationCancelled`; scan continues.
   - Helper failure (e.g., access denied 10, Defender error 11) → notice `cancelFailed` (error, mapped message); scan continues; `cancel_requested` stays false (user may try again).
6. Terminal event 1002 → record `stopped` (stop reason from event; UI label "Stopped before completion" plus the real reason text); 1001 wins if the scan finished first → `completed`. `active` cleared in both cases.
7. If 60 s pass after an accepted cancel with no terminal event → notice `cancelTimeout` (warning: "Cancel was requested, but Defender has not reported the scan as stopped. The scan may still be finishing."); monitoring continues; `can_cancel` stays false. Never claim the scan stopped without event evidence.

### 5.3 External scan monitoring (read-only, no elevation)

- Any event 1000 while `active == None` creates an `ActiveScan{source: external}` with initiator (`DOMAIN\User`) and trigger (`Scan Trigger`, e.g. "Not specified", "Scheduled maintenance", "Windows Defender scheduled scan").
- UI shows e.g. "Quick Scan running — started outside AegisAV by NT AUTHORITY\SYSTEM (Scheduled maintenance)" with the same elapsed timer and Cancel option.
- Monitoring requires no elevation and no UAC. Start buttons are disabled while any scan is active.
- Scheduled skip (1000+1002 in the same batch) produces a `stopped` history row with the real stop reason, not a Running flash.
- On page load/Core restart, the monitor's backlog (most recent 80 scan events) is reconciled to discover already-running scans and recent results.

### 5.4 Startup reconciliation

On first `scan.*` request (monitor lazy start): the monitor emits the latest ≤80 scan events (IDs 1000–1005, chronological). Core:

1. Groups by Scan ID; pairs start/terminal/stop/error.
2. Sets `active` from the latest unmatched 1000 after boot time (section 4 rules), if any.
3. Imports missing terminal records into SQLite (upsert by Scan ID) — this doubles as the optional **history bootstrap**: if `scan_runs` is empty, the backlog becomes the initial history (source `external`), so the page is not empty on first run.
4. Sets `last_scan` to the newest terminal record.

---

## 6. Event Log integration

### 6.1 Monitor worker

- A single fixed, compile-time PowerShell script is started as a hidden persistent child (`powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command -` with the script on stdin, or `-EncodedCommand` of the fixed constant; no user input is ever interpolated). `CREATE_NO_WINDOW`; stdout read line-by-line with a 64 KiB line cap; stderr logged with a cap.
- Script logic (fixed):
  1. On start and every **1500 ms**: `Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Windows Defender/Operational'; Id=1000,1001,1002,1003,1004,1005} -MaxEvents 80 -ErrorAction Stop`.
  2. Parse each event's XML (`$e.ToXml()`), extract fields by `EventData/Data[@Name=...]`, emit one compact JSON line per **new** event (`RecordId > lastRecordId`) in ascending RecordId order, using `[Console]::Out.WriteLine(...)` + `Flush()`.
  3. On query error: emit `{"error":"..."}` and keep looping after a short sleep (log rotation/momentary failures do not kill the monitor).
- **Why PowerShell:** consistent with the existing fixed-script security model, out of the box structured XML access, measured ~150 ms filtered query. Cost: one hidden PowerShell process (~40 MB) **only while monitoring is active**; it is started lazily on the first `scan.*` request and stopped after 120 s with no scan request and no active scan/pending action, and killed on Core shutdown.
- **Monitor lifecycle/resilience:** Core tracks the last output time. If the process exits or produces nothing for >15 s while active, monitoring is marked unhealthy, the process is restarted (max 3 attempts, backoff 1 s/2 s/4 s), and the backlog is reconciled on recovery. If it stays unhealthy: `monitoring_ok = false`, notice `monitorError`; `scan.start` is rejected with `monitoring_unavailable` (we never start a scan we cannot observe), while read-only monitoring data remains honest ("event log unavailable").

### 6.2 JSON line schema (monitor → Core)

```json
{"recordId":5795,"eventId":1000,"timeUnixMs":1798667100883,"scanId":"{589D9EBD-6064-4F58-91C9-7198E30D78C2}","scanParameters":"Quick Scan","scanParametersIndex":1,"domain":"NT AUTHORITY","user":"SYSTEM","trigger":"Scheduled maintenance","triggerIndex":55,"resources":""}
{"recordId":5796,"eventId":1002,"timeUnixMs":1798667100886,"scanId":"{589D9EBD-6064-4F58-91C9-7198E30D78C2}","scanParameters":"Quick Scan","scanParametersIndex":1,"domain":"NT AUTHORITY","user":"SYSTEM","stopReason":"Scheduled scan was skipped because the last successful scan was within the last 7 days","stopReasonIndex":4}
{"recordId":5785,"eventId":1001,"timeUnixMs":1798658718282,"scanId":"{A5562953-9C51-4B77-8B67-C02C7ACF7144}","scanParameters":"Full Scan","scanParametersIndex":2,"domain":"DEVBOX","user":"MohamadSM","scanTimeHours":5,"scanTimeMinutes":12,"scanTimeSeconds":5}
{"ready":true}
{"heartbeat":true}
```

`{"ready":true}` is emitted once after the first backlog pass (signals reconciliation readiness); `{"heartbeat":true}` is emitted on poll cycles with no new events (liveness for the 15 s silence check).

- `scanType` mapping in Core: `scanParameters` text "Quick Scan"→`quick`, "Full Scan"→`full`, "Custom Scan"→`custom`; index fallback 1→quick, 2→full, 3→custom; anything else → `unknown`.
- 1005: `errorCode`, `errorDescription`. 1003/1004: identity fields only.
- Malformed lines, unknown event IDs, and unparseable timestamps are logged and skipped (one bad line never breaks the stream). Unknown `eventId` values are ignored for state, never fatal.

### 6.3 Data kept vs. discarded

- Persisted: scan ID, type, source, initiator, trigger, start/end times, scan time seconds, stop reason, error code/message, resources (custom scans, informational).
- Not persisted: SIDs, product/engine version rows, thread-priority flags (not needed for Phase 5).

---

## 7. Core API contracts (IPC protocol v3 — proposed, not yet implemented)

Protocol version bumps 2 → 3 (existing methods unchanged; `core.ready` reports `protocolVersion: 3`). Applied to code and `docs/API-CONTRACTS.md` only during implementation. All params are strict: unknown keys, wrong types, or missing required values → `invalid_params`. New error codes are added to the shared error-code list.

### 7.1 New error codes

| Code | Meaning | Retryable |
|---|---|---|
| `scan_in_progress` | A scan is already active (running/paused/starting/pending) | yes |
| `no_active_scan` | `scan.cancel` with no active scan | no |
| `scan_not_cancellable` | Active scan is custom/unknown, or cancellation was already requested | no |
| `monitoring_unavailable` | Event-log monitor is unhealthy; state cannot be verified | yes |
| `storage_unavailable` | History database read/write failed | yes |

Existing codes reused: `invalid_params`, `busy` (control action/UAC already in flight), `shutting_down`, `internal_error`, `timeout` (client).

### 7.2 Models

```jsonc
// ScanStatus — result of scan.get_status and payload of the scan.status event
{
  "active": null,                       // or ActiveScan
  "pendingAction": null,                // "startQuick" | "startFull" | "cancel" | null
  "notice": null,                       // or ScanNotice
  "lastScan": null,                     // or ScanRecord (most recent terminal record)
  "monitoringOk": true,
  "canStartQuick": true,                // active==null && pendingAction==null && monitoringOk
  "canStartFull": true,
  "canCancel": false                    // active quick/full, phase running|paused, !cancelRequested, pendingAction==null
}

// ActiveScan
{
  "scanId": null,                       // "{GUID}" once event 1000 is observed; null while elevationPending
  "scanType": "quick",                  // quick | full | custom | unknown
  "phase": "elevationPending",          // elevationPending | starting | running | paused
  "source": "aegisav",                  // aegisav | external
  "startedAtUnixMs": null,              // event 1000 time (UTC ms)
  "initiator": null,                    // "DEVBOX\\MohamadSM" / "NT AUTHORITY\\SYSTEM"
  "trigger": null,                      // "Not specified" / "Scheduled maintenance" / ...
  "cancelRequested": false
}

// ScanNotice
{
  "code": "elevationCancelled",         // see table below
  "severity": "info",                   // info | warning | error
  "message": "Windows elevation was cancelled. No scan was started.",
  "atUnixMs": 1798705579680
}

// ScanRecord — history item / lastScan
{
  "id": 42,                             // local SQLite row id (paging cursor)
  "scanId": "{A5562953-9C51-4B77-8B67-C02C7ACF7144}",
  "scanType": "full",
  "source": "external",                 // aegisav | external
  "status": "completed",                // running(excluded from history) | completed | stopped | failed | startFailed | interrupted
  "startedAtUnixMs": 1798649592822,
  "endedAtUnixMs": 1798668318282,
  "scanTimeSeconds": 18725,
  "initiator": "DEVBOX\\MohamadSM",
  "trigger": "Not specified",
  "resources": null,
  "stopReason": null,
  "errorCode": null,
  "errorMessage": null
}
```

**Notice codes** (carried in `ScanStatus.notice`, surfaced as an InfoBar; replaced on the next control action, persisted in memory only):

| Code | Severity | Trigger |
|---|---|---|
| `elevationCancelled` | info | User declined the UAC prompt (start or cancel). |
| `elevationFailed` | error | UAC/helper launch failed for another reason. |
| `startFailed` | error | Helper reported a Defender error before any scan started. |
| `startUnconfirmed` | warning | Helper exited without Defender reporting a start. |
| `startTimeoutWarning` | warning | 90 s in `starting` with no event 1000 yet. |
| `cancelRequested` | info | Cancel attempt accepted; waiting for terminal event. |
| `cancelFailed` | error | Elevated helper reported cancel failure/access denied. |
| `cancelTimeout` | warning | 60 s after accepted cancel with no terminal event. |
| `scanAlreadyRunning` | info | A scan appeared while our start was pending. |
| `monitorError` / `monitorRecovered` | error / info | Event-log monitor unhealthy / recovered. |

### 7.3 Methods

#### `scan.get_status`

- Params: `{}` or omitted. (Starts the monitor lazily if not running.)
- Result: `ScanStatus`. Pure read of Core memory; never elevates; never blocks on UAC.

#### `scan.start`

- Params: `{ "scanType": "quick" | "full", "consent": true }` — both required; `consent` must be the literal boolean `true`; `custom`/`offline`/other values rejected with `invalid_params`.
- Result: `{ "accepted": true }` immediately (asynchronous operation; progress and errors arrive via `scan.status` and `notice`).
- Errors: `invalid_params`; `busy` (pending action in flight); `scan_in_progress` (active scan, after a fresh reconciliation); `monitoring_unavailable`; `shutting_down`.
- Side effect: `active = { phase: "elevationPending", scanType, source: "aegisav", scanId: null }`, `pendingAction = "startQuick"|"startFull"`, `scan.status` event emitted, UAC worker started. Core itself never calls this method and never starts a scan without a UI-driven request.

#### `scan.cancel`

- Params: `{ "consent": true }` — required literal `true`.
- Result: `{ "accepted": true }` immediately.
- Errors: `invalid_params`; `busy`; `no_active_scan`; `scan_not_cancellable`; `shutting_down`.
- Side effect: `pendingAction = "cancel"`, `scan.status` emitted, cancel UAC worker started.

#### `scan.get_history`

- Params: `{}`, `{ "limit": 1..100 }` (default 20), `{ "beforeId": <positive integer> }`. Unknown keys/invalid values → `invalid_params`.
- Result: `{ "items": [ScanRecord...], "hasMore": bool }`, newest first by local row id (`id` descending), excluding rows still `running`.
- Errors: `invalid_params`, `storage_unavailable`, `shutting_down`.

### 7.4 Events

- **`scan.status`** (new): payload = `ScanStatus`. Emitted on every state/notice/control change (not on a timer). UI also polls `scan.get_status` every 2 s while `active != null` or `pendingAction != null` as a fallback.
- `core.ready`: `protocolVersion` becomes 3.

---

## 8. Elevation strategy (hybrid)

### 8.1 Principles

- Core and UI always run **unelevated** (least privilege).
- Elevation happens only inside a worker triggered by an explicit, consented UI action; the elevated process is our own binary in a **fixed single-purpose helper mode**.
- No automatic elevation, no scheduled elevation, no retries of a declined UAC prompt, no stored admin credentials, no UAC bypass of any kind, no `runas /savecred`, no service creation, no scheduled tasks.
- The UAC prompt is shown by Windows itself; the user can decline at any time, and declining is a normal, non-error outcome (`elevationCancelled`).

### 8.2 Launch path (unelevated Core → elevated helper)

- `ShellExecuteExW` (FFI to `shell32.dll`, no new crate) with `lpVerb = "runas"`, `lpFile = <current exe path from GetModuleFileNameW>`, `lpParameters = "--elevated-scan start-quick" | "start-full" | "cancel"`, `nShow = SW_HIDE`, `fMask = SEE_MASK_NOCLOSEPROCESS`.
- The call is made on a worker thread (it blocks while the UAC prompt is up); the IPC handler returns immediately. `GetLastError() == ERROR_CANCELLED (1223)` → `elevationCancelled`; any other failure → `elevationFailed`.
- On success, the worker waits on the returned process handle (`WaitForSingleObject`) and reads the exit code (`GetExitCodeProcess`). Only one helper runs at a time (single-flight).
- If the user has no administrator credentials available, UAC itself fails/asks for admin credentials; AegisAV reports `elevationFailed` and points to Windows Security.

### 8.3 Elevated helper (`aegis-core.exe --elevated-scan <action>`)

- Argument validation: exactly three argv entries, argv[1] == `--elevated-scan`, argv[2] ∈ {`start-quick`, `start-full`, `cancel`}; otherwise exit 20 without doing anything. Never reads stdin; never opens IPC; never writes files; never parses user paths.
- Resolves `MpCmdRun.exe` itself: newest version directory under `%ProgramData%\Microsoft\Windows Defender\Platform\` containing `MpCmdRun.exe`, fallback `%ProgramFiles%\Windows Defender\MpCmdRun.exe`; missing → exit 12.
- Runs one fixed command, no shell, hidden (`CREATE_NO_WINDOW`):
  - `start-quick`: `MpCmdRun.exe -Scan -ScanType 1 -ReturnHR`
  - `start-full`: `MpCmdRun.exe -Scan -ScanType 2 -ReturnHR`
  - `cancel`: `MpCmdRun.exe -Scan -Cancel -ReturnHR`
- Helper exit codes:

| Code | Meaning |
|---|---|
| 0 | Operation succeeded (start: `MpCmdRun` HRESULT 0; cancel: cancel command accepted) |
| 10 | Access denied (`0x80070005`) |
| 11 | Defender returned another error / nonzero HRESULT or exit code 2 |
| 12 | `MpCmdRun.exe` not found |
| 14 | Cancel helper timed out waiting for `MpCmdRun` (60 s) |
| 20 | Invalid helper arguments (never expected) |
| 21 | Failed to spawn `MpCmdRun.exe` |

- For `start-*`, the helper intentionally has **no internal timeout**: a full scan can take hours and Defender's own scan timeouts apply. The helper is only a client; if it is terminated, the Defender scan continues server-side.
- Rationale for `MpCmdRun.exe`: explicit numeric ScanType, documented `-Cancel`, `-ReturnHR` HRESULT, no PowerShell session needed in the elevated context. `Start-MpScan -ScanType QuickScan|FullScan` is the documented equivalent (same `MSFT_MpScan` WMI provider) and is the fallback if the approved live test shows different blocking/exit behavior.

### 8.4 Consent gating

- UI shows a confirmation dialog describing the exact action and its consequences before calling `scan.start`/`scan.cancel`; a declined dialog sends nothing.
- Core requires the literal `consent: true` parameter and rejects requests without it (defense in depth against accidental UI bugs).
- Core never initiates start/cancel from timers, startup, configuration, or event-log observations. Observing an external scan never elevates.

### 8.5 Access-limitation display and Windows Security guidance

- Scan page permanently shows an "Access & limits" card: AegisAV runs without administrator rights; monitoring is read-only and needs no elevation; starting/cancelling asks Windows for approval via UAC **each time**; if approval is declined or unavailable, AegisAV cannot start/cancel a scan and offers **Open Windows Security** (`windowsdefender://threat`) where the user can run a scan under Windows' own UI.
- Every elevation-related error notice ends with the honest reason ("Windows elevation was cancelled…", "Windows denied the operation (access denied)…") and, where relevant, the fallback hint.
- Offline scan card text: not available in AegisAV in this phase — it requires a restart into the offline environment, cannot be cancelled, and is planned for Emergency Cleanup with explicit consent.

---

## 9. Storage (SQLite scan history)

- Crate: `rusqlite = { version = "0.3x", features = ["bundled"] }` (SQLite compiled in; no system dependency). Risk: compiling SQLite's C source with the existing GNU toolchain (LLVM-MinGW `gcc` is on the machine). Verified at the first implementation step; if the C build cannot be made to work, stop and report before choosing a fallback (e.g., JSONL).
- File: `%LOCALAPPDATA%\AegisAV\aegis.db` (`AEGIS_DATA_DIR` override for tests, same variable as settings). SQLite WAL mode, `busy_timeout`, foreign keys on. Theme settings remain in `settings.json` for now (to be consolidated in a later phase).
- Migration v1 via `schema_migrations(version, applied_at_unix_ms)`:

```sql
CREATE TABLE scan_runs (
  id                  INTEGER PRIMARY KEY AUTOINCREMENT,
  scan_id             TEXT UNIQUE,            -- canonical "{GUID}" uppercase; NULL only while pending elevation
  scan_type           TEXT NOT NULL,          -- quick|full|custom|unknown
  source              TEXT NOT NULL,          -- aegisav|external
  status              TEXT NOT NULL,          -- running|completed|stopped|failed|startFailed|interrupted
  started_at_unix_ms  INTEGER,
  ended_at_unix_ms    INTEGER,
  scan_time_seconds   INTEGER,
  initiator           TEXT,
  trigger             TEXT,
  resources           TEXT,
  stop_reason         TEXT,
  error_code          TEXT,
  error_message       TEXT,
  created_at_unix_ms  INTEGER NOT NULL
);
CREATE INDEX idx_scan_runs_status ON scan_runs(status);
```

- Writes: insert `running` row when event 1000 is adopted (or `last_scan` directly for terminal-only events); update by `scan_id` on 1001/1002/1005; upsert for backlog import; pre-boot unmatched starts become `interrupted`.
- Reads: `scan.get_history` selects `status != 'running'`, `id < beforeId` if given, `ORDER BY id DESC LIMIT ?+1` to compute `hasMore`. The bootstrap import inserts events in chronological order so `id` order matches time order.
- Failure policy: DB errors are logged and returned as `storage_unavailable` for history; live scan state (memory + event log) keeps working. A failed write is retried on the next reconciliation from the in-memory record.
- Retention: unbounded for now; pruning/size policy belongs to the Reports phase.

---

## 10. Error handling

| Condition | Detection | Surface | Behavior |
|---|---|---|---|
| UAC declined | `ShellExecuteExW` `ERROR_CANCELLED` | notice `elevationCancelled` (info) | Return to previous idle state; no scan; no retry. |
| UAC unavailable / launch error | other `ShellExecuteExW` failure | notice `elevationFailed` (error) | Same; hint to Windows Security. |
| `MpCmdRun` missing / spawn failure | helper exit 12 / 21 | notice `startFailed`/`cancelFailed` | Honest message; log details. |
| Access denied by Defender | helper exit 10 (`0x80070005`) | notice `startFailed`/`cancelFailed` ("Windows denied…") | No retry loop; hint to Windows Security / admin. |
| Defender error at start | helper exit 11, no 1000 | record `startFailed` + notice | `pending` cleared; monitor continues. |
| Start not reported | helper exit 0, no 1000 within 15 s grace | notice `startUnconfirmed` | active cleared; monitor continues to watch for late events. |
| Start slow | no 1000 after 90 s, helper alive | notice `startTimeoutWarning` | Stay `starting`; keep monitoring. |
| Defender error event | event 1005 | record `failed` (error code/message) | Terminal; overview cache invalidated. |
| Cancel declined/denied | helper exit 10/11/12 or UAC cancel | notice `elevationCancelled`/`cancelFailed` | Scan continues; `cancel_requested` unchanged (false) so user may retry. |
| Cancel not confirmed | 60 s after accepted cancel, no terminal event | notice `cancelTimeout` (warning) | Keep monitoring; `can_cancel=false`; never claim stopped. |
| Cancel too late | event 1001 arrives after cancel request | record `completed` | Honest "completed before cancellation took effect". |
| Event log unavailable | monitor crash/timeout after restarts | `monitoringOk=false`, notice `monitorError` | `scan.start` → `monitoring_unavailable`; read-only status remains honest. |
| Monitor crash | process exit / silence >15 s | auto-restart (3 attempts, 1/2/4 s) + backlog reconcile | Notice `monitorRecovered` on success. |
| History DB failure | SQLite error | `storage_unavailable` (retryable) | Live state unaffected. |
| Shutdown during active scan | `system.shutdown` | — | Monitor killed, Core exits; elevated helper/Defender scan continues; next launch rediscovers from event log. |
| Concurrent control calls | single-flight guards | `busy` / `scan_in_progress` | No second UAC prompt, no second helper. |
| Bad IPC params / missing consent | strict validation | `invalid_params` | Nothing launched. |

---

## 11. UI integration

### 11.1 Navigation and wiring

- Enable the **Scan** entry in `MainWindow.xaml` (Tag `scan`; currently disabled).
- `MainWindow.xaml.cs`: create `ScanStore` (shared with the client, disposed with the window), `ScanViewModel`, and `ScanPage`; add `case "scan"` to navigation.
- Contracts additions (shared): models `ScanType`, `ScanSource`, `ActiveScanPhase`, `PendingAction`, `ScanRecordStatus`, `NoticeSeverity`, `ActiveScan`, `ScanNotice`, `ScanRecord`, `ScanStatus`; requests `ScanStartRequest`, `ScanCancelRequest`, `ScanHistoryRequest`; responses `ScanAcceptedResult`, `ScanHistoryResult`; methods/events constants (`scan.get_status`, `scan.start`, `scan.cancel`, `scan.get_history`, event `scan.status`); error-code constants; `IpcProtocol.Version = 3`.
- `ICoreClient`/`CoreClient`: `GetScanStatusAsync`, `StartScanAsync(ScanType)`, `CancelScanAsync`, `GetScanHistoryAsync(limit, beforeId)`; parses `scan.status` events from the read loop into a `ScanStatusChanged` event (dispatched on the UI thread by the store).
- `ScanStore` (mirrors `DefenderStore`): holds the latest `ScanStatus`, connection state, `LastError`; methods `RefreshStatusAsync`, `StartAsync`, `CancelAsync`, `LoadHistoryAsync`; on Core disconnect clears active/pending display and shows disconnected state; when connected and active/pending, polls `scan.get_status` every 2 s as a fallback to push events; raises `Changed`.
- `ScanViewModel`: computed display text (headline/subtext per phase), `ElapsedText` via a 1 s `DispatcherTimer` while active (`now - startedAtUnixMs`, hours:minutes:seconds), `IsExternal`, `InitiatorTriggerText`, `NoticeVisible/NoticeMessage/NoticeSeverity`, `CanStartQuick/CanStartFull/CanCancel` (mirrors status + connected), `StartQuickCommand/StartFullCommand/CancelCommand`, history `ObservableCollection<ScanHistoryRow>`, `LoadMoreCommand`, `RefreshCommand`, `OpenWindowsSecurityCommand` (`Process.Start("windowsdefender://threat")`, same pattern as Protection page).
- Confirmation dialogs live in `ScanPage.xaml.cs` (ContentDialog with `XamlRoot` + `RequestedTheme`), returning true only on the primary button; the VM command is invoked only after confirmation. Dialog text per section 5.

### 11.2 Scan page layout

1. **Current activity card** (hero):
   - Idle: "No scan is running." + last scan summary (type, status, when, duration) from `lastScan`/history.
   - `elevationPending`: indeterminate `ProgressRing` + "Waiting for Windows approval…" + "Approve the Windows UAC prompt to start the Quick Scan. Nothing runs unless you approve." No elapsed timer.
   - `starting`: indeterminate ring + "Starting Quick Scan…" + "Waiting for Defender to report the scan started."
   - `running` / `paused`: "Quick Scan is running" (or "paused") + scan icon/state, start time (local), **elapsed timer**, initiator + trigger line, external-source badge when `source == external` ("Started outside AegisAV by …"), Cancel button when `canCancel` (with "Requesting cancellation…" state while `pendingAction == cancel` or `cancelRequested`).
   - Explicit caption under the state: "Windows Defender does not expose scan percentage to applications. AegisAV shows Defender's real state and elapsed time — never an estimated percentage." No progress bar with a value anywhere.
   - Notice `InfoBar` (`Severity` from notice; dismissible; informational for info, warning, error).
2. **Start scan card**: two buttons with honest one-line descriptions — "Quick Scan — checks common locations where malware commonly starts; duration varies." / "Full Scan — checks all files and running programs; can take hours." Disabled with tooltip/reason when `!canStart*` or disconnected. Persistent line: "Starting or cancelling a scan asks Windows for administrator approval (UAC) each time. AegisAV never elevates automatically."
3. **Access & limits card**: unelevated read-only monitoring (no admin required); UAC per control action, no admin rights stored; declined/unavailable elevation → use Windows Security button; offline scan not available in this phase (requires restart, cannot be cancelled; planned for Emergency Cleanup); Defender performs any threat actions under its own settings — AegisAV changes no Defender settings and deletes nothing; scan continues if AegisAV closes.
4. **History card**: newest-first list from `scan.get_history` (initial 20, **Load more** with `beforeId`). Row: scan type, status label (Completed / Stopped before completion / Failed / Start failed / Interrupted), local start time (or "start time unknown"), duration (scan time seconds or ended−started), source/initiator (`external` shows "outside AegisAV"), stop reason or error text when present. Empty state: "No scan history yet." plus a Refresh button.

### 11.3 Behavior details

- While disconnected from Core: page shows the standard disconnected state, disables Start/Cancel, keeps last loaded history visible with the stale indication used by other pages.
- Elapsed time is purely client-side and derived from a UTC timestamp; it keeps ticking accurately if the UI misses a push event.
- Dashboard/Updates keep using `defender.get_overview`; after a terminal `scan.status` event the store triggers an overview refresh (the Core cache is already invalidated), so "Last quick scan" timestamps update without a manual Refresh.
- All new UI remains Mica/theme aware using existing styles (`CardStyle`), keyboard accessible, and consistent with Protection/Updates pages.

---

## 12. Security guardrails mapping

| Guardrail | How this design satisfies it |
|---|---|
| No Defender setting changes / exclusions / quarantine / startup edits | Helper only runs `MpCmdRun -Scan` and `-Scan -Cancel`; no `Set-MpPreference`, no path arguments, no file operations. |
| No automatic remediation; no automatic file deletion | AegisAV never touches files; threats are listed only in Phase 6. |
| No UAC bypass; no automatic admin commands | Elevation only via `ShellExecuteExW("runas")` on our own binary after an explicit confirmed dialog; helper accepts 3 fixed actions and rejects everything else; no retries on decline. |
| No arbitrary PowerShell / user input in scripts | Event-log script is a compile-time constant with a fixed log name and event IDs; helper runs `MpCmdRun` with fixed argument arrays, no shell. |
| Honest state and progress | State is derived from Defender's own event log; no percentage; cancel only reported stopped on event 1002; errors and limitations shown verbatim. |
| Transparent sensitive operations | Pre-action dialog explains UAC, what runs, what changes (nothing), and that the scan continues if AegisAV closes. |
| Least privilege | App and Core unelevated; elevated helper short-lived, single-purpose, IPC-less. |
| Bounded IPC | Existing 64 KiB line limit and allowlist; new methods strict-validate params and consent. |

---

## 13. Testing strategy

**Implementation result (2026-12-31):** 101 automated Rust tests pass (84 unit + 17 integration); WinUI build 0 warnings / 0 errors; live UI checked read-only via Windows-MCP (idle state, real history imported from the Defender event log, start confirmation dialog rendered and declined with no request sent). The §13.4 live test plan is still pending explicit approval.

### 13.1 Rust unit tests (deterministic, no UAC, no real scan)

Injection seams in `ScanManager`: traits `ScanEventSource` (backlog + live events), `ElevatedLauncher` (returns helper handle/exit code/launch error), and a clock; production implementations are the PowerShell monitor and ShellExecuteEx launcher; tests use fakes.

- **State machine:** every transition in section 4 — start happy path; UAC cancelled; UAC failed; helper error before 1000 → `startFailed`; helper exit 0 without 1000 → `startUnconfirmed`; 90 s warning; 1000 adoption (own vs external by window/type); 1003/1004 pause/resume; 1001/1002/1005 terminals; cancel accepted/denied/declined; cancel timeout; 1001 after cancel → completed; terminal-only event without 1000; pre-boot unmatched 1000 → `interrupted`; after-boot unmatched 1000 → external active; duplicate RecordId ignored; duplicate Scan ID upsert; single-flight `scan_in_progress`/`busy`; no-start-while-monitoring-unhealthy.
- **Event parsing:** JSON lines built from real XML-derived fixtures (1000 quick/full/custom/scheduled, 1001 with H/M/S, 1002 scheduled skip + generic stop reason, 1003/1004, 1005 error); mapping by text and by index fallback; malformed line/unknown event skipped; canonical Scan ID; timestamps.
- **Monitor worker:** script constant contains no user input; JSON line reader caps line length; simulated process crash → restart with backoff and backlog reconcile; idle auto-stop; Core shutdown kills monitor.
- **Elevated launcher:** ERROR_CANCELLED → `elevationCancelled`; other errors → `elevationFailed`; exit-code → message mapping; only one launch at a time; helper arg validation (wrong argc, unknown action, extra args) → exit 20 without touching Defender (pure function unit test).
- **Elevated helper command construction:** action → exact `MpCmdRun.exe` argument arrays; `MpCmdRun` path resolution picks highest platform version, falls back; missing → 12 (filesystem fixtures in temp dir).
- **SQLite storage:** migration idempotence; insert/update/upsert by scan ID; history excludes `running`; pagination with `beforeId`/`limit`/`hasMore`; persistence across reopen; `AEGIS_DATA_DIR` isolation; corrupted/unwritable DB returns `storage_unavailable`; scan_id uniqueness.
- **IPC contracts:** `scan.get_status` shape; `scan.get_history` param validation; `scan.start` rejects missing/false consent, unknown scanType, unsupported `custom`/`offline`, missing fields, extra keys; `scan.cancel` validation; `scan_in_progress`/`no_active_scan`/`scan_not_cancellable`; `scan.status` event emitted on transitions (with fake manager in dispatch unit tests).

### 13.2 Rust integration tests (real environment, read-only)

- Spawn `aegis-core.exe --stdio`: `scan.get_status` returns a valid `ScanStatus` without any UAC prompt; `scan.get_history` returns a valid page; monitor backlog reads the real Defender Operational log (the machine has scan events) and reports `monitoringOk: true`; `system.shutdown` cleanly stops the monitor child (no orphan PowerShell).
- `scan.start` with `consent` missing/false → `invalid_params` (never launches elevation in tests). **No automated test invokes a valid `scan.start`/`scan.cancel`** — that would show a real UAC prompt or run a real scan.
- Helper mode: `aegis-core.exe --elevated-scan bogus` exits 20 immediately without side effects (unelevated, no UAC).

### 13.3 UI verification

- Build with 0 warnings/0 errors; verify the XAML compiler gotcha (property elements before content) during page authoring.
- Manual visual verification (Windows-MCP screenshots): all states using fake/fixture-driven status where needed (idle, elevationPending, starting, running external, paused, cancelRequested, notices, disconnected, empty/full history, Load more).
- Dialog behavior: declining the dialog sends no IPC request (verify via Core log); confirming calls the VM command.

### 13.4 Approved live test plan (only after implementation, with separate explicit user approval per action)

1. **UAC decline:** Start Quick → decline UAC → UI shows `elevationCancelled`, no event 1000 appears, state returns to idle.
2. **Quick scan:** Start Quick → approve UAC with admin credentials → event 1000 observed → Running with elapsed timer, no percentage → completes with 1001 → history row Completed, Dashboard/Updates last-scan timestamp refreshed.
3. **Cancel:** start Quick (or Full) → Cancel → approve UAC → verify event 1002/Stopped or honest "completed before cancel took effect"; verify 60 s timeout notice path if not confirmed.
4. **External monitoring:** start a scan from Windows Security UI → AegisAV shows Running (external) with real initiator/trigger without elevation → completes and appears in history.
5. **Single-flight:** click Start while a scan runs → blocked with `scan_in_progress` (no UAC prompt).
6. **Restart/AegisAV close:** close AegisAV during a running scan → scan continues; reopen → running scan rediscovered from event log.

Each live action (real scan, real cancellation) will be announced and confirmed separately; none is part of automated tests.

---

## 14. Implementation plan after approval (staged, each step independently verifiable)

1. **Storage groundwork:** add `rusqlite` bundled; `storage` module + `scan_runs` migration + unit tests; verify the native SQLite build with the GNU toolchain and that the binary size/compile time are acceptable (report actual numbers).
2. **Event model + monitor:** `scan/event.rs` parser + fixtures tests; fixed monitor script + persistent worker + line reader + restart/shutdown handling; read-only real-environment integration test.
3. **State machine:** `ScanManager` with injected `ScanEventSource`/`ElevatedLauncher`; full transition unit test matrix; history writes; notice codes.
4. **Elevated helper + launcher:** `--elevated-scan` mode with strict arg validation and `MpCmdRun` fixed commands (exit-code mapping, path resolution); `ShellExecuteExW` launcher worker; unit tests only (no real elevation).
5. **IPC:** protocol v3 constants/models in Contracts; Core dispatch for the four methods + `scan.status` event + error codes; contract tests; update `docs/API-CONTRACTS.md`.
6. **App:** Contracts models; `CoreClient` methods/events; `ScanStore`; `ScanViewModel`; `ScanPage` + dialogs; enable Scan nav; overview refresh after terminal scan; build 0/0.
7. **Docs & visual QA:** update README/ARCHITECTURE/SECURITY/ROADMAP; run the app and verify all UI states via Windows-MCP; run full `cargo test` and WinUI build.
8. **Stop and ask** for a separate approval before any live UAC / real scan test.

**Estimated new/changed files:** `src/aegis-core/src/scan/*`, `src/aegis-core/src/storage/*`, `src/aegis-core/src/{main.rs,ipc/*,system/mod.rs,defender/mod.rs (cache invalidation hook)}`, `src/aegis-core/Cargo.toml`, `src/AegisAV.Contracts/{Ipc/*,Models/Scan*.cs,Requests/Requests.cs,Responses/Responses.cs}`, `src/AegisAV.App/{Services/ICoreClient.cs,Services/CoreClient.cs,Services/ScanStore.cs,ViewModels/ScanViewModel.cs,Views/ScanPage.xaml(.cs),MainWindow.xaml(.cs)}`, docs.

---

## 15. Assumptions to verify during implementation and risks

| Assumption | Verification | Fallback if wrong |
|---|---|---|
| `MpCmdRun.exe -Scan -ScanType 1|2 -ReturnHR` run elevated blocks until scan end and returns meaningful HRESULT/exit code; `-Scan -Cancel -ReturnHR` returns 0 on accepted attempt and `0x80070005` on access denied | Approved live test (step 8) | Use `Start-MpScan -ScanType QuickScan|FullScan` inside the elevated helper (same WMI provider) and map cmdlet errors. |
| `ShellExecuteExW("runas")` on our own exe returns a waitable handle and exit code across the standard-user → admin-elevated boundary | Approved live test | Keep event-log-authoritative state; report helper result only when the handle is usable (state machine already treats events as authoritative). |
| `rusqlite` bundled compiles SQLite with LLVM-MinGW `gcc` under the GNU Rust target | First implementation step | Stop and report; do not swap storage silently without approval (fallback candidate: JSONL history file). |
| Event XML field names for 1003/1004/1005 match the probe docs (`Error Code`, `Error Description`, scan identity) | Parser unit fixtures + real event log inspection on first 1005 occurrence; tolerant name lookup with fallbacks | Text/message fallback extraction; events ignored for state if unparseable, never fatal. |
| Event-log query returns within the monitor's 1.5 s cadence | Measured ~150 ms; integration test | Slow the loop to 2–3 s; still event-driven. |
| Standard user can supply administrator credentials at the UAC prompt | Environment fact (UAC credential prompt) | If not, UI shows the honest limitation and the Windows Security fallback (design already covers it). |

---

## 16. Explicit non-actions verified so far

- No real scan was started, none was cancelled, and no UAC prompt was triggered (automated tests use fake launchers; the live start dialog was declined).
- No Defender setting, exclusion, quarantine entry, startup entry, or file was modified.
- Live UAC / real scan / real cancel testing (section 13.4) was verified on Windows 11 on 2027-01-01 (see `CHANGELOG.md` and `PROJECT-STATUS.md`).
