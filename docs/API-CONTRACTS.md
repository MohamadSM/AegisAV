# IPC API Contracts

Protocol version: **7** (AegisAV 1.0.0-rc.1). Version 1 had `defender.get_status`; it was replaced by `defender.get_overview` in version 2. Version 3 added the scan control/history methods plus the `scan.status` event. Version 4 added the cached threat snapshot methods (`threats.*`) plus the `threats.status` event. Version 5 added the Action Log (`actions.list`), Smart Protection assessment/update methods (`smart.*`) and the `smart.update_status` event. Versions 6–7 add the Emergency Cleanup, Startup Isolation, Application Recovery, Notification feed, Diagnostics and Reports methods (`emergency.get_status`, `startup.list`, `startup.disable`, `startup.restore`, `recovery.get_overview`, `notifications.get_feed`, `system.get_diagnostics`, `reports.generate`) and the `not_supported` / `conflict` error codes. No existing method changed shape.

## Transport

- Process: `aegis-core.exe --stdio`; communication over stdin/stdout of the child process.
- Encoding: UTF-8, newline-delimited JSON (one compact JSON object per line).
- stdout carries protocol messages only; logs are written to stderr.
- Maximum inbound request line: **65,536 bytes**. Oversized lines are drained and answered with `message_too_large` (id `null`); the connection stays open.
- Malformed JSON, missing/non-integer id, or empty method are answered with `invalid_request` without closing the connection.

## Envelopes

Request (UI → Core):

```json
{ "id": 12, "method": "defender.get_overview", "params": { "forceRefresh": true } }
```

Success response:

```json
{ "id": 12, "ok": true, "result": { } }
```

Error response:

```json
{ "id": 12, "ok": false, "error": { "code": "defender_unavailable", "message": "...", "retryable": true } }
```

Event (Core → UI):

```json
{ "type": "event", "event": "core.ready", "payload": { "protocolVersion": 7, "coreVersion": "1.0.0-rc.1" } }
```

`id` is a non-negative integer assigned by the UI. Error `id` is `null` when the request id could not be determined.

## Error codes

| Code | Meaning | Retryable |
|---|---|---|
| `invalid_request` | Malformed JSON, bad/missing id, empty method, message too large | no |
| `invalid_params` | Unknown parameter, wrong type, invalid enum value, unexpected parameters | no |
| `method_not_found` | Method not in allowlist | no |
| `message_too_large` | Inbound line exceeds 64 KiB | no |
| `defender_unavailable` | Defender query failed (PowerShell failure, cmdlet/policy error, unexpected output) | yes |
| `timeout` | Defender query exceeded the 20 s limit | yes |
| `busy` | Another Defender operation or scan control operation is already in flight | yes |
| `shutting_down` | Core is exiting / query cancelled by shutdown | no |
| `internal_error` | Local failure (e.g., saving settings) | no |
| `scan_in_progress` | A scan is already active/pending; starting another is refused | yes |
| `no_active_scan` | `scan.cancel` with no active scan | no |
| `scan_not_cancellable` | Active scan type is not Quick/Full, is still starting, or cancellation was already requested | no |
| `monitoring_unavailable` | Defender event-log monitor is not ready/healthy; scan state cannot be verified | yes |
| `storage_unavailable` | Local SQLite database (history, threats, actions, startup backups) failed to open/read/write | yes |
| `not_supported` | Operation is not supported for this target (e.g. disabling a machine-scope startup entry, or an unknown startup id) | no |
| `conflict` | Operation conflicts with the current state (e.g. restoring a startup entry whose original target already exists or whose backup is missing) | no |

Client-side-only codes (never sent by Core): `core_disconnected`, `request_cancelled`.

## Methods

### `system.health`

- Params: `{}` or omitted.
- Result: `CoreHealth`

```json
{ "coreVersion": "1.0.0-rc.1", "protocolVersion": 7, "pid": 1234, "uptimeMs": 5000 }
```

### `system.shutdown`

- Params: `{}` or omitted.
- Result: `{ "shuttingDown": true }`, then Core exits after joining in-flight workers (cancelling any running Defender query).

### `defender.get_overview`

- Params: `{}` or `{ "forceRefresh": true|false }`. Unknown keys and non-boolean values are rejected with `invalid_params`.
- `forceRefresh` defaults to `false`. Core caches the last successful overview for 5 seconds; within that window a non-forced request returns the cached snapshot with `fromCache: true` and the original `capturedAtUnixMs`. `forceRefresh: true` always runs a new query.
- Single-flight: only one Defender query runs at a time; concurrent requests receive `busy` (retryable).
- Result: `DefenderOverview`

```json
{
  "status": {
    "amServiceEnabled": true,
    "antivirusEnabled": true,
    "realTimeProtectionEnabled": true,
    "isTamperProtected": true,
    "tamperProtectionSource": "Signatures",
    "behaviorMonitorEnabled": true,
    "ioavProtectionEnabled": true,
    "nisEnabled": true,
    "antispywareEnabled": true,
    "onAccessProtectionEnabled": true,
    "runningMode": "Normal",
    "antivirusSignatureVersion": "1.469.46.0",
    "antivirusSignatureLastUpdated": "2026-12-30T16:37:44.0000000Z",
    "antivirusSignatureAge": 0,
    "amEngineVersion": "1.1.26110.12",
    "amProductVersion": "4.18.26110.10",
    "amServiceVersion": "4.18.26110.10",
    "defenderSignaturesOutOfDate": false,
    "fullScanRequired": false,
    "rebootRequired": false,
    "quickScanAge": 1,
    "fullScanAge": 0,
    "quickScanStartTime": "2026-12-30T07:11:44.1990000Z",
    "quickScanEndTime": "2026-12-30T07:17:28.9370000Z",
    "fullScanStartTime": "2026-12-30T14:13:12.8220000Z",
    "fullScanEndTime": "2026-12-30T19:25:14.5590000Z",
    "quickScanOverdue": false,
    "fullScanOverdue": false,
    "capturedAtUnixMs": 1798705579680
  },
  "preferences": {
    "mapsReporting": 2,
    "submitSamplesConsent": 2,
    "cloudBlockLevel": 0,
    "puaProtection": 1,
    "enableNetworkProtection": 0
  },
  "fromCache": false
}
```

Field notes:

- Required status fields are always present; optional fields are `null` when the Defender version does not report them (`isTamperProtected`, `tamperProtectionSource`, `antispywareEnabled`, `onAccessProtectionEnabled`, `runningMode`, `antivirusSignatureLastUpdated`, scan age/time/overdue fields).
- Timestamps are ISO 8601 UTC strings (local display conversion is done by the UI).
- `preferences` is `null` if `Get-MpPreference` fails; status is still returned.
- Raw preference value meanings (UI maps to labels):
  - `mapsReporting`: 0 Off, 1 Basic, 2 Advanced.
  - `submitSamplesConsent`: 0 Always prompt, 1 Send safe samples automatically, 2 Never send, 3 Send all samples automatically.
  - `cloudBlockLevel`: 0 Default, 1 Moderate, 2 High, 4 High plus, 6 Zero tolerance.
  - `puaProtection` / `enableNetworkProtection`: 0 Off, 1 On, 2 Audit mode.
- `capturedAtUnixMs` is the time the Defender data was actually read (not when a cached copy was served).

### `settings.get`

- Params: `{}` or omitted.
- Result: `UiSettings` — `{ "theme": "system" | "light" | "dark" }`.

### `settings.set_theme`

- Params: `{ "theme": "system" | "light" | "dark" }` (required; any other value → `invalid_params`).
- Result: updated `UiSettings`. Persisted atomically to `%LOCALAPPDATA%\AegisAV\settings.json` (override with `AEGIS_DATA_DIR`, used by tests).

### `scan.get_status`

- Params: `{}` or omitted. Starts the event-log monitor lazily if it is not running.
- Result: `ScanStatus`. Pure read of Core state; never elevates and never blocks on UAC.

```json
{
  "active": null,
  "pendingAction": null,
  "notice": null,
  "lastScan": null,
  "monitoringOk": true,
  "canStartQuick": true,
  "canStartFull": true,
  "canCancel": false
}
```

Field notes:

- `active` is `null` or:

```json
{
  "scanId": "{A5562953-9C51-4B77-8B67-C02C7ACF7144}",
  "scanType": "quick",
  "phase": "running",
  "source": "aegisav",
  "startedAtUnixMs": 1798649592822,
  "initiator": "DEVBOX\\MohamadSM",
  "trigger": "Not specified",
  "cancelRequested": false
}
```

  - `scanType`: `quick` | `full` | `custom` | `unknown`.
  - `phase`: `elevationPending` | `starting` | `running` | `paused`.
  - `source`: `aegisav` | `external`. `scanId`, `startedAtUnixMs`, `initiator`, `trigger` are `null` while `elevationPending`.
- `pendingAction`: `startQuick` | `startFull` | `cancel` | `null` while a UAC/helper launch or cancel result is in flight.
- `notice`: `null` or `{ "code", "severity": "info"|"warning"|"error", "message", "atUnixMs" }`. Notice codes: `elevationCancelled`, `elevationFailed`, `startFailed`, `startUnconfirmed`, `startTimeoutWarning`, `cancelRequested`, `cancelFailed`, `cancelTimeout`, `scanAlreadyRunning`, `monitorError`, `monitorRecovered`.
- `lastScan`: `null` or the most recent terminal `ScanRecord` (see `scan.get_history`).
- `monitoringOk`: event-log monitor is running, reconciled, and healthy.
- `canStartQuick` / `canStartFull`: no active scan, no pending action, monitor healthy.
- `canCancel`: active scan is Quick/Full in `running`/`paused`, not already cancel-requested, no pending action, monitor healthy.

### `scan.start`

- Params: `{ "scanType": "quick" | "full", "consent": true }` — both fields required; `consent` must be the literal boolean `true`; unknown keys and other scan types (including `custom`/`offline`) are rejected with `invalid_params`.
- Result: `{ "accepted": true }` immediately. The UAC prompt runs asynchronously; progress and errors arrive via `scan.status` and `notice`.
- Errors: `invalid_params`, `busy` (another control operation is pending), `scan_in_progress` (a scan is already active, verified against a fresh event-log reconciliation), `monitoring_unavailable`, `shutting_down`.
- Core never calls this on its own; elevation only happens after the UI's explicit confirmation dialog.

### `scan.cancel`

- Params: `{ "consent": true }` — required literal `true`; unknown keys rejected.
- Result: `{ "accepted": true }` immediately. Cancellation is best-effort and confirmed only by Defender event 1002 (stopped) or 1001 (finished first).
- Errors: `invalid_params`, `busy`, `monitoring_unavailable`, `no_active_scan`, `scan_not_cancellable`, `shutting_down`.

### `scan.get_history`

- Params: `{}` or `{ "limit": 1..100, "beforeId": <positive integer> }` (default limit 20). Unknown keys, non-integers, out-of-range values → `invalid_params`.
- Result: `ScanHistoryPage` — `{ "items": [ScanRecord...], "hasMore": bool }`, newest first by local row `id`, excluding rows still `running`.
- Errors: `invalid_params`, `storage_unavailable`, `shutting_down`.
- `ScanRecord`:

```json
{
  "id": 42,
  "scanId": "{A5562953-9C51-4B77-8B67-C02C7ACF7144}",
  "scanType": "full",
  "source": "external",
  "status": "completed",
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

  - `status`: `running` (never returned by history) | `completed` | `stopped` | `failed` | `startFailed` | `interrupted`.

### `threats.get_overview`

- Params: `{}` or omitted. Pure read of cached snapshot state; never runs the slow Defender query.
- Result: `ThreatOverview`:

```json
{
  "loaded": true,
  "capturedAtUnixMs": 1798746500000,
  "refreshState": "idle",
  "refreshStartedAtUnixMs": null,
  "lastError": null,
  "refreshDurationMs": 504800,
  "summary": {
    "threatsTotal": 1232,
    "activeThreats": 0,
    "executedThreats": 0,
    "detectionsTotal": 2479,
    "failedActions": 0
  },
  "refreshTimeoutSeconds": 900
}
```

- `refreshState`: `idle` | `running` | `failed`. A failed refresh keeps the previous snapshot (`loaded` stays `true`) and reports `lastError`.
- `summary.failedActions` counts detections whose Defender `ActionSuccess` is false.

### `threats.refresh`

- Params: `{}` or omitted.
- Result: `ThreatsStatus` (same fields as `ThreatOverview` minus `refreshTimeoutSeconds`) with `refreshState: "running"`.
- Starts a background read-only snapshot query through the fixed Defender CIM script (`MSFT_MpThreat` + `MSFT_MpThreatDetection`, timeout 900 s) and returns immediately. Completion/failure is pushed via the `threats.status` event and persisted in SQLite.
- Errors: `busy` (a refresh is already running, retryable), `storage_unavailable`, `shutting_down`, `invalid_params` (any parameter).

### `threats.list`

- Params: `{}` or `{ "limit": 1..200, "offset": 0..1000000, "onlyActive": true|false }` (defaults 50 / 0 / false). Unknown keys and wrong types → `invalid_params`.
- Result: `ThreatPage` — `{ "items": [ThreatRecord...], "total", "offset", "limit", "hasMore", "loaded" }`.
- Order: active first, then severity ID descending, then name (case-insensitive).
- `ThreatRecord`:

```json
{
  "threatId": 335323,
  "threatName": "PUA:Win32/FRProxy",
  "severity": "low",
  "severityId": 1,
  "categoryId": 9,
  "isActive": false,
  "didThreatExecute": false,
  "rollupStatus": 0,
  "typeId": 1,
  "resources": ["C:\\path\\file.exe"],
  "detectionCount": 2
}
```

- `severity`: `low` | `moderate` | `high` | `severe` | `unknown` (from Defender `SeverityID` 1–4; other values → `unknown`). `detectionCount` is computed from stored detections.

### `threats.list_detections`

- Params: `{}` or `{ "limit": 1..200, "offset": 0..1000000, "threatId": <positive integer> }`. Unknown keys/wrong types → `invalid_params`.
- Result: `ThreatDetectionPage` — `{ "items": [ThreatDetectionRecord...], "total", "offset", "limit", "hasMore", "loaded" }`, newest `initialDetectionUnixMs` first (null times last).
- `ThreatDetectionRecord`:

```json
{
  "detectionId": "{A2FB4136-040D-493B-B0E8-1CBFF1067CCD}",
  "threatId": 335323,
  "threatName": "PUA:Win32/FRProxy",
  "initialDetectionUnixMs": 1798700000000,
  "lastStatusChangeUnixMs": null,
  "remediationUnixMs": null,
  "threatStatusId": 3,
  "cleaningActionId": 2,
  "actionSuccess": true,
  "detectionSourceTypeId": 2,
  "currentExecutionStatusId": 0,
  "additionalActionsBitmask": 0,
  "threatStatusErrorCode": 0,
  "amProductVersion": "4.18.26110.10",
  "processName": null,
  "domainUser": null,
  "resources": ["C:\\path\\file.exe"]
}
```

- Defender's raw `ThreatStatusID`, `CleaningActionID`, and `DetectionSourceTypeID` are always returned; the UI maps only well-known small IDs to labels and shows raw IDs otherwise (no guessed meanings).

### `actions.list`

- Params: `{}` or `{ "limit": 1..100, "offset": 0..1000000, "type": "<action type>" }` (defaults 50 / 0 / all). `type` must be a short identifier (letters, digits, `.`, `_`, `-`; max 64). Unknown keys/wrong types → `invalid_params`.
- Result: `ActionPage` — `{ "items": [ActionRecord...], "total", "offset", "limit", "hasMore" }`, newest first by id.
- `ActionRecord`:

```json
{
  "id": 3,
  "actionType": "scan.start",
  "target": "quick",
  "status": "declined",
  "requestedAtUnixMs": 1798750000000,
  "completedAtUnixMs": 1798750005000,
  "outcome": "Windows elevation was cancelled. No scan was started.",
  "errorCode": "elevation_cancelled",
  "reversible": false,
  "undoInfo": null
}
```

- `status`: `pending` | `succeeded` | `failed` | `declined`. Known `actionType` values: `scan.start`, `scan.cancel`, `update.signatures`, `startup.disable`, `startup.restore`. Guided-only steps such as application repair are never executed, so no `app.repair` action is ever recorded.
- Rows are created when a consented operation is accepted, and completed when its real outcome is known (UAC declined, launch failure, helper exit, verification result). Rows left `pending` after a crash are shown as pending; nothing is silently rewritten.

### `smart.get_health`

- Params: `{}` or omitted. Read-only assessment; may run the Defender status query (5 s cache) and reads the cached threat snapshot. Never elevates.
- Result: `SmartHealth`:

```json
{
  "generatedAtUnixMs": 1798760000000,
  "score": 90,
  "band": "attention",
  "overviewAvailable": true,
  "overviewError": null,
  "threatsSnapshotLoaded": true,
  "factors": [
    { "id": "realtime_protection", "title": "Real-time protection", "status": "pass", "weight": 25, "earned": 25, "detail": "..." }
  ],
  "recommendations": [
    { "id": "failed_actions", "title": "Review detections whose action did not succeed", "detail": "...", "kind": "open_windows_security" }
  ],
  "unresolvedThreats": [],
  "unresolvedThreatsTotal": 0
}
```

- `band`: `healthy` (score ≥ 85 and no warnings/failures) | `attention` | `at_risk` (score < 60 or a critical failure in real-time protection, signatures, or active threats).
- Factors (weights sum to 100): `realtime_protection` 25, `active_threats` 20, `signatures` 20, `tamper` 10, `running_mode` 5, `quick_scan` 10, `full_scan` 10. Status: `pass` (full weight), `warn` (half weight), `fail`/`unknown` (0). Each factor carries a human-readable `detail`.
- Missing data is reported as `unknown` (score 0 for that factor) and adds recommendations (`open_windows_security` when overview is unavailable, `load_threat_data` when no threat snapshot is loaded); it is never presented as healthy.
- Recommendation `kind`: `open_windows_security` | `update_signatures` | `start_quick_scan` | `start_full_scan` | `load_threat_data` | `none`.
- `unresolvedThreats`: up to 10 threats that are active in Defender or have detections with `ActionSuccess == false`; `unresolvedThreatsTotal` is the full count.

### `smart.get_update_status`

- Params: `{}` or omitted.
- Result: `SignatureUpdateStatus`:

```json
{
  "phase": "idle",
  "startedAtUnixMs": 1798760000000,
  "finishedAtUnixMs": 1798760040000,
  "before": { "version": "1.469.56.0", "lastUpdatedIso": "2026-12-31T11:46:01Z", "ageDays": 0, "outOfDate": false },
  "after": { "version": "1.469.56.0", "lastUpdatedIso": "2026-12-31T11:46:01Z", "ageDays": 0, "outOfDate": false },
  "verified": false,
  "message": "Update command completed, but Defender still reports 1.469.56.0 ... Signatures may already have been current.",
  "lastError": null
}
```

- `phase`: `idle` | `requestingApproval` | `updating` | `verifying`. `verified`: `true` (version or update timestamp changed), `false` (unchanged), `null` (no before state or verification failed). `before`/`after` reflect the most recent operation.

### `smart.update_signatures`

- Params: `{ "consent": true }` — required literal `true`; unknown keys/wrong types → `invalid_params`.
- Result: `SignatureUpdateStatus` with `phase: "requestingApproval"` (immediate). Progress and outcome arrive via the `smart.update_status` event and SQLite action log.
- Flow: captures the before signature state (if readable) → real UAC prompt (`--elevated-scan update-signatures` running the fixed `Update-MpSignature` script, 180 s timeout) → after the helper exits 0, re-reads Defender status (force fresh) and compares version/update time → completes.
- Errors: `invalid_params`, `busy` (update already in progress), `shutting_down`. UAC decline and helper/verification failures are reported in the status and recorded as `update.signatures` actions (`declined`/`failed`/`succeeded`, with `elevation_cancelled`, `elevation_failed`, `helper_exit_N`, or verification text).
- Core never calls this on its own; the UI confirmation dialog precedes the request.

### `emergency.get_status`

- Params: `{}` or omitted. Runs on a worker thread; read-only assessment built from the Defender overview (5 s cache + a fresh read if needed), the cached threat snapshot and the smart health rules. Never elevates and never performs cleanup.
- Result: `EmergencyStatus`:

```json
{
  "generatedAtUnixMs": 1798763538000,
  "level": "elevated",
  "title": "Protection needs attention",
  "summary": "Defender reports warnings that should be reviewed (such as unsuccessful remediation actions, outdated signatures, or overdue scans). No automatic remediation is attempted.",
  "overviewAvailable": true,
  "overviewError": null,
  "threatsSnapshotLoaded": true,
  "activeThreats": 0,
  "executedThreats": 10,
  "failedDetections": 841,
  "threatsTotal": 61,
  "detectionsTotal": 2479,
  "signals": [
    { "id": "protection", "title": "Protection", "status": "ok", "detail": "Real-time protection is on." },
    { "id": "active_threats", "title": "Active threats", "status": "ok", "detail": "No active threats are reported." },
    { "id": "signatures", "title": "Security intelligence", "status": "ok", "detail": "Security intelligence is current." },
    { "id": "scans", "title": "Scan recency", "status": "warning", "detail": "..." },
    { "id": "tamper", "title": "Tamper protection", "status": "ok", "detail": "..." }
  ],
  "unresolvedThreats": [],
  "unresolvedThreatsTotal": 0,
  "steps": [
    { "order": 1, "title": "Review detections whose action did not succeed", "detail": "...", "actionKind": "open_threat_center" }
  ],
  "highVolume": true,
  "highVolumeNote": "Large Defender history (61 threats, 2479 detections): AegisAV queries it only through a bounded background refresh and serves paginated views from the local SQLite cache; the full list is never loaded into the UI at once."
}
```

- `level`: `normal` | `watch` | `elevated` | `critical`. Deterministic rule: any signal `critical` → `critical`; else any `warning` → `elevated`; else any `unknown` → `watch`; else `normal`. Signal `status`: `ok` | `warning` | `critical` | `unknown`.
- `signals` ids: `protection`, `active_threats`, `signatures`, `scans`, `tamper`.
- `unresolvedThreats`: up to 50 unresolved threats (active in Defender or detections with `ActionSuccess == false`), same shape as in `smart.get_health`.
- `steps`: ordered guidance only (1..n). `actionKind` is a UI hint: `open_windows_security` | `open_threat_center` | `update_signatures` | `start_quick_scan` | `start_full_scan` | `none`. AegisAV never removes, quarantines, edits settings, or runs cleanup commands automatically.

### `startup.list`

- Params: `{}` or omitted. Read-only inventory of startup entries from the registry Run keys and the user/all-users Startup folders. Never elevates.
- Result: `StartupInventory`:

```json
{
  "generatedAtUnixMs": 1798763720000,
  "entries": [
    {
      "id": "hkcu-run:ExampleApp",
      "name": "ExampleApp",
      "command": "\"C:\\Program Files\\Example\\app.exe\" --autostart",
      "location": "hkcu_run",
      "scope": "user",
      "state": "active",
      "canDisable": true,
      "canRestore": false
    }
  ],
  "isolatedCount": 0,
  "limitationsNote": "Machine-level entries (HKLM Run and the all-users Startup folder) are listed read-only; user-level entries (HKCU Run and your Startup folder) can be isolated and restored exactly from a local backup with explicit confirmation; no elevation is needed."
}
```

- Entry `id` prefixes: `hkcu-run:<name>` (HKCU Run, user), `hklm-run:<name>` (HKLM Run 64-bit view, machine), `hklm32-run:<name>` (HKLM Run 32-bit view, machine), `user-startup:<filename>` (user Startup folder), `machine-startup:<filename>` (all-users Startup folder).
- `location`: `hkcu_run` | `hklm_run` | `hklm_run_32` | `user_startup_folder` | `machine_startup_folder`.
- `scope`: `user` | `machine`. `state`: `active` | `isolated`. `canDisable`: user-scope active entries only. `canRestore`: isolated entries only.
- Isolated entries are restored from active rows in the `startup_isolations` table (SQLite schema v4); backups live in `<data_dir>/startup-backup/`.

### `startup.disable`

- Params: `{ "id": "<entry id>", "consent": true }` — both required; `consent` must be the literal boolean `true`; unknown keys rejected with `invalid_params`.
- Result: updated `StartupInventory` (the isolated entry now appears with `state: "isolated"`, `canDisable: false`, `canRestore: true`).
- Behavior (user scope only, no elevation): HKCU Run values are read (value + registry kind) and deleted from the registry, then recorded in `startup_isolations`; Startup folder files are moved into a backup directory under `<data_dir>/startup-backup/`. Every change is recorded as a `startup.disable` action (`pending` → `succeeded`/`failed`). If the SQLite record cannot be written after a registry delete, the original value is written back (rollback).
- Errors: `invalid_params`, `not_supported` (machine-scope entries; no action is recorded), `storage_unavailable`, `internal_error` (state or rollback failure, recorded in the action log). Machine-level entries are never modified.

### `startup.restore`

- Params: `{ "id": "<entry id>", "consent": true }` — both required literal rules as above.
- Result: updated `StartupInventory` (entry returns to `state: "active"` with its original value/kind or file).
- Behavior: requires an active isolation record. HKCU Run values are rewritten with the original value name, data and registry kind (resolved from the backup directory for file backups); the startup folder file is moved back from the backup. Marked restored in SQLite and recorded as a `startup.restore` action (`succeeded`/`failed`).
- Errors: `invalid_params`, `not_supported` (machine scope/unknown id), `conflict` (the original registry value or file already exists — nothing is overwritten — or the backup is missing), `storage_unavailable`, `internal_error`.

### `recovery.get_overview`

- Params: `{}` or omitted. Runs on a worker thread; read-only. Maps affected files from unresolved threats in the cached Defender threat snapshot to installed applications (read from the HKLM/WOW6432/HKCU uninstall registry keys via a fixed PowerShell script, 25 s timeout, cached 300 s) and checks whether each file currently exists (metadata only; never scans, modifies, or opens file content).
- Result: `RecoveryOverview`:

```json
{
  "generatedAtUnixMs": 1798765114000,
  "threatsSnapshotLoaded": true,
  "installedAppsScanned": 415,
  "registryReadOk": true,
  "registryError": null,
  "affectedFiles": [
    {
      "path": "C:\\Program Files\\Example\\app.exe",
      "exists": false,
      "sizeBytes": null,
      "lastModifiedUnixMs": null,
      "threatIds": [2147727000],
      "threatNames": ["Trojan:Win32/Example"],
      "appName": "Example App"
    }
  ],
  "affectedFilesTotal": 1,
  "affectedApps": [
    {
      "name": "Example App",
      "publisher": "Example Corp",
      "version": "1.2.3",
      "installLocation": "C:\\Program Files\\Example\\",
      "registryScope": "HKLM",
      "affectedFileCount": 1,
      "filesPresent": 0,
      "filesMissing": 1,
      "threatNames": ["Trojan:Win32/Example"]
    }
  ],
  "notes": [
    "This analysis is read-only. AegisAV does not repair, reinstall, or modify applications automatically in this phase; use Windows Security for threat remediation and reinstall affected applications from their official source if needed."
  ]
}
```

- `affectedFiles`: capped at 200 items; `affectedApps`: capped at 100. `affectedFilesTotal` is the full count. `appName` is matched by the longest normalized install-location prefix (Defender resource prefixes such as `containerfile:_`, `file:_`, `webfile:_` are stripped). `registryReadOk: false` (with `registryError`) means the installed-app list was unavailable; affected files are still returned without app mapping.
- No repair, reinstall, uninstall, or file operation exists in this method.

### `notifications.get_feed`

- Params: `{}` or `{ "limit": 1..100, "offset": 0..1000000 }` (defaults 50 / 0). Unknown keys / wrong types → `invalid_params`.
- Result: `NotificationFeed` merging recent detections (up to 200), recent scans (up to 200) and actions (up to 100), newest first, duplicate ids removed:

```json
{
  "generatedAtUnixMs": 1798764400000,
  "items": [
    {
      "id": "detection:{A2FB4136-040D-493B-B0E8-1CBFF1067CCD}",
      "kind": "detection",
      "severity": "info",
      "title": "Defender detection: PUA:Win32/FRProxy",
      "detail": "Defender action ID 9 · status ID 106 · action success: true · resource: C:\\path\\file.exe",
      "timestampUnixMs": 1798700000000,
      "threatId": 335323,
      "fileVerification": "present",
      "verificationDetail": "Current-file check: still present on disk: C:\\path\\file.exe"
    }
  ],
  "total": 234,
  "offset": 0,
  "limit": 50,
  "hasMore": true,
  "notes": [
    "History correlates the most recent Defender detections, AegisAV scan history, and recorded actions into one local feed; no desktop notification or cloud service is used.",
    "Current-file verification checks whether the referenced local path exists right now; it does not scan or modify the file."
  ]
}
```

- `kind`: `detection` | `scan` | `action`. `severity`: `info` | `warning`. `fileVerification` (detection items returned in this page only): `present` | `missing` | `null`; existence is checked locally per returned item (never a scan). No desktop toast notifications are sent.

### `system.get_diagnostics`

- Params: `{}` or omitted. Read-only local runtime/storage counters; nothing is uploaded.
- Result: `Diagnostics`:

```json
{
  "generatedAtUnixMs": 1798764000000,
  "coreVersion": "1.0.0-rc.1",
  "protocolVersion": 7,
  "pid": 4740,
  "uptimeMs": 63310,
  "databaseSizeBytes": 1052672,
  "scanRuns": 34,
  "threatRecords": 61,
  "detectionRecords": 2479,
  "actionRecords": 0,
  "activeStartupIsolations": 0,
  "threatsSnapshotLoaded": true,
  "lastThreatRefreshState": "idle",
  "lastThreatRefreshDurationMs": 221266
}
```

### `reports.generate`

- Params: `{ "format": "markdown" | "json" }` — required; unknown keys / other formats → `invalid_params`. Runs on a worker thread; may take up to ~25 s when the Defender overview is not cached.
- Result: `ReportDocument`:

```json
{
  "generatedAtUnixMs": 1798764000000,
  "format": "markdown",
  "fileExtension": "md",
  "suggestedFileName": "aegisav-report-20270101-051927.md",
  "content": "# AegisAV Report\n\n- Generated (UTC): 2027-01-01 05:19:27 UTC\n- Core version: 1.0.0-rc.1 · Protocol: 7\n..."
}
```

- Content sections: health score/band + factor table, recommendations, unresolved threats, recent scans (last 10), recent actions (last 10), diagnostics. Markdown or pretty-printed JSON. Generated locally in memory; the UI lets the user save it or copy it. No telemetry.
- Errors: `invalid_params`, `timeout`, `storage_unavailable`, `shutting_down`.

## Events

### `core.ready`

- Sent once immediately after startup, before any request is processed.
- Payload: `{ "protocolVersion": 7, "coreVersion": "1.0.0-rc.1" }`.
- UI rejects a mismatched `protocolVersion`.

### `scan.status`

- Payload: a full `ScanStatus` (same shape as `scan.get_status`).
- Emitted on state/notice changes (debounced ~120 ms so fast event pairs like the scheduled-scan skip do not flash intermediate states); not emitted on a timer. The UI also polls `scan.get_status` every 2 s while a scan is active or an action is pending.

### `threats.status`

- Payload: `ThreatsStatus` (same shape as `ThreatOverview` minus `refreshTimeoutSeconds`).
- Emitted when a threat snapshot refresh starts (`refreshState: "running"`) and when it finishes (`idle`, snapshot saved) or fails (`failed`, previous snapshot kept). The UI reloads the paginated lists when a running refresh finishes.

### `smart.update_status`

- Payload: `SignatureUpdateStatus` (same shape as `smart.get_update_status`).
- Emitted on every update phase transition (`requestingApproval` → `updating` → `verifying` → `idle`) and on UAC decline/failure. The UI refreshes the health assessment and the shared Defender overview when a running update finishes.

## Method allowlist

Only the twenty-five methods above are accepted: `system.health`, `system.shutdown`, `system.get_diagnostics`, `defender.get_overview`, `settings.get`, `settings.set_theme`, `scan.get_status`, `scan.start`, `scan.cancel`, `scan.get_history`, `threats.get_overview`, `threats.refresh`, `threats.list`, `threats.list_detections`, `actions.list`, `smart.get_health`, `smart.get_update_status`, `smart.update_signatures`, `emergency.get_status`, `startup.list`, `startup.disable`, `startup.restore`, `recovery.get_overview`, `notifications.get_feed`, `reports.generate`. Any other method name returns `method_not_found`.

There is no method to change Defender configuration, exclusions, apply or restore quarantine, remove threats, run arbitrary PowerShell/processes, or modify machine-scope startup entries. The only methods that change local state are `settings.set_theme`, `scan.start`/`scan.cancel` (via consented UAC helper), `smart.update_signatures` (via consented UAC helper), and `startup.disable`/`startup.restore` (user-scope startup entries only, explicit `consent: true`, reversible from local backup, never elevated).
