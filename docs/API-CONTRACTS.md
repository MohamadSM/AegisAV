# IPC API Contracts

Protocol version: **3** (Phase 5). Version 1 had `defender.get_status`; it was replaced by `defender.get_overview` in version 2. Version 3 adds the scan control and history methods plus the `scan.status` event (no existing method changed).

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
{ "type": "event", "event": "core.ready", "payload": { "protocolVersion": 3, "coreVersion": "0.1.0" } }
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
| `storage_unavailable` | Scan history database failed to open/read/write | yes |

Client-side-only codes (never sent by Core): `core_disconnected`, `request_cancelled`.

## Methods

### `system.health`

- Params: `{}` or omitted.
- Result: `CoreHealth`

```json
{ "coreVersion": "0.1.0", "protocolVersion": 3, "pid": 1234, "uptimeMs": 5000 }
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

## Events

### `core.ready`

- Sent once immediately after startup, before any request is processed.
- Payload: `{ "protocolVersion": 3, "coreVersion": "0.1.0" }`.
- UI rejects a mismatched `protocolVersion`.

### `scan.status`

- Payload: a full `ScanStatus` (same shape as `scan.get_status`).
- Emitted on state/notice changes (debounced ~120 ms so fast event pairs like the scheduled-scan skip do not flash intermediate states); not emitted on a timer. The UI also polls `scan.get_status` every 2 s while a scan is active or an action is pending.

## Method allowlist

Only the nine methods above are accepted: `system.health`, `system.shutdown`, `defender.get_overview`, `settings.get`, `settings.set_theme`, `scan.get_status`, `scan.start`, `scan.cancel`, `scan.get_history`. Any other method name returns `method_not_found`. There is no method to change Defender configuration, exclusions, quarantine, startup entries, or to execute arbitrary PowerShell/processes.
