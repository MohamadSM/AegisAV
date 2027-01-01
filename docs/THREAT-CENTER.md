# Threat Center (Phase 6) — Data Source, Performance, and Honesty Notes

Status: implemented and verified read-only on 2026-12-31/2027-01-01.

## Data source

- Windows Defender WMI/CIM provider namespace `root/Microsoft/Windows/Defender`, classes `MSFT_MpThreat` (10 properties) and `MSFT_MpThreatDetection` (17 properties), read through a fixed compile-time PowerShell script using `Get-CimInstance`. No parameters, no user input, no writes.
- All Defender fields returned by the provider are captured (IDs, flags, resources, timestamps, product version). No threat is created, removed, quarantined, allowed, or restored by AegisAV.

## Measured performance (development machine, standard user)

This machine has a large Defender history (1,232 threats, 2,479 detections), which makes the provider very slow and highly variable:

| Operation | Observed |
|---|---|
| `Get-CimInstance MSFT_MpThreat` (full or projected WQL) | ~156 s, ~308 s (varies widely) |
| `Get-CimInstance MSFT_MpThreatDetection` | ~75 s, ~190 s |
| PowerShell object conversion (both lists) | ~7 s total |
| JSON payload size | ~223 KB (threats) + ~1.5 MB (detections) |

Consequences reflected in the design:

- Threat data is **never queried on page open synchronously**. Reads (`threats.get_overview`, `threats.list`, `threats.list_detections`) only touch the local SQLite snapshot.
- `threats.refresh` runs the query on a background worker with a 900 s timeout and a single-flight `busy` guard. The UI shows real progress state (`running`), then `idle` (with capture time and query duration) or `failed` (with the previous snapshot kept and the error shown).
- The worker is killed if Core shuts down (query cancelled; the next Core start shows the previous snapshot as still loaded, with no false "fresh" data).

## Live verification (2027-01-01)

The real read-only refresh was executed against this machine's Defender store and completed in 221 s (another run took 3 min 41 s), producing:

- 61 unique threats from 1,232 provider rows (the provider repeats rows for the same `ThreatID`; AegisAV deduplicates by Threat ID and merges file resources).
- 2,479 detections; 10 threats with `DidThreatExecute=true`; 0 active threats; 841 detections with `ActionSuccess=false`.
- Query timeout is 900 s; failures keep the previous snapshot and are surfaced verbatim.

Two live-only bugs were found and fixed during verification: PowerShell's earlier resource helper produced nested arrays (`[["path"]]`); the script now emits flat arrays and the Rust parser defensively flattens nested arrays; duplicate ThreatID/DetectionID rows are merged in the parser and `INSERT OR REPLACE` is used defensively in SQLite.

## Honest labels

- Severity: Defender `SeverityID` 1 Low, 2 Moderate, 3 High, 4 Severe; any other value → Unknown. The raw ID is always displayed.
- `ThreatStatusID`: labels for 1 Detected, 2 Cleaned, 3 Quarantined, 4 Removed, 5 Allowed, 6 Blocked; any other value (for example 106 observed on this machine) is displayed as `Status ID N` rather than guessed. The raw status ID is shown in the detection details.
- `CleaningActionID`: labels for 1 Clean, 2 Quarantine, 3 Remove, 4 Allow, 5 User-defined, 6 No action, 7 Block; other values (for example 9 observed) are displayed as `Action ID N`.
- `ActionSuccess` is shown verbatim ("Defender reports the action succeeded / did NOT succeed"); the overview counts detections with `ActionSuccess == false` as "failed actions".
- Dates are converted from CIM `DateTime` to Unix milliseconds in PowerShell (UTC), then formatted locally in the UI. Null timestamps are shown as unknown.

## Remediation and limits

- Phase 6 is read-only: there is no remove/quarantine/allow/restore action in Threat Center. The page explains that Windows Defender performs remediation using its own settings and offers "Open Windows Security".
- Detections with an active threat or failed action are highlighted with a warning InfoBar; no automatic remediation is attempted.
