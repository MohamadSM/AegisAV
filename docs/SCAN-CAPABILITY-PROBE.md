# Defender Scan Capability Probe (Phase 5, Step 1)

Date: 2026-12-31
Environment: Windows 11 Pro 24H2 (build 26100.9711), user `DEVBOX\MohamadSM` — **standard user, not elevated, not member of Administrators**. Defender active: `WinDefend` Running, platform 4.18.26110.10, engine 1.1.26110.12, signatures 1.469.46.0, tamper protection on.

Scope: read-only investigation. **No scan was started.** The only non-read-only-looking probe performed was `MpCmdRun.exe -Scan -Cancel` while no scan was running (verified: 0 scan events in the last 6 hours), to observe its privilege behavior; it failed with access denied and changed nothing.

## 1. Command surface

### PowerShell Defender module (discovered non-elevated)

`Add-MpPreference, Get-MpBehavioralNetworkBlockingRules, Get-MpComputerStatus, Get-MpPreference, Get-MpThreat, Get-MpThreatCatalog, Get-MpThreatDetection, Remove-MpBehavioralNetworkBlockingRules, Remove-MpPreference, Remove-MpThreat, Set-MpPreference, Start-MpRollback, Start-MpScan, Start-MpWDOScan, Update-MpSignature`

- **No `Stop-MpScan` and no `Stop-MpWDOScan` exist.**
- `Start-MpScan` (CDXML function in `MSFT_MpScan.cdxml`) wraps WMI method `MSFT_MpScan.Start(ScanPath, ScanType)`.
  - Parameters: `ScanType` (`QuickScan` = 1, `FullScan` = 2, `CustomScan` = 3), `ScanPath` (custom), `CimSession`, `ThrottleLimit`, `AsJob`.
  - No progress output or return object documented; `-AsJob` exists for long-running invocations, implying the default call waits for completion (to be confirmed in an approved scan test).
- `Start-MpWDOScan` (CDXML function in `MSFT_MpWDOScan.cdxml`) wraps WMI method `MSFT_MpWDOScan.Start()` with no scan parameters.
- Local help files are not installed in the module folder; parameter metadata comes from the CDXML definitions and Microsoft Learn.

### WMI namespace `root/Microsoft/Windows/Defender`

- `MSFT_MpScan`: only method `Start(ScanPath:String, ScanType:UInt8)` — **no Stop/Cancel method**.
- `MSFT_MpWDOScan`: only method `Start()`.
- `MSFT_MpComputerStatus`: status properties only; no scan percentage/progress property. `InitializationProgress` is a service initialization string (`ServiceStartedSuccessfully`), not scan progress; `ComputerState` = 0 currently.
- `MSFT_MpEvent`: only static counter properties (`ScanNotificationsValue`, `ThreatNotificationsValue`, `SignatureNotificationsValue`, etc.), no methods or progress stream.

### MpCmdRun.exe (`C:\Program Files\Windows Defender\MpCmdRun.exe`, platform 4.18.26110.10)

```
-Scan [-ScanType 0|1|2|3] [-File <path>] [-DisableRemediation] [-BootSectorScan]
      [-Timeout <days>] [-Cancel] [-CpuThrottling] [-ReturnHR]
```
- Scan types: 0 Default, 1 Quick, 2 Full, 3 File/directory custom.
- Return code: 0 = no malware or remediated; 2 = malware not remediated / user action needed / scan error; actual HRESULT with `-ReturnHR`.
- `-Cancel`: "Try to cancel any ongoing quick or full scan."
- `-Timeout <days>`: default 7 days for full scan, 1 day for other scans; max 30.
- **No offline-scan option** in MpCmdRun help.

## 2. Elevation / privilege findings

- Current token is not elevated (`IsInRole(Administrator) = False`); the account is not in the Administrators group (Phase 0 finding).
- Microsoft Learn:
  - *Run and customize on-demand scans*: MpCmdRun must be run "in an elevated Command Prompt (a Command Prompt window you opened by selecting **Run as administrator**)".
  - *Use the command line to manage Microsoft Defender Antivirus*: "You need to run MpCmdRun in an elevated Command Prompt".
  - *Use PowerShell cmdlets to configure and run Microsoft Defender Antivirus*: "You may need to open PowerShell in administrator mode."
  - Microsoft Defender Antivirus performs local scans in the context of **LocalSystem**.
- Empirical (no scan running): `MpCmdRun.exe -Scan -Cancel` printed
  `CmdTool: Failed with hr = 0x80070005` and `%TEMP%\MpCmdRun.log` recorded `ERROR: MpScanControl Failed 0x80070005` (`E_ACCESSDENIED`).
- `Start-MpScan` itself was **not** invoked (per approval constraint). Based on the documented requirement, the LocalSystem execution model, and the access-denied result from the MpCmdRun scan-control path, a direct unelevated `Start-MpScan` is expected to be refused with access denied; confirming requires a user-approved Quick Scan attempt.
- Historical event log shows user-initiated scans by `DEVBOX\MohamadSM` with trigger `Not specified` (multiple Quick/Custom scans on 12/29 and Quick/Full scans on 12/30) and `NT AUTHORITY\LOCAL SERVICE` scans with trigger `On demand`. The event log records the initiating account/trigger but not the launching mechanism (elevated shell vs Windows Security UI), so it does not prove non-elevated capability.
- Windows Security app scans succeed for standard users because the app delegates through its own system service; AegisAV's unelevated Core has no such broker.

## 3. Scan state and progress sources

| Source | What it provides | Access (non-elevated) | Notes |
|---|---|---|---|
| Defender/Operational event log | Scan lifecycle events 1000/1001/1002/1003/1004/1005 | Works | Primary real-time state source; a 20-event filtered query takes ~150 ms |
| `Get-MpComputerStatus` / `MSFT_MpComputerStatus` | Last scan start/end times for Quick and Full, ages, overdue flags, `FullScanRequired`, `RebootRequired` | Works | No percentage/progress property; start/end match event 1000/1001 timestamps exactly |
| `MSFT_MpScan` | Only `Start` method | — | No status/query method |
| `MSFT_MpEvent` | Notification counters only | — | No progress/event subscription API |
| Windows Security UI percentage | Internal to the app | Not available | No documented/supported programmatic interface |

**Conclusion: there is no official percentage progress API.** Honest progress = discrete states + start timestamp + elapsed time + completion event; never invented percentages.

## 4. Event Log details and timing data

- Channel: `Microsoft-Windows-Windows Defender/Operational`, enabled, Circular, max 16 MiB; currently ~4,000 records. High-volume detection events (`1116`, `1117`, `1119`) dominate and will rotate older scan events out — long-term scan history must be persisted by AegisAV.
- Scan-lifecycle event templates (provider metadata):
  - `1000` scan started — Scan ID (GUID), Scan Type, Scan Parameters, Scan Resources, User, Scan Trigger, idle/CPU/thread flags.
  - `1001` scan finished — Scan ID, Scan Parameters, User, Scan Time (`h:mm:ss`).
  - `1002` scan stopped before completion — Scan ID, Scan Parameters, User, Stop Reason.
  - `1003` paused, `1004` resumed — Scan ID, parameters, user.
  - `1005` scan error and terminated — Scan ID, parameters, user, Error Code, Error description.
- Observed in the current log window (4,000 records): `1000` × 33, `1001` × 26, `1002` × 5, `1003/1004/1005` × 0 (templates exist).
- Observed durations (`1000` → `1001`, correlated by Scan ID):
  - User (`MohamadSM`, trigger `Not specified`) Quick scans: 1.4 min, 1.5 min, 1.7 min, 5.7 min.
  - User Full scans: 2 h 24.8 m, 2 h 24.9 m, 5 h 12.1 m.
  - User Custom scans: 0.1–10.8 min.
  - `LOCAL SERVICE` (`On demand`) scans: Quick 7.1 min; Full 151.4 min and 172.3 min.
  - Scheduled maintenance (`SYSTEM`): Quick 4.8 min; skipped starts emit `1000` + `1002` in the same second with reason "Scheduled scan was skipped because the last successful scan was within the last 7 days".
- `1002` Stop Reasons observed: an unresolved template token (`%12`, older event), `Unknown` (×2, including a 29-minute Full scan by `MohamadSM`), and the scheduled-skip text (×2).
- `Get-MpComputerStatus` timestamps match events exactly: QuickScanStartTime `12/30 10:41:44` = event 1000, QuickScanEndTime `12/30 10:47:28` = event 1001; FullScanStartTime `17:43:12`, FullScanEndTime `22:55:14` (event 1001 at `22:55:18`).
- Whether `QuickScanStartTime`/`FullScanStartTime` update live during an in-progress scan is **not verified**.

## 5. Start / end / failure / cancel detection

- **Start**: our own operation record + event `1000` matched by Scan ID.
- **End**: event `1001` (success) / `1002` (stopped before completion) / `1005` (error) for the same Scan ID; process exit/HRESULT as secondary signal.
- **Failure**: event `1005` (error code/description); invocation errors (access denied / HRESULT); MpCmdRun exit code 2/HRESULT with `-ReturnHR`.
- **Cancel**: no `Stop-MpScan` cmdlet and no WMI stop method. The only official mechanism is `MpCmdRun.exe -Scan -Cancel` (attempts to cancel an ongoing quick/full scan), which requires elevation (non-elevated → `0x80070005`). A successful cancellation should surface as event `1002` (Stop Reason may be `Unknown`). End-to-end cancel behavior is **not verified** and needs an approved scan.
- **Concurrent scans**: Defender behavior when a scan is already running (queue, reject, or parallel) is not documented in the consulted sources and is **unverified**; AegisAV must prevent overlapping starts itself using single-flight state tracking + event log state.

## 6. Offline Scan limitations

- Only interface found: `Start-MpWDOScan` → `MSFT_MpWDOScan.Start()` (no parameters).
- Microsoft Learn: "This command causes the computer to start in Windows Defender offline and begin the scan." It requires a reboot into the offline environment, is disruptive, cannot be cancelled once initiated, and has no progress/status reporting during the offline phase.
- Not available through MpCmdRun (no offline switch in help).
- Elevation requirement: same WMI cmdlet family; expected to require elevation, **not executed** (would reboot the system; requires explicit user approval).

## 7. Open items to verify only in an approved scan test

1. Exact error returned by unelevated `Start-MpScan -ScanType QuickScan` (expected access denied).
2. Whether `Start-MpScan` blocks until scan completion (and behavior of `-AsJob` / WMI `Start`).
3. Whether `Get-MpComputerStatus` start times update while a scan is running.
4. Elevated `MpCmdRun -Scan -Cancel` behavior during a scan and resulting event 1002 stop reason.
5. Defender behavior when starting a scan while another scan is running.
6. Feasibility of a user-consented elevation path (UAC prompt running a fixed allowlisted scan command).

## 8. Implications for the Scan Manager design (Step 2, pending approval)

- The unelevated Core cannot start or cancel scans via supported APIs on this account. The design must either (a) present read-only monitoring of externally started scans + "Open Windows Security", and/or (b) use an explicit user-consented elevation helper (UAC shown to the user, fixed allowlisted command, never auto-bypassed; on a standard-user account without admin credentials elevation will fail and must be reported honestly).
- No percentage progress exists; UI must show discrete states (Idle / Starting / Running with scan type, start time, elapsed / Completed / Cancelled / Stopped / Failed) and never a fabricated percentage.
- Core needs a Scan Manager state machine driven by its own operation state + Event Log (1000/1001/1002/1003/1004/1005) + process/HRESULT result, with single-flight protection and polling only while active (~150 ms per query).
- History (start/end/type/result/duration) must be persisted by AegisAV because the event log is circular.

Sources:
- [Start-MpScan (Microsoft Learn)](https://learn.microsoft.com/en-us/powershell/module/defender/start-mpscan)
- [Start-MpWDOScan (Microsoft Learn)](https://learn.microsoft.com/en-us/powershell/module/defender/start-mpwdoscan)
- [Run and customize on-demand scans (Microsoft Learn)](https://learn.microsoft.com/en-us/defender-endpoint/run-scan-microsoft-defender-antivirus)
- [Use PowerShell cmdlets to configure and run Microsoft Defender Antivirus (Microsoft Learn)](https://learn.microsoft.com/en-us/defender-endpoint/use-powershell-cmdlets-microsoft-defender-antivirus)
- [Use the command line to manage Microsoft Defender Antivirus (Microsoft Learn)](https://learn.microsoft.com/en-us/defender-endpoint/command-line-arguments-microsoft-defender-antivirus)
- [Start method of the MSFT_MpScan class (Microsoft Learn)](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/defender/start-msft-mpscan)
