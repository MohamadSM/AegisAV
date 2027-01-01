# Security Model and Guardrails

## Core promise

AegisAV makes Windows Defender easier to understand and manage without taking control away from the user. It is not a replacement antivirus engine: Microsoft Defender remains the engine for detection, real-time protection, quarantine, and remediation.

## Privileges

- Core and UI run **unelevated** by default.
- No UAC bypass, no service creation, no scheduled-task tricks, no privilege escalation automation, no stored admin credentials.
- **Elevation model (hybrid, Phases 5–7):** read-only scan monitoring and the threat snapshot use Defender's event log / CIM provider and need no elevation. Starting or cancelling a scan and updating signatures require Windows elevation, so Core launches its own executable in a single-purpose helper mode (`aegis-core.exe --elevated-scan start-quick|start-full|cancel|update-signatures`) through `ShellExecuteExW("runas")` — a real Windows UAC prompt — only after the user confirms an explicit dialog and Core validates the literal `consent: true` parameter. Declining UAC is a normal outcome (recorded as `declined` in the action log) with no retry.
- The elevated helper accepts only those four fixed actions (strict argv validation), never reads stdin or IPC, writes no files, runs `MpCmdRun.exe` with fixed allowlisted arguments or the fixed `Update-MpSignature` script with no shell, and exits with a stable code (including 15 for a signature-update timeout). It cannot be asked to run arbitrary PowerShell, paths, or configuration changes. AegisAV never changes Defender settings, update sources, or policies during updates.
- When elevation is declined or unavailable, the UI says so honestly and offers "Open Windows Security" as the fallback.

## Absolute restrictions

AegisAV must never silently or automatically:

- Disable Microsoft Defender, Real-time Protection, Tamper Protection, or Defender services.
- Modify Defender quarantine storage or restore quarantined malware samples.
- Create exclusions (broad or otherwise).
- Bypass Group Policy, Windows Update policy, or organizational restrictions.
- Change Windows personalization (theme, accent color, wallpaper, fonts, transparency) or unrelated registry settings.
- Delete user applications or personal files.

## PowerShell and command execution

- Defender data is read through a **single compile-time constant script** in `src/aegis-core/src/defender/provider.rs`. No user input, IPC parameter, file content, or path is ever interpolated into PowerShell.
- The script is passed on stdin to `powershell.exe -NoProfile -NonInteractive -Command -`, with a hidden console window.
- Every invocation has a hard timeout (20 s), output caps (stdout 64 KiB, stderr 8 KiB), and is killed and waited on timeout or Core shutdown.
- Only one Defender query runs at a time (single-flight coordinator); concurrent requests receive `busy`.
- The script only calls `Get-MpComputerStatus` and `Get-MpPreference` (selected read-only properties). It never calls `Set-MpPreference`, `Add-MpPreference`, `Remove-MpPreference`, `Remove-MpThreat`, `Start-MpScan`, `Update-MpSignature`, or any process/shell operation.
- A second compile-time constant script (`scan/monitor.rs`) streams Defender scan events (IDs 1000–1005 only) from `Microsoft-Windows-Windows Defender/Operational` with `Get-WinEvent`. It reads no input, writes no files, rejects oversized lines, is stopped when idle (120 s without requests and no active scan), restarted with bounded backoff on failure, and killed on Core shutdown.
- A third compile-time constant script (`threats/mod.rs`) reads `MSFT_MpThreat` and `MSFT_MpThreatDetection` through `Get-CimInstance` (read-only), runs only in a background worker on explicit `threats.refresh`, has a 900 s timeout / 64 MiB stdout cap, and is killed on Core shutdown. Threat Center never removes, quarantines, allows, or restores anything.
- A fourth compile-time constant script (`recovery/mod.rs`) reads installed-application registry metadata (`Get-ItemProperty` on the uninstall keys, read-only) with a 25 s timeout and 64 MiB cap, cached for 300 s. Application Recovery only checks file metadata (`exists`, size, last-modified) for paths Defender already reported; it never scans file contents, repairs, reinstalls, uninstalls, or modifies files.
- Startup Isolation (`startup/`) uses direct Win32 registry FFI (`advapi32`: `RegOpenKeyExW`, `RegEnumValueW`, `RegSetValueExW`, `RegDeleteValueW`, `RegCloseKey`) and plain filesystem moves. Reads cover HKCU Run, HKLM Run (64-bit and 32-bit views) and both Startup folders. Writes are strictly limited to the current user's HKCU Run values and files in the current user's Startup folder; machine-scope entries are read-only and any disable/restore request for them is refused with `not_supported`. No user input is ever passed to a shell or script. Deleting an HKCU value requires an explicit UI confirmation, literal `consent: true`, and writes an action record; a backup (original registry value + kind, or moved file in `<data_dir>/startup-backup/`) is always created before/with the change so restoration is exact.
- Scan control runs only inside the elevated helper via `MpCmdRun.exe -Scan -ScanType 1|2 -ReturnHR` or `-Scan -Cancel -ReturnHR` with fixed arguments, no shell, hidden window; signature updates run only inside the helper via the fixed `Update-MpSignature` script. The elevated helper itself is started only by `ShellExecuteExW("runas")` after explicit consent.
- UI input cannot request arbitrary methods or commands: the IPC method allowlist is enforced in Core, and unknown methods return `method_not_found`.

## IPC hardening

- Newline-delimited JSON on stdin/stdout; stdout is reserved for protocol messages, logs go to stderr.
- Request validation: JSON object, non-negative integer id, method length limit (128 bytes), line size limit (64 KiB), strict parameter validation (unknown keys rejected).
- Bounded reader drains oversized lines without unbounded memory growth and keeps the connection usable.
- UI enforces per-request timeouts and cancellation; request ids correlate responses.
- Protocol version (7) is checked on `core.ready`; mismatches are rejected.
- Control methods (`scan.start`, `scan.cancel`, `smart.update_signatures`, `startup.disable`, `startup.restore`) strictly require the literal boolean `consent: true` (defense in depth on top of the UI confirmation dialog); unknown keys, unsupported scan types, and missing/`false` consent are rejected with `invalid_params`. Single-flight guards reject concurrent actions (`busy`) and starts while a scan is active (`scan_in_progress`). Core never starts scans, cancels scans, updates signatures, or touches startup entries on its own.
- `smart.get_health`, `emergency.get_status`, `recovery.get_overview`, `notifications.get_feed`, `system.get_diagnostics`, `reports.generate`, `startup.list` and all `threats.*`/`actions.list` reads are read-only and never elevate. Emergency Cleanup and Application Recovery produce guidance and local analysis only; they execute no remediation, repair, reinstall, or cleanup.

## Data and privacy

- Defender data read by AegisAV stays local. No telemetry, network upload, or external service is used in the current phase.
- Logs contain event names, status codes, and error kinds only. No secrets, tokens, passwords, file contents, or personal content are logged; log lines go to stderr and are shown only in debug output.
- Persisted files are `%LOCALAPPDATA%\AegisAV\settings.json` (theme preference, atomic write) and `%LOCALAPPDATA%\AegisAV\aegis.db` (SQLite schema v4: scan history; cached Defender threat snapshot with threat IDs/names/severity/flags/resource paths and detection records as reported by Defender; append-style action records with outcomes; startup isolation records). Isolated user startup files are stored under `%LOCALAPPDATA%\AegisAV\startup-backup\`. No file contents, threat samples, credentials, or secrets are stored. Nothing is uploaded; there is no telemetry.
- Notifications/history, diagnostics, and reports are generated locally from the above data and Defender's read-only status; reports are only written where the user explicitly chooses to save them. They may contain Defender threat names, local file paths and the Windows account name from scan records — the UI warns before sharing.
- The UI never reads or writes Defender internals, the registry, or Core storage directly.

## Honest reporting

- When Defender data cannot be read (policy, service stopped, cmdlet failure, timeout, unknown fields), the affected values are cleared and an error is shown. AegisAV never displays cached, guessed, or fabricated values as current.
- Cached overview data within the 5-second cache window is marked (`fromCache` and a "(cached)" suffix in "Last checked").
- Optional fields that a Defender version does not report are shown as "Unknown" or "Unavailable", never as "Off".

## Operations requiring explicit user consent

Implemented (1.0.0-rc.1):

- Starting a Quick or Full scan: confirmation dialog + real UAC prompt per action.
- Cancelling a running scan (best-effort): confirmation dialog + real UAC prompt per action.
- Updating security intelligence: confirmation dialog + real UAC prompt per action; verification by re-reading Defender state; recorded as an action.
- Isolating a user-scope startup entry (HKCU Run value or a file in the user's Startup folder): explicit confirmation dialog, literal `consent: true`, no elevation; the original value/kind or file is backed up locally first and recorded as an action.
- Restoring an isolated startup entry: explicit confirmation dialog, literal `consent: true`, no elevation; refuses with `conflict` if the original target already exists (nothing is overwritten) or the backup is missing.

Not implemented / deliberately refused today (documented as roadmap items):

- Defender Offline Scan (reboots into the offline environment, cannot be cancelled) — not offered.
- Disabling or modifying machine-scope startup entries (HKLM Run, all-users Startup folder) — listed read-only, refused with `not_supported`.
- Automatic remediation, quarantine, removal, restore, or `MpThreat` changes — never executed; the UI only guides the user to Windows Security.
- Automatic application repair, reinstall, file replacement, or uninstall in Application Recovery — guided-only; AegisAV performs no file changes.
- Automatic cleanup actions from Emergency Cleanup — guidance only.
- Running disruptive recovery operations, restarting Windows, or changing Defender/Windows security settings.
- Desktop toast notifications or any network/cloud integration.

## Reporting a vulnerability

Do not open a public issue for security problems. Once the repository is published, use GitHub's private vulnerability reporting ("Report a vulnerability" under the Security tab) or open a private security advisory. Include affected version, reproduction steps, and impact. Please do not include personal data or active malware samples.
