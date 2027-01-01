# Security Policy

## Supported versions

| Version | Supported |
|---|---|
| 1.0.x (including pre-releases such as 1.0.0-rc.1) | Yes |
| < 1.0 (0.x phase builds) | No |

## Reporting a vulnerability

Please **do not open a public issue** for security problems.

Use GitHub's private vulnerability reporting:

1. Open the repository's **Security** tab.
2. Click **Report a vulnerability** and describe the issue privately.

Include:

- affected version (shown in **Settings → About AegisAV** and in **Reports** diagnostics) and, if relevant, the Defender engine/platform versions shown on the Dashboard;
- steps to reproduce and the expected vs. observed behavior;
- security impact (for example: privilege boundary crossed, unexpected write, consent bypass, data exposure);
- any suggested fix.

Please do not attach personal data, credentials, or live malware samples. If a sample or Defender record is relevant, describe it or redact it first.

You can expect an initial acknowledgement, a triage decision, and a coordinated disclosure once a fix is available. Please allow reasonable time for a fix before any public disclosure.

## Scope and security model in brief

AegisAV is a local, unelevated WinUI 3 app plus a Rust Core process that talks to Microsoft Defender through fixed read-only interfaces. The full threat model and guardrails are in [docs/SECURITY.md](docs/SECURITY.md). In particular, the following are **security bugs** and should be reported privately:

- any way to make Core or the elevated helper execute arbitrary commands, PowerShell, paths, or unlisted IPC methods;
- bypassing the explicit confirmation dialogs or the literal `consent: true` requirement for `scan.start`, `scan.cancel`, `smart.update_signatures`, `startup.disable`, `startup.restore`;
- any elevation prompt triggered without explicit user confirmation, any UAC bypass, or any stored credential;
- any automatic change to Defender settings, exclusions, policies, quarantine, or threats; or any modification of machine-scope startup entries;
- startup isolation changes that are not backed up first, not recorded as actions, or restorable state that is lost/overwritten;
- secret, credential, or personal-data leakage (via logs, reports, IPC, or storage).

Out of scope: issues requiring administrator privileges on the machine to exploit without crossing AegisAV's boundaries; vulnerabilities in Microsoft Defender, Windows, .NET, or the Windows App SDK itself (report those to Microsoft); missing features listed as known limitations in the README (for example, no automatic application repair or desktop notifications).
