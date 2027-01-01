# Contributing to AegisAV

Thanks for your interest in improving AegisAV. This project is a local-only, consented Windows Defender management and recovery app; contributions must preserve its guardrails.

## Ground rules

Read [docs/SECURITY.md](docs/SECURITY.md) and the README's **Safety and privacy** section first. In short:

- Defender remains the detection/remediation engine. Do not add automatic remediation, quarantine, removal, allow-listing, or Defender configuration changes.
- Never interpolate user input, IPC parameters, file paths, or registry values into PowerShell or shell commands. Defender data must be read through fixed compile-time scripts.
- Any new elevation or system-changing operation must be explicit, user-confirmed, consented in the IPC contract (`consent: true`), backed up/undoable where feasible, recorded in the Action Center, and documented in `docs/SECURITY.md` and `docs/API-CONTRACTS.md`.
- Do not present unverified or fabricated data as real; missing data must stay `unknown`/unavailable.
- No telemetry, network calls, accounts, or cloud services.
- Do not add secrets, tokens, personal paths, or personal data to the repository, tests, fixtures, or screenshots.

## Development setup

See [docs/BUILDING.md](docs/BUILDING.md). Short version:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build.ps1
cargo fmt --all -- --check
cargo clippy --manifest-path src/aegis-core/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path src/aegis-core/Cargo.toml
```

## Making changes

1. Open an issue or start from an existing one; for small fixes a PR is fine without a preceding issue.
2. Keep changes focused. Match the existing Rust/C# style (rustfmt, clippy clean, nullable-enabled C#).
3. Add or update tests for Rust Core behavior. For monitoring/Defender data, use injected fake providers or a temporary `AEGIS_DATA_DIR`; never touch the real user settings or data directory in tests.
4. Integration tests in `src/aegis-core/tests/ipc_contract.rs` must stay non-destructive: use read-only endpoints and invalid-request validation only. Do not make automated tests trigger real scans, UAC prompts, signature updates, or startup mutations.
5. If you change the IPC surface: bump the protocol version, update `src/AegisAV.Contracts`, `docs/API-CONTRACTS.md`, and the contract tests together.
6. If you change UI behavior, check the affected pages in the running app (Windows 11). Screenshots used in docs must be real captures with personal paths/usernames removed.
7. Update `CHANGELOG.md` under `[Unreleased]` and, when relevant, `README.md`, `PROJECT-STATUS.md`, and `docs/`.

## Commit messages and pull requests

- Use clear, imperative commit subjects (for example `fix: clear stale scan error on completion`), optionally with a short body explaining *why*.
- Keep pull requests small and describe: what changed, why, how it was tested, and any security/consent impact.
- CI (fmt, clippy, tests, `cargo audit`, NuGet vulnerability scan, Release build) must pass.
- By contributing, you agree that your contributions are licensed under the repository's MIT License and to follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Security issues

Do not open public issues for vulnerabilities — follow [SECURITY.md](SECURITY.md) instead.
