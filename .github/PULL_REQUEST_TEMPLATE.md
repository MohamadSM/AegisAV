## Summary

<!-- What changed and why? Link related issues (e.g. Closes #12). -->

## Type of change

- [ ] Bug fix
- [ ] New feature
- [ ] Documentation / tooling / CI
- [ ] Refactor (no behavior change)

## Safety and consent impact

- [ ] No new system-changing operation.
- [ ] OR: new/changed system operation is explicit, user-confirmed, requires literal `consent: true` in IPC, backed up/undoable where feasible, recorded in Action Center, and documented in `docs/SECURITY.md` and `docs/API-CONTRACTS.md`.
- [ ] No user input is interpolated into PowerShell, shells, or command lines; scripts remain fixed compile-time constants.
- [ ] No secrets, personal paths, usernames, or sensitive data were added to code, tests, docs, or screenshots.
- [ ] Missing/unverified data is shown as unknown/unavailable (no fabricated values).

## How it was tested

<!-- Commands run and results. Mention any manual UI checks and whether any real UAC/scan/system operation was involved (and approved). -->

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --manifest-path src/aegis-core/Cargo.toml --all-targets -- -D warnings`
- [ ] `cargo test --manifest-path src/aegis-core/Cargo.toml`
- [ ] WinUI build (`scripts\build.ps1` or `dotnet build -c Release -p:Platform=x64`)

## Checklist

- [ ] IPC changes (if any) bump the protocol version and update Contracts, `docs/API-CONTRACTS.md`, and contract tests together.
- [ ] `CHANGELOG.md` updated under `[Unreleased]` (if user-visible).
- [ ] Docs updated (README / ARCHITECTURE / SECURITY / ROADMAP) if behavior or limits changed.
- [ ] No automated test triggers real scans, UAC prompts, signature updates, or startup mutations.
