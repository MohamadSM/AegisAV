# Building AegisAV

## Requirements

| Component | Requirement |
|---|---|
| OS | Windows 11 x64 (build 19041 or later; development on Windows 11 26100) |
| .NET | .NET SDK 10 (targets `net10.0-windows10.0.22621.0`) |
| Windows App SDK | 1.7 NuGet package (restored automatically); Windows App Runtime 1.7 (x64) installed to run the app |
| Rust | Stable toolchain (rustc/cargo). The dev machine uses `stable-x86_64-pc-windows-gnu`; CI uses the default MSVC toolchain |
| PowerShell | Windows PowerShell 5.1 (built into Windows) |

The WinUI project uses `Microsoft.WindowsAppSDK 1.7.250606001`, `Microsoft.Windows.SDK.BuildTools 10.0.26100.4948`, and `CommunityToolkit.Mvvm 8.4.0` (see `src/AegisAV.App/AegisAV.App.csproj`).

## Toolchain notes

- `.cargo/config.toml` sets `[build] target-dir = "src/aegis-core/target"` and configures `linker = "rust-lld"` + `-C link-self-contained=yes` **only** for `x86_64-pc-windows-gnu`. On MSVC toolchains (GitHub runners) the settings do not apply.
- `scripts/build.ps1` prepends `%USERPROFILE%\.rustup\toolchains\stable-x86_64-pc-windows-gnu\bin` to `PATH` if it exists (local machine), otherwise uses `cargo` from `PATH` (CI).
- `rusqlite` is built with the `bundled` feature, so SQLite's C source is compiled during the Rust build (needs a C compiler: LLVM-MinGW `gcc` locally, MSVC `cl.exe` on CI).
- The WinUI project sets `EnablePriGenTooling=false`, `EnableCoreMrtTooling=false`, `EnableMsixTooling=true` so it uses the Windows App SDK's bundled Msix/PRI build tasks; the legacy Visual Studio-dependent AppxPackage tasks are not required.

## Build and run

```powershell
# Debug: cargo build + dotnet build, then copies aegis-core.exe to <app>\core\
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\run.ps1

# Release: Release build + portable zip + SHA-256 under artifacts\
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build-release.ps1
```

`scripts/build-release.ps1` reads the version from `src/aegis-core/Cargo.toml`, verifies it matches `<Version>` in `src/AegisAV.App/AegisAV.App.csproj`, stages the app output (excluding `.pdb`/logs/DB files) with `core\aegis-core.exe`, README, LICENSE, CHANGELOG, third-party notices, and security docs, then creates:

- `artifacts\AegisAV-<version>-win-x64.zip`
- `artifacts\AegisAV-<version>-win-x64.zip.sha256`

## Tests and checks

Run from the repository root:

```powershell
cargo fmt --all -- --check
cargo clippy --manifest-path src/aegis-core/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path src/aegis-core/Cargo.toml
```

- 151 unit tests + 24 integration tests (`src/aegis-core/tests/ipc_contract.rs`).
- Integration tests spawn the real `aegis-core.exe --stdio` with a temporary `AEGIS_DATA_DIR` and exercise read-only endpoints plus invalid-request rejection. They never start a real scan, trigger UAC, update signatures, or mutate startup entries.
- Defender scan history/event-log assertions that depend on a live Windows Defender are relaxed unless `AEGIS_REQUIRE_LIVE_DEFENDER=1` is set.
- `AEGIS_DATA_DIR` overrides the data directory (`%LOCALAPPDATA%\AegisAV`) for settings, `aegis.db`, and `startup-backup/`; use it to run QA copies without touching real user data.

## Versioning and release process

- AegisAV uses [Semantic Versioning](https://semver.org/): `MAJOR.MINOR.PATCH`, with pre-releases as `MAJOR.MINOR.PATCH-rc.N` (for example `1.0.0-rc.1`).
- The version lives in exactly two places and must match: `src/aegis-core/Cargo.toml` (`version`) and `src/AegisAV.App/AegisAV.App.csproj` (`<Version>`). `scripts/build-release.ps1` and the Release workflow both fail if they differ.
- `CHANGELOG.md` follows [Keep a Changelog](https://keepachangelog.com/): changes accumulate under `[Unreleased]`, then move to `## [<version>] - <date>` at release time.
- **Pre-release (Beta/RC) flow:** commit the changelog/version bump, push `main` and let CI pass. Then push a hyphenated tag such as `v1.0.0-rc.1` (or run the **Release** workflow manually with that tag). The workflow verifies the tag matches the project version, runs Rust tests, builds and checksums the portable zip, extracts the matching CHANGELOG section as release notes, and creates a GitHub Release marked **pre-release**.
- **Stable flow:** only after live verification and owner approval (see `docs/ROADMAP.md`, "Path to Stable"). Push tag `v1.0.0` (no hyphen) — the same workflow publishes a normal (non-prerelease) GitHub Release with the zip and `.sha256`.
- Tags are created from `main` after CI is green; never move or delete a published tag — publish a new patch version instead.

## CI/CD workflows

- `.github/workflows/ci.yml` (push/PR to `main`, manual dispatch): Rust fmt, clippy (`-D warnings`), tests, `cargo audit`, `dotnet list package --vulnerable --include-transitive`, Release WinUI build.
- `.github/workflows/release.yml` (tags `v*`, manual dispatch): runs checks, builds the Release package with `scripts/build-release.ps1`, publishes a GitHub Release with the zip, checksum file, and release notes.

## WinUI / XAML compiler pitfalls (Windows App SDK 1.7)

1. The XAML compiler exits with code 1 and **no diagnostics** (MSBuild error `MSB3073`) on certain invalid XAML — for example a property element such as `<Grid.RowDefinitions>` placed after a content child, or when the C# project fails to compile. If `dotnet build` fails silently at the XAML step, check C# diagnostics first and ensure property elements precede content children.
2. A silent XAML compiler crash also occurs if `TextBox` is given a non-existent direct property such as `VerticalScrollBarVisibility="Auto"`. Use the attached-property form `ScrollViewer.VerticalScrollBarVisibility="Auto"` / `ScrollViewer.HorizontalScrollBarVisibility="Auto"` instead.
3. `x:Bind` inside `DataTemplate` requires `x:DataType`; record/class properties used by `x:Bind` must be public.
4. The XAML compiler's `output.json` in `obj\x64\<Config>\<tfm>\win-x64\` lists compiled pages and MSBuild log entries when diagnosing failures.

## Project layout

```
src/AegisAV.App/        WinUI 3 app (Views, ViewModels, Services)
src/AegisAV.Contracts/  IPC contracts and models (net10.0)
src/aegis-core/         Rust Core (src/, tests/)
scripts/                build.ps1, run.ps1, build-release.ps1
docs/                   architecture, IPC contracts, security, roadmap, design notes, images
.github/                CI/release workflows, issue/PR templates, dependabot
```
