# Third-Party Notices

AegisAV is licensed under the [MIT License](LICENSE). It depends on the following third-party components, all under permissive licenses compatible with MIT distribution. Versions reflect the locked dependency graph at 1.0.0-rc.1 (`Cargo.lock` and the NuGet package lock in `src/AegisAV.App/obj/project.assets.json`).

## Rust crates (compiled into `aegis-core.exe`)

| Crate | Version | License |
|---|---|---|
| rusqlite | 0.44.0 | MIT |
| libsqlite3-sys (bundles SQLite) | 0.41.0 | MIT (SQLite itself is in the public domain) |
| rsqlite-vfs | 0.2.0 | MIT |
| sqlite-wasm-rs | 0.7.1 | MIT (target-conditional dependency of rusqlite; not compiled on Windows) |
| serde, serde_core, serde_derive | 1.0.230 | MIT OR Apache-2.0 |
| serde_json | 1.0.158 | MIT OR Apache-2.0 |
| itoa | 1.0.19 | MIT OR Apache-2.0 |
| zmij | 1.0.23 | MIT |
| memchr | 2.8.4 | Unlicense OR MIT |
| bitflags | 2.13.4 | MIT OR Apache-2.0 |
| fallible-iterator | 0.3.0 | MIT OR Apache-2.0 |
| fallible-streaming-iterator | 0.1.9 | MIT OR Apache-2.0 |
| foldhash | 0.2.0 | Zlib |
| hashbrown | 0.17.2 | MIT OR Apache-2.0 |
| hashlink | 0.12.3 | MIT OR Apache-2.0 |
| smallvec | 1.16.8 | MIT OR Apache-2.0 |
| thiserror, thiserror-impl | 2.0.28 | MIT OR Apache-2.0 |
| proc-macro2 | 1.0.113 | MIT OR Apache-2.0 |
| quote | 1.0.47 | MIT OR Apache-2.0 |
| syn | 3.0.14 | MIT OR Apache-2.0 |
| unicode-ident | 1.0.27 | (MIT OR Apache-2.0) AND Unicode-3.0 |
| cc | 1.16.0 | MIT OR Apache-2.0 |
| find-msvc-tools | 0.1.18 | MIT OR Apache-2.0 |
| pkg-config | 0.3.34 | MIT OR Apache-2.0 |
| vcpkg | 0.2.15 | MIT/Apache-2.0 |
| shlex | 2.0.1 | MIT OR Apache-2.0 |

## .NET / NuGet packages (linked or bundled into the app output)

| Package | Version | License |
|---|---|---|
| Microsoft.WindowsAppSDK (WinUI 3 / Windows App SDK) | 1.7.250606001 | Microsoft Software License Terms for the Windows App SDK (bundled with the package as `license.txt`); redistribution of the runtime files is permitted under those terms |
| Microsoft.Windows.SDK.BuildTools | 10.0.26100.4948 | Microsoft Windows SDK license terms (`https://aka.ms/WinSDKLicenseURL`); build-time tooling, not redistributed in the app package |
| CommunityToolkit.Mvvm | 8.4.0 | MIT |

## Platform components

- Microsoft Defender, Windows PowerShell, SQLite (public domain), and the .NET runtime are used from the user's Windows installation; they are not bundled except for the Windows App SDK/.NET application files copied into the portable package as required by the framework-dependent build.

## Verification

- `cargo metadata --format-version 1 --locked` was used to enumerate every crate in the dependency graph and its declared license; no GPL/AGPL/SSPL or other copyleft-licensed dependency is present.
- NuGet licenses were read from each package's `.nuspec` inside the local NuGet cache.
- CI runs `cargo audit` and `dotnet list package --vulnerable --include-transitive` on every change.

If you believe a component is listed incorrectly or missing, please open an issue.
