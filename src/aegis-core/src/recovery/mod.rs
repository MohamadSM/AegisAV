use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::defender::powershell::{run_fixed_script_with_limits, PsRunError};
use crate::error::{sanitize_message, CoreError};
use crate::storage::ScanHistoryStore;
use crate::threats::ThreatService;

pub const RECOVERY_QUERY_TIMEOUT: Duration = Duration::from_secs(25);
const RECOVERY_STDOUT_CAP_BYTES: usize = 4 * 1024 * 1024;
const RECOVERY_STDERR_CAP_BYTES: usize = 8 * 1024;
const MAX_AFFECTED_FILES: usize = 200;
const MAX_AFFECTED_APPS: usize = 100;
const APPS_CACHE_TTL: Duration = Duration::from_secs(300);

/// Fixed, read-only script listing installed applications from the standard uninstall keys.
/// Compile-time constant: no user input is ever interpolated.
pub const INSTALLED_APPS_SCRIPT: &str = r#"
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
$targets = @(
  @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'; Scope = 'machine' },
  @{ Path = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'; Scope = 'machine32' },
  @{ Path = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'; Scope = 'user' }
)
$apps = foreach ($target in $targets) {
  $props = Get-ItemProperty -Path $target.Path -ErrorAction SilentlyContinue
  foreach ($p in $props) {
    $name = [string]$p.DisplayName
    if ([string]::IsNullOrWhiteSpace($name)) { continue }
    [pscustomobject]@{
      name = $name.Trim()
      publisher = [string]$p.Publisher
      version = [string]$p.DisplayVersion
      installLocation = [string]$p.InstallLocation
      uninstallString = [string]$p.UninstallString
      registryScope = $target.Scope
    }
  }
}
[pscustomobject]@{ apps = @($apps) } | ConvertTo-Json -Compress -Depth 4
"#;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstalledApp {
    pub name: String,
    #[serde(default)]
    pub publisher: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub install_location: Option<String>,
    #[serde(default)]
    pub uninstall_string: Option<String>,
    #[serde(default)]
    pub registry_scope: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AffectedFile {
    pub path: String,
    pub exists: bool,
    #[serde(default)]
    pub size_bytes: Option<u64>,
    #[serde(default)]
    pub last_modified_unix_ms: Option<i64>,
    pub threat_ids: Vec<i64>,
    pub threat_names: Vec<String>,
    #[serde(default)]
    pub app_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AffectedApp {
    pub name: String,
    #[serde(default)]
    pub publisher: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub install_location: Option<String>,
    #[serde(default)]
    pub registry_scope: Option<String>,
    pub affected_file_count: i64,
    pub files_present: i64,
    pub files_missing: i64,
    pub threat_names: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryOverview {
    pub generated_at_unix_ms: u64,
    pub threats_snapshot_loaded: bool,
    pub installed_apps_scanned: i64,
    pub registry_read_ok: bool,
    pub registry_error: Option<String>,
    pub affected_files: Vec<AffectedFile>,
    pub affected_files_total: i64,
    pub affected_apps: Vec<AffectedApp>,
    pub notes: Vec<String>,
}

pub trait InstalledAppsProvider: Send + Sync {
    fn list_installed_apps(&self, shutdown: &AtomicBool) -> Result<Vec<InstalledApp>, CoreError>;
}

pub struct RegistryAppsProvider;

impl InstalledAppsProvider for RegistryAppsProvider {
    fn list_installed_apps(&self, shutdown: &AtomicBool) -> Result<Vec<InstalledApp>, CoreError> {
        if shutdown.load(Ordering::SeqCst) {
            return Err(CoreError::shutting_down());
        }
        let output = run_fixed_script_with_limits(
            INSTALLED_APPS_SCRIPT,
            RECOVERY_QUERY_TIMEOUT,
            RECOVERY_STDOUT_CAP_BYTES,
            RECOVERY_STDERR_CAP_BYTES,
            shutdown,
        )
        .map_err(|err| match err {
            PsRunError::Timeout => CoreError::timeout("Installed application query timed out."),
            PsRunError::Cancelled => CoreError::shutting_down(),
            PsRunError::Spawn(msg) | PsRunError::Io(msg) => CoreError::operation_failed(format!(
                "Could not run the installed application query: {}",
                sanitize_message(&msg, 180)
            )),
        })?;
        if !output.success {
            return Err(CoreError::operation_failed(format!(
                "Installed application query failed: {}",
                sanitize_message(output.stderr.trim(), 200)
            )));
        }
        parse_installed_apps(&output.stdout).ok_or_else(|| {
            CoreError::operation_failed(
                "Installed application query returned an unexpected response.",
            )
        })
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawApps {
    #[serde(default)]
    apps: Option<serde_json::Value>,
}

fn clean_opt(value: Option<String>) -> Option<String> {
    let trimmed = value?;
    let trimmed = trimmed.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

pub fn parse_installed_apps(text: &str) -> Option<Vec<InstalledApp>> {
    let raw: RawApps = serde_json::from_str(text.trim()).ok()?;
    let mut apps = Vec::new();
    match raw.apps {
        None | Some(serde_json::Value::Null) => {}
        Some(serde_json::Value::Array(items)) => {
            for item in items {
                if let Ok(app) = serde_json::from_value::<InstalledApp>(item) {
                    push_app(&mut apps, app);
                }
            }
        }
        Some(value @ serde_json::Value::Object(_)) => {
            if let Ok(app) = serde_json::from_value::<InstalledApp>(value) {
                push_app(&mut apps, app);
            }
        }
        _ => return None,
    }
    Some(apps)
}

fn push_app(apps: &mut Vec<InstalledApp>, app: InstalledApp) {
    let Some(name) = clean_opt(Some(app.name)) else {
        return;
    };
    apps.push(InstalledApp {
        name,
        publisher: clean_opt(app.publisher),
        version: clean_opt(app.version),
        install_location: clean_opt(app.install_location),
        uninstall_string: clean_opt(app.uninstall_string),
        registry_scope: clean_opt(app.registry_scope),
    });
}

/// Extracts a local filesystem path from a Defender resource string.
pub fn normalize_resource_path(resource: &str) -> Option<String> {
    let mut text = resource.trim();
    for prefix in [
        "containerfile:_",
        "containerfile:",
        "file:_",
        "file:",
        "webfile:_",
        "webfile:",
    ] {
        if text.len() >= prefix.len() && text[..prefix.len()].eq_ignore_ascii_case(prefix) {
            text = &text[prefix.len()..];
            break;
        }
    }
    let text = text.trim().trim_matches('"').trim();
    if text.is_empty() {
        return None;
    }
    let bytes = text.as_bytes();
    let drive_path = bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/');
    let unc_path = text.starts_with("\\\\");
    if drive_path || unc_path {
        Some(text.replace('/', "\\"))
    } else {
        None
    }
}

fn normalize_dir_for_match(path: &str) -> Option<String> {
    let path = normalize_resource_path(path)?;
    let trimmed = path.trim_end_matches('\\').to_ascii_lowercase();
    if trimmed.len() < 3 {
        None
    } else {
        Some(trimmed)
    }
}

fn metadata_info(path: &str) -> (bool, Option<u64>, Option<i64>) {
    match std::fs::metadata(path) {
        Ok(meta) => {
            let modified = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_millis() as i64);
            (true, Some(meta.len()), modified)
        }
        Err(_) => (false, None, None),
    }
}

type AppsCacheEntry = (std::time::Instant, Result<Vec<InstalledApp>, String>);

/// Read-only affected-file → installed-app analysis and integrity check.
pub struct RecoveryService {
    store: Option<Arc<ScanHistoryStore>>,
    threats: Arc<ThreatService>,
    apps_provider: Arc<dyn InstalledAppsProvider>,
    shutdown: Arc<AtomicBool>,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    apps_cache: std::sync::Mutex<Option<AppsCacheEntry>>,
}

impl RecoveryService {
    pub fn new(
        store: Option<Arc<ScanHistoryStore>>,
        threats: Arc<ThreatService>,
        apps_provider: Arc<dyn InstalledAppsProvider>,
        shutdown: Arc<AtomicBool>,
        clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    ) -> Arc<Self> {
        Arc::new(Self {
            store,
            threats,
            apps_provider,
            shutdown,
            clock,
            apps_cache: std::sync::Mutex::new(None),
        })
    }

    fn installed_apps(&self) -> Result<Vec<InstalledApp>, String> {
        if let Ok(guard) = self.apps_cache.lock() {
            if let Some((stored_at, cached)) = guard.as_ref() {
                if stored_at.elapsed() < APPS_CACHE_TTL {
                    return cached.clone();
                }
            }
        }
        let result = self
            .apps_provider
            .list_installed_apps(&self.shutdown)
            .map_err(|err| sanitize_message(&err.message, 200));
        if let Ok(mut guard) = self.apps_cache.lock() {
            *guard = Some((std::time::Instant::now(), result.clone()));
        }
        result
    }

    pub fn get_overview(&self) -> RecoveryOverview {
        let now = (self.clock)();
        let mut notes: Vec<String> = Vec::new();
        let threats_loaded = self.threats.overview().loaded;

        let (registry_read_ok, registry_error, apps) = match self.installed_apps() {
            Ok(apps) => (true, None, apps),
            Err(err) => (false, Some(err), Vec::new()),
        };

        let mut affected_files: Vec<AffectedFile> = Vec::new();
        let mut affected_total: usize = 0;

        if threats_loaded {
            if let Some(store) = &self.store {
                match (
                    store.list_unresolved_threats(50),
                    store.list_threats(200, 0, false),
                ) {
                    (Ok((unresolved, total_unresolved)), Ok((all_threats, _))) => {
                        let names: std::collections::HashMap<
                            i64,
                            &crate::threats::types::ThreatRecord,
                        > = all_threats.iter().map(|t| (t.threat_id, t)).collect();
                        // path -> (threat ids, threat names)
                        let mut by_path: BTreeMap<String, (Vec<i64>, Vec<String>)> =
                            BTreeMap::new();
                        for threat in &unresolved {
                            let Some(record) = names.get(&threat.threat_id) else {
                                continue;
                            };
                            let display = if record.threat_name.trim().is_empty() {
                                format!("Unknown threat (#{})", record.threat_id)
                            } else {
                                record.threat_name.clone()
                            };
                            for resource in &record.resources {
                                if let Some(path) = normalize_resource_path(resource) {
                                    let entry = by_path.entry(path).or_default();
                                    if !entry.0.contains(&record.threat_id) {
                                        entry.0.push(record.threat_id);
                                    }
                                    if !entry.1.contains(&display) {
                                        entry.1.push(display.clone());
                                    }
                                }
                            }
                        }
                        affected_total = by_path.len();
                        let mut normalized_locations: Vec<(&InstalledApp, String)> = Vec::new();
                        for app in &apps {
                            if let Some(location) = app
                                .install_location
                                .as_deref()
                                .and_then(normalize_dir_for_match)
                            {
                                normalized_locations.push((app, location));
                            }
                        }
                        for (path, (threat_ids, threat_names)) in
                            by_path.into_iter().take(MAX_AFFECTED_FILES)
                        {
                            let lower = path.to_ascii_lowercase();
                            // Longest matching install location wins.
                            let matched_app = normalized_locations
                                .iter()
                                .filter(|(_, location)| {
                                    lower == *location
                                        || lower.starts_with(&format!("{location}\\"))
                                        || lower.starts_with(&format!("{location}/"))
                                })
                                .max_by_key(|(_, location)| location.len())
                                .map(|(app, _)| app.name.clone());
                            let (exists, size_bytes, last_modified_unix_ms) = metadata_info(&path);
                            affected_files.push(AffectedFile {
                                path,
                                exists,
                                size_bytes,
                                last_modified_unix_ms,
                                threat_ids,
                                threat_names,
                                app_name: matched_app,
                            });
                        }
                        if unresolved.is_empty() {
                            notes.push(
                                "No unresolved threats in the saved threat snapshot, so no affected files were analyzed."
                                    .to_string(),
                            );
                        }
                        if total_unresolved as usize > unresolved.len() {
                            notes.push(format!(
                                "Showing affected files for the first {} of {} unresolved threats.",
                                unresolved.len(),
                                total_unresolved
                            ));
                        }
                    }
                    (Err(err), _) | (_, Err(err)) => {
                        notes.push(format!(
                            "Threat snapshot could not be read: {}",
                            sanitize_message(&err.to_string(), 160)
                        ));
                    }
                }
            } else {
                notes.push("Threat snapshot storage is not available.".to_string());
            }
        } else {
            notes.push(
                "The Defender threat snapshot has not been loaded. Load threat data in Threat Center first to map affected files and applications."
                    .to_string(),
            );
        }

        if affected_total > MAX_AFFECTED_FILES {
            notes.push(format!(
                "Showing {} of {} affected file(s) referenced by unresolved threats.",
                MAX_AFFECTED_FILES, affected_total
            ));
        }

        // Group mapped files by application.
        let mut app_map: BTreeMap<String, AffectedApp> = BTreeMap::new();
        let mut unmatched = 0i64;
        for file in &affected_files {
            if let Some(app_name) = &file.app_name {
                let app = app_map.entry(app_name.clone()).or_insert_with(|| {
                    let installed = apps.iter().find(|a| &a.name == app_name);
                    AffectedApp {
                        name: app_name.clone(),
                        publisher: installed.and_then(|a| a.publisher.clone()),
                        version: installed.and_then(|a| a.version.clone()),
                        install_location: installed.and_then(|a| a.install_location.clone()),
                        registry_scope: installed.and_then(|a| a.registry_scope.clone()),
                        affected_file_count: 0,
                        files_present: 0,
                        files_missing: 0,
                        threat_names: Vec::new(),
                    }
                });
                app.affected_file_count += 1;
                if file.exists {
                    app.files_present += 1;
                } else {
                    app.files_missing += 1;
                }
                for name in &file.threat_names {
                    if !app.threat_names.contains(name) {
                        app.threat_names.push(name.clone());
                    }
                }
            } else if !affected_files.is_empty() {
                unmatched += 1;
            }
        }
        if unmatched > 0 {
            notes.push(format!(
                "{unmatched} affected file(s) could not be mapped to an installed application (no matching uninstall entry or missing install location)."
            ));
        }
        let affected_apps: Vec<AffectedApp> =
            app_map.into_values().take(MAX_AFFECTED_APPS).collect();

        if !registry_read_ok {
            notes.push(
                "Installed application data could not be read, so affected files are not mapped to applications."
                    .to_string(),
            );
        }

        notes.push(
            "This analysis is read-only. AegisAV does not repair, reinstall, or modify applications automatically in this phase; use Windows Security for threat remediation and reinstall affected applications from their official source if needed."
                .to_string(),
        );

        RecoveryOverview {
            generated_at_unix_ms: now,
            threats_snapshot_loaded: threats_loaded,
            installed_apps_scanned: apps.len() as i64,
            registry_read_ok,
            registry_error,
            affected_files,
            affected_files_total: affected_total as i64,
            affected_apps,
            notes,
        }
    }
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
