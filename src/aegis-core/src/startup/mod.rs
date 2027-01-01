pub mod registry;
pub mod types;

use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use crate::actions::types::{ActionStatus, ACTION_STARTUP_DISABLE, ACTION_STARTUP_RESTORE};
use crate::actions::ActionLog;
use crate::error::{sanitize_message, CoreError};
use crate::log;
use crate::storage::{ScanHistoryStore, StorageError};
use types::*;

pub const LIMITATIONS_NOTE: &str = "Machine-level entries (HKLM Run and the all-users Startup folder) are listed read-only in this phase; disabling them requires administrator rights and is not offered. User-level entries (HKCU Run and your Startup folder) can be isolated and restored exactly from a local backup with your explicit confirmation; no elevation is needed.";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunHive {
    CurrentUser,
    LocalMachine,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunView {
    Default,
    Wow32,
}

/// Abstraction over registry/startup-folder access so tests never touch the real system.
pub trait StartupBackend: Send + Sync {
    fn read_run_key(
        &self,
        hive: RunHive,
        view: RunView,
    ) -> Result<Vec<(String, String, u32)>, String>;
    fn delete_hkcu_run_value(&self, name: &str) -> Result<(), String>;
    fn write_hkcu_run_value(&self, name: &str, value: &str, kind: u32) -> Result<(), String>;
    fn user_startup_dir(&self) -> Option<PathBuf>;
    fn machine_startup_dir(&self) -> Option<PathBuf>;
}

pub struct WindowsStartupBackend;

impl StartupBackend for WindowsStartupBackend {
    fn read_run_key(
        &self,
        hive: RunHive,
        view: RunView,
    ) -> Result<Vec<(String, String, u32)>, String> {
        registry::read_run_values(hive == RunHive::CurrentUser, view == RunView::Wow32)
    }

    fn delete_hkcu_run_value(&self, name: &str) -> Result<(), String> {
        registry::delete_hkcu_run_value(name)
    }

    fn write_hkcu_run_value(&self, name: &str, value: &str, kind: u32) -> Result<(), String> {
        registry::write_hkcu_run_value(name, value, kind)
    }

    fn user_startup_dir(&self) -> Option<PathBuf> {
        std::env::var_os("APPDATA").map(|p| {
            PathBuf::from(p)
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs")
                .join("Startup")
        })
    }

    fn machine_startup_dir(&self) -> Option<PathBuf> {
        std::env::var_os("ProgramData").map(|p| {
            PathBuf::from(p)
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs")
                .join("Startup")
        })
    }
}

pub fn default_backup_dir() -> PathBuf {
    let base = std::env::var_os("AEGIS_DATA_DIR")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("LOCALAPPDATA").map(|p| PathBuf::from(p).join("AegisAV")))
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("startup-backup")
}

fn storage_error(err: StorageError) -> CoreError {
    CoreError::storage_unavailable(format!(
        "Startup isolation storage is unavailable: {}",
        sanitize_message(&err.to_string(), 200)
    ))
}

fn backup_component(id: &str) -> String {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    id.hash(&mut hasher);
    let hash = hasher.finish();
    let cleaned: String = id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .take(48)
        .collect();
    format!("{cleaned}_{hash:016x}")
}

/// User-scope startup isolation with exact backups and restore; machine entries are read-only.
pub struct StartupService {
    store: Option<Arc<ScanHistoryStore>>,
    backend: Arc<dyn StartupBackend>,
    action_log: Arc<ActionLog>,
    backup_dir: PathBuf,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
}

impl StartupService {
    pub fn new(
        store: Option<Arc<ScanHistoryStore>>,
        backend: Arc<dyn StartupBackend>,
        action_log: Arc<ActionLog>,
        backup_dir: PathBuf,
        clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    ) -> Arc<Self> {
        Arc::new(Self {
            store,
            backend,
            action_log,
            backup_dir,
            clock,
        })
    }

    fn now(&self) -> u64 {
        (self.clock)()
    }

    pub fn list(&self) -> Result<StartupInventory, CoreError> {
        let mut entries: Vec<StartupEntry> = Vec::new();

        let hkcu = self
            .backend
            .read_run_key(RunHive::CurrentUser, RunView::Default)
            .map_err(|err| {
                CoreError::operation_failed(format!(
                    "Could not read HKCU Run entries: {}",
                    sanitize_message(&err, 200)
                ))
            })?;
        for (name, command, _kind) in hkcu {
            entries.push(StartupEntry {
                id: format!("hkcu-run:{name}"),
                name,
                command,
                location: LOC_HKCU_RUN.to_string(),
                scope: "user".to_string(),
                state: "active".to_string(),
                can_disable: true,
                can_restore: false,
            });
        }
        for (hive, view, prefix, location) in [
            (
                RunHive::LocalMachine,
                RunView::Default,
                "hklm-run:",
                LOC_HKLM_RUN,
            ),
            (
                RunHive::LocalMachine,
                RunView::Wow32,
                "hklm32-run:",
                LOC_HKLM_RUN_32,
            ),
        ] {
            match self.backend.read_run_key(hive, view) {
                Ok(values) => {
                    for (name, command, _kind) in values {
                        entries.push(StartupEntry {
                            id: format!("{prefix}{name}"),
                            name,
                            command,
                            location: location.to_string(),
                            scope: "machine".to_string(),
                            state: "active".to_string(),
                            can_disable: false,
                            can_restore: false,
                        });
                    }
                }
                Err(err) => {
                    log::warn(
                        "startup_machine_run_read_failed",
                        &format!("location={location} {}", sanitize_message(&err, 160)),
                    );
                }
            }
        }

        if let Some(dir) = self.backend.user_startup_dir() {
            self.collect_startup_folder(
                &dir,
                "user-startup:",
                LOC_USER_STARTUP,
                "user",
                true,
                &mut entries,
            );
        }
        if let Some(dir) = self.backend.machine_startup_dir() {
            self.collect_startup_folder(
                &dir,
                "machine-startup:",
                LOC_MACHINE_STARTUP,
                "machine",
                false,
                &mut entries,
            );
        }

        let live_ids: HashSet<String> = entries.iter().map(|e| e.id.clone()).collect();
        let mut isolated_count = 0i64;
        if let Some(store) = &self.store {
            match store.active_startup_isolations() {
                Ok(isolated) => {
                    for iso in isolated {
                        if live_ids.contains(&iso.id) {
                            continue;
                        }
                        isolated_count += 1;
                        entries.push(StartupEntry {
                            id: iso.id,
                            name: iso.name,
                            command: iso.command,
                            location: iso.location,
                            scope: "user".to_string(),
                            state: "isolated".to_string(),
                            can_disable: false,
                            can_restore: true,
                        });
                    }
                }
                Err(err) => {
                    log::warn(
                        "startup_isolations_read_failed",
                        &sanitize_message(&err.to_string(), 160),
                    );
                }
            }
        }

        entries.sort_by(|a, b| {
            let rank = |e: &StartupEntry| if e.scope == "user" { 0 } else { 1 };
            (rank(a), a.location.clone(), a.name.to_lowercase()).cmp(&(
                rank(b),
                b.location.clone(),
                b.name.to_lowercase(),
            ))
        });

        Ok(StartupInventory {
            generated_at_unix_ms: self.now(),
            entries,
            isolated_count,
            limitations_note: LIMITATIONS_NOTE.to_string(),
        })
    }

    fn collect_startup_folder(
        &self,
        dir: &std::path::Path,
        prefix: &str,
        location: &str,
        scope: &str,
        can_disable: bool,
        out: &mut Vec<StartupEntry>,
    ) {
        let Ok(read_dir) = fs::read_dir(dir) else {
            return;
        };
        for item in read_dir.flatten() {
            let path = item.path();
            if !path.is_file() {
                continue;
            }
            let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if file_name.eq_ignore_ascii_case("desktop.ini") {
                continue;
            }
            out.push(StartupEntry {
                id: format!("{prefix}{file_name}"),
                name: file_name.to_string(),
                command: path.to_string_lossy().into_owned(),
                location: location.to_string(),
                scope: scope.to_string(),
                state: "active".to_string(),
                can_disable,
                can_restore: false,
            });
        }
    }

    pub fn disable(&self, id: &str) -> Result<StartupInventory, CoreError> {
        let Some(store) = self.store.as_ref() else {
            return Err(CoreError::storage_unavailable(
                "Startup isolation storage is not available.",
            ));
        };
        if id.starts_with("hklm") || id.starts_with("machine-startup:") {
            return Err(CoreError::not_supported(
                "Machine-level startup entries are read-only in this phase; disabling them requires administrator rights and is not offered.",
            ));
        }
        if store
            .active_startup_isolation(id)
            .map_err(storage_error)?
            .is_some()
        {
            return Err(CoreError::invalid_params(
                "This startup entry is already isolated.",
            ));
        }
        let now = self.now() as i64;

        if let Some(name) = id.strip_prefix("hkcu-run:") {
            if name.is_empty() {
                return Err(CoreError::invalid_params("Invalid startup entry id."));
            }
            let values = self
                .backend
                .read_run_key(RunHive::CurrentUser, RunView::Default)
                .map_err(|err| {
                    CoreError::operation_failed(format!(
                        "Could not read HKCU Run entries: {}",
                        sanitize_message(&err, 200)
                    ))
                })?;
            let Some((_, command, kind)) = values.into_iter().find(|(n, _, _)| n == name) else {
                return Err(CoreError::invalid_params(
                    "The startup entry no longer exists; refresh the list.",
                ));
            };
            let action_id =
                self.action_log
                    .begin(ACTION_STARTUP_DISABLE, Some(name), true, Some(id));
            if let Err(err) = self.backend.delete_hkcu_run_value(name) {
                let message = format!(
                    "Could not disable the startup entry: {}",
                    sanitize_message(&err, 200)
                );
                self.action_log.finish(
                    action_id,
                    ActionStatus::Failed,
                    Some(&message),
                    Some("registry_delete_failed"),
                );
                return Err(CoreError::operation_failed(message));
            }
            let record = StartupIsolation {
                id: id.to_string(),
                location: LOC_HKCU_RUN.to_string(),
                name: name.to_string(),
                command: command.clone(),
                backup_kind: Some(kind as i64),
                backup_path: None,
                original_path: None,
                isolated_at_unix_ms: now,
                restored_at_unix_ms: None,
            };
            if let Err(err) = store.insert_startup_isolation(&record) {
                // Roll back the deletion so the user's startup entry is never lost without a backup.
                let rollback = self.backend.write_hkcu_run_value(name, &command, kind);
                let message = if rollback.is_ok() {
                    format!(
                        "Could not save the backup record; the startup entry was left unchanged. {}",
                        sanitize_message(&err.to_string(), 160)
                    )
                } else {
                    format!(
                        "Could not save the backup record and could not roll back the registry change. {}",
                        sanitize_message(&err.to_string(), 160)
                    )
                };
                self.action_log.finish(
                    action_id,
                    ActionStatus::Failed,
                    Some(&message),
                    Some("backup_failed"),
                );
                return Err(CoreError::operation_failed(message));
            }
            let outcome = format!(
                "Disabled user startup entry '{name}'. Backup stored; use Restore to put it back exactly."
            );
            self.action_log
                .finish(action_id, ActionStatus::Succeeded, Some(&outcome), None);
            return self.list();
        }

        if let Some(file_name) = id.strip_prefix("user-startup:") {
            if file_name.is_empty()
                || file_name.contains('/')
                || file_name.contains('\\')
                || file_name == ".."
                || file_name == "."
            {
                return Err(CoreError::invalid_params("Invalid startup entry id."));
            }
            let Some(dir) = self.backend.user_startup_dir() else {
                return Err(CoreError::not_supported(
                    "The user Startup folder is not available on this system.",
                ));
            };
            let original = dir.join(file_name);
            if !original.is_file() {
                return Err(CoreError::invalid_params(
                    "The startup entry no longer exists; refresh the list.",
                ));
            }
            let action_id =
                self.action_log
                    .begin(ACTION_STARTUP_DISABLE, Some(file_name), true, Some(id));
            let backup_dir = self.backup_dir.join(backup_component(id));
            if let Err(err) = fs::create_dir_all(&backup_dir) {
                let message = format!(
                    "Could not create the backup folder: {}",
                    sanitize_message(&err.to_string(), 160)
                );
                self.action_log.finish(
                    action_id,
                    ActionStatus::Failed,
                    Some(&message),
                    Some("backup_failed"),
                );
                return Err(CoreError::operation_failed(message));
            }
            let backup_path = backup_dir.join(file_name);
            if backup_path.exists() {
                let message =
                    "A backup file for this startup entry already exists; nothing was changed."
                        .to_string();
                self.action_log.finish(
                    action_id,
                    ActionStatus::Failed,
                    Some(&message),
                    Some("backup_exists"),
                );
                return Err(CoreError::conflict(message));
            }
            if let Err(err) = fs::rename(&original, &backup_path) {
                let message = format!(
                    "Could not move the startup item to the backup folder: {}",
                    sanitize_message(&err.to_string(), 160)
                );
                self.action_log.finish(
                    action_id,
                    ActionStatus::Failed,
                    Some(&message),
                    Some("move_failed"),
                );
                return Err(CoreError::operation_failed(message));
            }
            let record = StartupIsolation {
                id: id.to_string(),
                location: LOC_USER_STARTUP.to_string(),
                name: file_name.to_string(),
                command: original.to_string_lossy().into_owned(),
                backup_kind: None,
                backup_path: Some(backup_path.to_string_lossy().into_owned()),
                original_path: Some(original.to_string_lossy().into_owned()),
                isolated_at_unix_ms: now,
                restored_at_unix_ms: None,
            };
            if let Err(err) = store.insert_startup_isolation(&record) {
                let rollback = fs::rename(&backup_path, &original);
                let message = if rollback.is_ok() {
                    format!(
                        "Could not save the backup record; the startup item was left in place. {}",
                        sanitize_message(&err.to_string(), 160)
                    )
                } else {
                    format!(
                        "Could not save the backup record; the file remains in the backup folder '{}'. {}",
                        backup_path.to_string_lossy(),
                        sanitize_message(&err.to_string(), 160)
                    )
                };
                self.action_log.finish(
                    action_id,
                    ActionStatus::Failed,
                    Some(&message),
                    Some("backup_failed"),
                );
                return Err(CoreError::operation_failed(message));
            }
            let outcome = format!(
                "Isolated user startup item '{file_name}' by moving it to AegisAV's local backup folder. Use Restore to put it back exactly."
            );
            self.action_log
                .finish(action_id, ActionStatus::Succeeded, Some(&outcome), None);
            return self.list();
        }

        Err(CoreError::invalid_params("Unknown startup entry id."))
    }

    pub fn restore(&self, id: &str) -> Result<StartupInventory, CoreError> {
        let Some(store) = self.store.as_ref() else {
            return Err(CoreError::storage_unavailable(
                "Startup isolation storage is not available.",
            ));
        };
        let Some(iso) = store.active_startup_isolation(id).map_err(storage_error)? else {
            return Err(CoreError::invalid_params(
                "No active isolation record exists for this entry.",
            ));
        };
        let now = self.now() as i64;
        let action_id =
            self.action_log
                .begin(ACTION_STARTUP_RESTORE, Some(&iso.name), false, Some(id));

        let restore_result: Result<(), CoreError> = match iso.location.as_str() {
            LOC_HKCU_RUN => {
                let live = self
                    .backend
                    .read_run_key(RunHive::CurrentUser, RunView::Default)
                    .map_err(|err| {
                        CoreError::operation_failed(format!(
                            "Could not read HKCU Run entries: {}",
                            sanitize_message(&err, 200)
                        ))
                    })?;
                if live.iter().any(|(name, _, _)| name == &iso.name) {
                    Err(CoreError::conflict(format!(
                        "A startup entry named '{}' already exists; it was not overwritten.",
                        iso.name
                    )))
                } else {
                    let kind = iso
                        .backup_kind
                        .map(|k| k as u32)
                        .unwrap_or(registry::REG_KIND_SZ);
                    self.backend
                        .write_hkcu_run_value(&iso.name, &iso.command, kind)
                        .map_err(|err| {
                            CoreError::operation_failed(format!(
                                "Could not restore the startup entry: {}",
                                sanitize_message(&err, 200)
                            ))
                        })
                }
            }
            LOC_USER_STARTUP => {
                let (Some(backup), Some(original)) =
                    (iso.backup_path.clone(), iso.original_path.clone())
                else {
                    return Err(CoreError::operation_failed(
                        "The startup backup record is incomplete.",
                    ));
                };
                let backup_path = PathBuf::from(&backup);
                let original_path = PathBuf::from(&original);
                if original_path.exists() {
                    Err(CoreError::conflict(format!(
                        "A file named '{}' already exists in the Startup folder; it was not overwritten.",
                        iso.name
                    )))
                } else if !backup_path.is_file() {
                    Err(CoreError::operation_failed(
                        "The backup file is missing; the startup item cannot be restored from backup.",
                    ))
                } else {
                    if let Some(parent) = original_path.parent() {
                        let _ = fs::create_dir_all(parent);
                    }
                    fs::rename(&backup_path, &original_path)
                        .map_err(|err| {
                            CoreError::operation_failed(format!(
                                "Could not move the startup item back: {}",
                                sanitize_message(&err.to_string(), 160)
                            ))
                        })
                        .map(|_| ())
                }
            }
            _ => Err(CoreError::operation_failed(
                "Unsupported isolation record location.",
            )),
        };

        match restore_result {
            Ok(()) => {
                if let Err(err) = store.mark_startup_restored(id, now) {
                    let message = format!(
                        "The item was restored, but the isolation record could not be updated: {}",
                        sanitize_message(&err.to_string(), 160)
                    );
                    self.action_log.finish(
                        action_id,
                        ActionStatus::Failed,
                        Some(&message),
                        Some("record_update_failed"),
                    );
                    return Err(CoreError::storage_unavailable(message));
                }
                let outcome = format!("Restored startup entry '{}' exactly from backup.", iso.name);
                self.action_log
                    .finish(action_id, ActionStatus::Succeeded, Some(&outcome), None);
                self.list()
            }
            Err(err) => {
                let code = match err.code {
                    crate::error::ErrorCode::Conflict => "conflict",
                    _ => "restore_failed",
                };
                self.action_log.finish(
                    action_id,
                    ActionStatus::Failed,
                    Some(&err.message),
                    Some(code),
                );
                Err(err)
            }
        }
    }
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
