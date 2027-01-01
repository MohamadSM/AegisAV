use super::*;
use std::fs;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::actions::types::ActionRecord;
use crate::error::ErrorCode;

struct FakeBackend {
    hkcu: Mutex<Vec<(String, String, u32)>>,
    hklm: Mutex<Vec<(String, String, u32)>>,
    hklm32: Mutex<Vec<(String, String, u32)>>,
    user_dir: PathBuf,
    machine_dir: PathBuf,
    fail_delete: AtomicBool,
    fail_write: AtomicBool,
}

impl FakeBackend {
    fn new(base: &std::path::Path) -> Arc<Self> {
        let user_dir = base.join("user_startup");
        let machine_dir = base.join("machine_startup");
        fs::create_dir_all(&user_dir).unwrap();
        fs::create_dir_all(&machine_dir).unwrap();
        Arc::new(Self {
            hkcu: Mutex::new(Vec::new()),
            hklm: Mutex::new(Vec::new()),
            hklm32: Mutex::new(Vec::new()),
            user_dir,
            machine_dir,
            fail_delete: AtomicBool::new(false),
            fail_write: AtomicBool::new(false),
        })
    }

    fn add_user_file(&self, name: &str, content: &[u8]) {
        fs::write(self.user_dir.join(name), content).unwrap();
    }
}

impl StartupBackend for FakeBackend {
    fn read_run_key(
        &self,
        hive: RunHive,
        view: RunView,
    ) -> Result<Vec<(String, String, u32)>, String> {
        Ok(match (hive, view) {
            (RunHive::CurrentUser, _) => self.hkcu.lock().unwrap().clone(),
            (RunHive::LocalMachine, RunView::Default) => self.hklm.lock().unwrap().clone(),
            (RunHive::LocalMachine, RunView::Wow32) => self.hklm32.lock().unwrap().clone(),
        })
    }

    fn delete_hkcu_run_value(&self, name: &str) -> Result<(), String> {
        if self.fail_delete.load(Ordering::SeqCst) {
            return Err("simulated delete failure".to_string());
        }
        let mut values = self.hkcu.lock().unwrap();
        let before = values.len();
        values.retain(|(n, _, _)| n != name);
        if values.len() == before {
            return Err("value not found".to_string());
        }
        Ok(())
    }

    fn write_hkcu_run_value(&self, name: &str, value: &str, kind: u32) -> Result<(), String> {
        if self.fail_write.load(Ordering::SeqCst) {
            return Err("simulated write failure".to_string());
        }
        let mut values = self.hkcu.lock().unwrap();
        if let Some(existing) = values.iter_mut().find(|(n, _, _)| n == name) {
            existing.1 = value.to_string();
            existing.2 = kind;
        } else {
            values.push((name.to_string(), value.to_string(), kind));
        }
        Ok(())
    }

    fn user_startup_dir(&self) -> Option<PathBuf> {
        Some(self.user_dir.clone())
    }

    fn machine_startup_dir(&self) -> Option<PathBuf> {
        Some(self.machine_dir.clone())
    }
}

fn unique_dir() -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("aegis-startup-test-{}-{nanos}", std::process::id()))
}

struct Harness {
    service: Arc<StartupService>,
    backend: Arc<FakeBackend>,
    store: Arc<ScanHistoryStore>,
    dir: PathBuf,
}

impl Harness {
    fn new() -> Self {
        let dir = unique_dir();
        fs::create_dir_all(&dir).unwrap();
        let store = Arc::new(ScanHistoryStore::open_in_dir(&dir).unwrap());
        let backend = FakeBackend::new(&dir);
        let clock = Arc::new(AtomicU64::new(50_000));
        let clock_action = Arc::clone(&clock);
        let action_log = ActionLog::new(
            Some(Arc::clone(&store)),
            Arc::new(move || clock_action.load(Ordering::SeqCst)),
        );
        let service = StartupService::new(
            Some(Arc::clone(&store)),
            Arc::clone(&backend) as Arc<dyn StartupBackend>,
            action_log,
            dir.join("startup-backup"),
            Arc::new(move || clock.load(Ordering::SeqCst)),
        );
        Self {
            service,
            backend,
            store,
            dir,
        }
    }

    fn actions(&self) -> Vec<ActionRecord> {
        self.store.list_actions(50, 0, None).unwrap().0
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn inventory_lists_user_and_machine_entries_with_correct_capabilities() {
    let h = Harness::new();
    h.backend.hkcu.lock().unwrap().push((
        "UserApp".to_string(),
        "C:\\Tools\\user.exe --min".to_string(),
        1,
    ));
    h.backend.hklm.lock().unwrap().push((
        "MachineApp".to_string(),
        "C:\\Program Files\\m.exe".to_string(),
        1,
    ));
    h.backend
        .hklm32
        .lock()
        .unwrap()
        .push(("OldApp".to_string(), "C:\\old.exe".to_string(), 1));
    h.backend.add_user_file("tool.lnk", b"user-shortcut");
    h.backend.add_user_file("desktop.ini", b"skip-me");
    fs::write(h.backend.machine_dir.join("msvc.lnk"), b"machine-shortcut").unwrap();

    let inventory = h.service.list().expect("list");
    assert_eq!(inventory.isolated_count, 0);
    assert!(inventory.limitations_note.contains("read-only"));
    let find = |id: &str| inventory.entries.iter().find(|e| e.id == id).expect(id);

    let user = find("hkcu-run:UserApp");
    assert_eq!(user.scope, "user");
    assert_eq!(user.state, "active");
    assert!(user.can_disable);
    assert!(!user.can_restore);

    let startup_user = find("user-startup:tool.lnk");
    assert_eq!(startup_user.scope, "user");
    assert!(startup_user.can_disable);
    assert!(inventory
        .entries
        .iter()
        .all(|e| !e.id.contains("desktop.ini")));

    for id in [
        "hklm-run:MachineApp",
        "hklm32-run:OldApp",
        "machine-startup:msvc.lnk",
    ] {
        let entry = find(id);
        assert_eq!(entry.scope, "machine");
        assert!(!entry.can_disable, "{id} must be read-only");
        assert!(!entry.can_restore);
    }
    // User entries sort before machine entries.
    let first_machine = inventory
        .entries
        .iter()
        .position(|e| e.scope == "machine")
        .unwrap();
    assert!(inventory.entries[..first_machine]
        .iter()
        .all(|e| e.scope == "user"));
}

#[test]
fn disable_then_restore_hkcu_value_preserves_command_kind_and_records_actions() {
    let h = Harness::new();
    h.backend.hkcu.lock().unwrap().push((
        "UserApp".to_string(),
        "%LOCALAPPDATA%\\Tools\\user.exe --min".to_string(),
        registry::REG_KIND_EXPAND_SZ,
    ));

    let inventory = h.service.disable("hkcu-run:UserApp").expect("disable");
    assert!(h.backend.hkcu.lock().unwrap().is_empty());
    assert_eq!(inventory.isolated_count, 1);
    let isolated = inventory
        .entries
        .iter()
        .find(|e| e.id == "hkcu-run:UserApp")
        .expect("isolated entry listed");
    assert_eq!(isolated.state, "isolated");
    assert!(isolated.can_restore);
    assert!(!isolated.can_disable);
    assert_eq!(isolated.command, "%LOCALAPPDATA%\\Tools\\user.exe --min");

    let record = h
        .store
        .active_startup_isolation("hkcu-run:UserApp")
        .unwrap()
        .expect("isolation record");
    assert_eq!(
        record.backup_kind,
        Some(registry::REG_KIND_EXPAND_SZ as i64)
    );
    assert_eq!(record.location, LOC_HKCU_RUN);

    let actions = h.actions();
    assert_eq!(actions.len(), 1);
    assert_eq!(actions[0].action_type, "startup.disable");
    assert_eq!(actions[0].status, ActionStatus::Succeeded);
    assert!(actions[0].reversible);
    assert_eq!(actions[0].undo_info.as_deref(), Some("hkcu-run:UserApp"));
    assert_eq!(actions[0].target.as_deref(), Some("UserApp"));

    let restored = h.service.restore("hkcu-run:UserApp").expect("restore");
    assert_eq!(restored.isolated_count, 0);
    let values = h.backend.hkcu.lock().unwrap().clone();
    assert_eq!(values.len(), 1);
    assert_eq!(values[0].0, "UserApp");
    assert_eq!(values[0].1, "%LOCALAPPDATA%\\Tools\\user.exe --min");
    assert_eq!(
        values[0].2,
        registry::REG_KIND_EXPAND_SZ,
        "value kind restored exactly"
    );
    let entry = restored
        .entries
        .iter()
        .find(|e| e.id == "hkcu-run:UserApp")
        .expect("active again");
    assert_eq!(entry.state, "active");
    assert!(entry.can_disable);
    assert!(h
        .store
        .active_startup_isolation("hkcu-run:UserApp")
        .unwrap()
        .is_none());

    let actions = h.actions();
    assert_eq!(actions.len(), 2);
    assert_eq!(actions[0].action_type, "startup.restore");
    assert_eq!(actions[0].status, ActionStatus::Succeeded);
    assert!(!actions[0].reversible);
}

#[test]
fn disable_then_restore_user_startup_file_preserves_bytes() {
    let h = Harness::new();
    h.backend
        .add_user_file("tool.lnk", b"shortcut-bytes-\x00\x01\x02");
    let original_path = h.backend.user_dir.join("tool.lnk");

    let inventory = h.service.disable("user-startup:tool.lnk").expect("disable");
    assert!(!original_path.exists(), "original startup file moved away");
    assert_eq!(inventory.isolated_count, 1);
    let isolated = inventory
        .entries
        .iter()
        .find(|e| e.id == "user-startup:tool.lnk")
        .expect("isolated listed");
    assert_eq!(isolated.state, "isolated");
    let record = h
        .store
        .active_startup_isolation("user-startup:tool.lnk")
        .unwrap()
        .unwrap();
    let backup = PathBuf::from(record.backup_path.as_deref().unwrap());
    assert!(backup.is_file());
    assert_eq!(fs::read(&backup).unwrap(), b"shortcut-bytes-\x00\x01\x02");
    assert!(backup.starts_with(h.dir.join("startup-backup")));

    let restored = h.service.restore("user-startup:tool.lnk").expect("restore");
    assert!(original_path.is_file());
    assert_eq!(
        fs::read(&original_path).unwrap(),
        b"shortcut-bytes-\x00\x01\x02"
    );
    assert!(!backup.exists());
    assert_eq!(restored.isolated_count, 0);
    let actions = h.actions();
    assert_eq!(actions.len(), 2);
    assert_eq!(actions[0].action_type, "startup.restore");
    assert_eq!(actions[0].status, ActionStatus::Succeeded);
}

#[test]
fn machine_entries_cannot_be_disabled() {
    let h = Harness::new();
    h.backend
        .hklm
        .lock()
        .unwrap()
        .push(("MachineApp".to_string(), "C:\\m.exe".to_string(), 1));
    fs::write(h.backend.machine_dir.join("msvc.lnk"), b"x").unwrap();
    let err = h.service.disable("hklm-run:MachineApp").unwrap_err();
    assert_eq!(err.code, ErrorCode::NotSupported);
    let err = h.service.disable("machine-startup:msvc.lnk").unwrap_err();
    assert_eq!(err.code, ErrorCode::NotSupported);
    assert!(
        h.actions().is_empty(),
        "denied attempts are not recorded as actions"
    );
    assert_eq!(h.backend.hklm.lock().unwrap().len(), 1);
}

#[test]
fn restore_conflict_does_not_overwrite_and_records_failed_action() {
    let h = Harness::new();
    h.backend
        .hkcu
        .lock()
        .unwrap()
        .push(("UserApp".to_string(), "ORIGINAL".to_string(), 1));
    h.service.disable("hkcu-run:UserApp").unwrap();
    // The user (or another program) recreates a value with the same name.
    h.backend
        .hkcu
        .lock()
        .unwrap()
        .push(("UserApp".to_string(), "RECREATED".to_string(), 1));

    let err = h.service.restore("hkcu-run:UserApp").unwrap_err();
    assert_eq!(err.code, ErrorCode::Conflict);
    let values = h.backend.hkcu.lock().unwrap().clone();
    assert_eq!(
        values[0].1, "RECREATED",
        "existing value must not be overwritten"
    );
    assert!(h
        .store
        .active_startup_isolation("hkcu-run:UserApp")
        .unwrap()
        .is_some());
    let actions = h.actions();
    assert_eq!(actions[0].action_type, "startup.restore");
    assert_eq!(actions[0].status, ActionStatus::Failed);
    assert_eq!(actions[0].error_code.as_deref(), Some("conflict"));
}

#[test]
fn missing_or_invalid_ids_and_failures_are_reported_honestly() {
    let h = Harness::new();
    assert_eq!(
        h.service.disable("hkcu-run:Missing").unwrap_err().code,
        ErrorCode::InvalidParams
    );
    assert_eq!(
        h.service.disable("bogus-id").unwrap_err().code,
        ErrorCode::InvalidParams
    );
    assert_eq!(
        h.service
            .disable("user-startup:../evil.lnk")
            .unwrap_err()
            .code,
        ErrorCode::InvalidParams
    );
    assert_eq!(
        h.service.restore("hkcu-run:Missing").unwrap_err().code,
        ErrorCode::InvalidParams
    );

    h.backend
        .hkcu
        .lock()
        .unwrap()
        .push(("Failing".to_string(), "C:\\f.exe".to_string(), 1));
    h.backend.fail_delete.store(true, Ordering::SeqCst);
    let err = h.service.disable("hkcu-run:Failing").unwrap_err();
    assert_eq!(err.code, ErrorCode::InternalError);
    assert_eq!(
        h.backend.hkcu.lock().unwrap().len(),
        1,
        "value untouched on failure"
    );
    let actions = h.actions();
    assert_eq!(actions.len(), 1);
    assert_eq!(actions[0].status, ActionStatus::Failed);
    assert_eq!(
        actions[0].error_code.as_deref(),
        Some("registry_delete_failed")
    );
}

#[test]
fn windows_backend_reads_hkcu_run_key_read_only_without_error() {
    let backend = WindowsStartupBackend;
    let values = backend
        .read_run_key(RunHive::CurrentUser, RunView::Default)
        .expect("reading HKCU Run must not fail on Windows");
    for (name, _, kind) in values {
        assert!(!name.is_empty());
        assert!(kind == registry::REG_KIND_SZ || kind == registry::REG_KIND_EXPAND_SZ);
    }
}
