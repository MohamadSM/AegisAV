use super::*;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::ErrorCode;
use crate::threats::types::{ThreatDetectionRecord, ThreatRecord, ThreatSeverity};
use crate::threats::{ThreatFetcher, ThreatService, ThreatSnapshotData};

struct NoopFetcher;

impl ThreatFetcher for NoopFetcher {
    fn fetch(&self, _: &AtomicBool) -> Result<ThreatSnapshotData, CoreError> {
        Err(CoreError::invalid_request("unused"))
    }
}

struct FakeApps {
    result: Mutex<Result<Vec<InstalledApp>, (ErrorCode, String)>>,
}

impl FakeApps {
    fn ok(apps: Vec<InstalledApp>) -> Arc<Self> {
        Arc::new(Self {
            result: Mutex::new(Ok(apps)),
        })
    }

    fn err() -> Arc<Self> {
        Arc::new(Self {
            result: Mutex::new(Err((
                ErrorCode::InternalError,
                "simulated registry failure".to_string(),
            ))),
        })
    }
}

impl InstalledAppsProvider for FakeApps {
    fn list_installed_apps(&self, _: &AtomicBool) -> Result<Vec<InstalledApp>, CoreError> {
        match &*self.result.lock().unwrap() {
            Ok(apps) => Ok(apps.clone()),
            Err((code, message)) => Err(CoreError::new(*code, message.clone(), false)),
        }
    }
}

fn unique_dir() -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "aegis-recovery-test-{}-{nanos}",
        std::process::id()
    ))
}

fn app(name: &str, location: Option<&str>) -> InstalledApp {
    InstalledApp {
        name: name.to_string(),
        publisher: Some("Demo Publisher".to_string()),
        version: Some("1.2.3".to_string()),
        install_location: location.map(str::to_string),
        uninstall_string: None,
        registry_scope: Some("machine".to_string()),
    }
}

fn threat(id: i64, name: &str, active: bool, resources: Vec<String>) -> ThreatRecord {
    ThreatRecord {
        threat_id: id,
        threat_name: name.to_string(),
        severity: ThreatSeverity::High,
        severity_id: 3,
        category_id: 9,
        is_active: active,
        did_threat_execute: false,
        rollup_status: 0,
        type_id: 1,
        resources,
        detection_count: 0,
    }
}

fn detection(id: &str, threat_id: i64, success: bool) -> ThreatDetectionRecord {
    ThreatDetectionRecord {
        detection_id: id.to_string(),
        threat_id,
        threat_name: None,
        initial_detection_unix_ms: Some(1000),
        last_status_change_unix_ms: None,
        remediation_unix_ms: None,
        threat_status_id: 3,
        cleaning_action_id: 2,
        action_success: success,
        detection_source_type_id: 2,
        current_execution_status_id: 0,
        additional_actions_bitmask: 0,
        threat_status_error_code: 0,
        am_product_version: None,
        process_name: None,
        domain_user: None,
        resources: vec![],
    }
}

struct Harness {
    service: Arc<RecoveryService>,
    dir: PathBuf,
    shutdown: Arc<AtomicBool>,
    threats: Arc<ThreatService>,
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        self.threats.shutdown();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn harness(
    threats_rows: Option<(Vec<ThreatRecord>, Vec<ThreatDetectionRecord>)>,
    apps: Arc<dyn InstalledAppsProvider>,
) -> Harness {
    let dir = unique_dir();
    fs::create_dir_all(&dir).unwrap();
    let store = Arc::new(ScanHistoryStore::open_in_dir(&dir).unwrap());
    if let Some((threats, detections)) = &threats_rows {
        store
            .replace_threat_snapshot(threats, detections, 5000, 100)
            .unwrap();
    }
    let shutdown = Arc::new(AtomicBool::new(false));
    let threats = ThreatService::new(
        Some(Arc::clone(&store)),
        Arc::new(NoopFetcher),
        Arc::clone(&shutdown),
        Arc::new(|_| {}),
        Arc::new(|| 5000),
    );
    let service = RecoveryService::new(
        Some(store),
        Arc::clone(&threats),
        apps,
        Arc::clone(&shutdown),
        Arc::new(|| 9000),
    );
    Harness {
        service,
        dir,
        shutdown,
        threats,
    }
}

#[test]
fn resource_path_normalization_accepts_only_local_paths() {
    assert_eq!(
        normalize_resource_path("file:_C:\\Program Files\\App\\app.exe"),
        Some("C:\\Program Files\\App\\app.exe".to_string())
    );
    assert_eq!(
        normalize_resource_path("FILE:C:/Temp/A.exe"),
        Some("C:\\Temp\\A.exe".to_string())
    );
    assert_eq!(
        normalize_resource_path("containerfile:_D:\\x\\y.bin"),
        Some("D:\\x\\y.bin".to_string())
    );
    assert_eq!(
        normalize_resource_path("  \"C:\\quoted\\path.exe\" "),
        Some("C:\\quoted\\path.exe".to_string())
    );
    assert_eq!(
        normalize_resource_path("\\\\server\\share\\file.exe"),
        Some("\\\\server\\share\\file.exe".to_string())
    );
    assert_eq!(normalize_resource_path("pid:1234"), None);
    assert_eq!(normalize_resource_path("process:_0"), None);
    assert_eq!(normalize_resource_path("file:"), None);
    assert_eq!(normalize_resource_path(""), None);
}

#[test]
fn script_is_fixed_read_only_and_parser_handles_shapes() {
    assert!(INSTALLED_APPS_SCRIPT.contains("Get-ItemProperty"));
    assert!(INSTALLED_APPS_SCRIPT.contains("CurrentVersion\\Uninstall"));
    for forbidden in [
        "Set-ItemProperty",
        "Remove-Item",
        "New-Item",
        "Invoke-Expression",
        "Start-Process",
    ] {
        assert!(!INSTALLED_APPS_SCRIPT.contains(forbidden));
    }
    let two = parse_installed_apps(
        r#"{"apps":[{"name":"A","publisher":"P","version":"1","installLocation":"C:\\A","uninstallString":"","registryScope":"machine"},{"name":"B"}]}"#,
    )
    .expect("parse");
    assert_eq!(two.len(), 2);
    assert_eq!(two[0].install_location.as_deref(), Some("C:\\A"));
    assert_eq!(two[1].version, None);
    let single = parse_installed_apps(r#"{"apps":{"name":"Only"}}"#).expect("single");
    assert_eq!(single.len(), 1);
    let empty = parse_installed_apps(r#"{"apps":[]}"#).expect("empty");
    assert!(empty.is_empty());
    assert!(parse_installed_apps("not json").is_none());
}

#[test]
fn overview_maps_unresolved_files_and_checks_integrity_on_shared_temp_dir() {
    let h_dir = unique_dir();
    fs::create_dir_all(&h_dir).unwrap();
    let app_dir = h_dir.join("apps").join("DemoApp");
    fs::create_dir_all(app_dir.join("bin")).unwrap();
    let present_in_app = app_dir.join("bin").join("tool.exe");
    fs::write(&present_in_app, b"demo-binary-content").unwrap();
    let missing_in_app = app_dir.join("bin").join("missing.exe");
    let other_dir = h_dir.join("other");
    fs::create_dir_all(&other_dir).unwrap();
    let unmatched_file = other_dir.join("unmatched.exe");
    fs::write(&unmatched_file, b"x").unwrap();

    let store = Arc::new(ScanHistoryStore::open_in_dir(&h_dir).unwrap());
    let threats_rows = vec![
        threat(
            1,
            "Trojan:Win32/Demo",
            false,
            vec![
                format!("file:_{}", present_in_app.to_string_lossy()),
                format!("file:{}", missing_in_app.to_string_lossy()),
                format!("file:_{}", unmatched_file.to_string_lossy()),
                "pid:4321".to_string(),
                "webfile:https://example.invalid/x".to_string(),
            ],
        ),
        threat(
            2,
            "PUA:Win32/Old",
            false,
            vec![format!("file:_{}", unmatched_file.to_string_lossy())],
        ),
    ];
    let detections = vec![detection("{F1}", 1, false), detection("{S2}", 2, true)];
    store
        .replace_threat_snapshot(&threats_rows, &detections, 5000, 100)
        .unwrap();

    let shutdown = Arc::new(AtomicBool::new(false));
    let threats = ThreatService::new(
        Some(Arc::clone(&store)),
        Arc::new(NoopFetcher),
        Arc::clone(&shutdown),
        Arc::new(|_| {}),
        Arc::new(|| 5000),
    );
    let apps = FakeApps::ok(vec![
        app("DemoApp", Some(&app_dir.to_string_lossy())),
        app("OtherApp", Some("Z:\\NotInstalled")),
    ]);
    let service = RecoveryService::new(
        Some(Arc::clone(&store)),
        Arc::clone(&threats),
        apps,
        Arc::clone(&shutdown),
        Arc::new(|| 9000),
    );

    let overview = service.get_overview();
    assert_eq!(overview.generated_at_unix_ms, 9000);
    assert!(overview.threats_snapshot_loaded);
    assert!(overview.registry_read_ok);
    assert_eq!(overview.installed_apps_scanned, 2);
    assert_eq!(
        overview.affected_files_total, 3,
        "only unresolved threat resources"
    );

    let present = overview
        .affected_files
        .iter()
        .find(|f| f.path == present_in_app.to_string_lossy())
        .expect("present file");
    assert!(present.exists);
    assert_eq!(present.size_bytes, Some(19));
    assert_eq!(present.app_name.as_deref(), Some("DemoApp"));
    assert_eq!(present.threat_ids, vec![1]);
    assert!(present.last_modified_unix_ms.is_some());

    let missing = overview
        .affected_files
        .iter()
        .find(|f| f.path == missing_in_app.to_string_lossy())
        .expect("missing file");
    assert!(!missing.exists);
    assert_eq!(missing.size_bytes, None);
    assert_eq!(missing.app_name.as_deref(), Some("DemoApp"));

    let unmatched = overview
        .affected_files
        .iter()
        .find(|f| f.path == unmatched_file.to_string_lossy())
        .expect("unmatched file");
    assert!(unmatched.exists);
    assert_eq!(unmatched.app_name, None);
    assert_eq!(unmatched.threat_ids, vec![1]);

    assert_eq!(overview.affected_apps.len(), 1);
    let demo = &overview.affected_apps[0];
    assert_eq!(demo.name, "DemoApp");
    assert_eq!(demo.affected_file_count, 2);
    assert_eq!(demo.files_present, 1);
    assert_eq!(demo.files_missing, 1);
    assert_eq!(demo.threat_names, vec!["Trojan:Win32/Demo".to_string()]);
    assert_eq!(demo.publisher.as_deref(), Some("Demo Publisher"));

    assert!(overview
        .notes
        .iter()
        .any(|n| n.contains("1 affected file(s) could not be mapped")));
    assert!(overview.notes.iter().any(|n| n.contains("read-only")));
    assert!(overview.notes.iter().any(|n| n.contains("does not repair")));

    shutdown.store(true, Ordering::SeqCst);
    threats.shutdown();
    let _ = fs::remove_dir_all(&h_dir);
}

#[test]
fn registry_failure_is_reported_honestly_and_files_still_analyzed() {
    let h = harness(
        Some((
            vec![threat(
                1,
                "X",
                false,
                vec!["file:_C:\\definitely-missing-aegis\\x.exe".to_string()],
            )],
            vec![detection("{F}", 1, false)],
        )),
        FakeApps::err(),
    );
    let overview = h.service.get_overview();
    assert!(!overview.registry_read_ok);
    assert!(overview
        .registry_error
        .as_deref()
        .unwrap()
        .contains("simulated registry failure"));
    assert_eq!(overview.installed_apps_scanned, 0);
    assert_eq!(overview.affected_files.len(), 1);
    assert!(!overview.affected_files[0].exists);
    assert!(overview.affected_apps.is_empty());
    assert!(overview
        .notes
        .iter()
        .any(|n| n.contains("could not be read")));
}

#[test]
fn empty_or_unloaded_snapshots_produce_guidance_not_false_claims() {
    let h_clean = harness(
        Some((
            vec![threat(
                1,
                "Old",
                false,
                vec!["file:_C:\\old\\a.exe".to_string()],
            )],
            vec![detection("{S}", 1, true)],
        )),
        FakeApps::ok(vec![]),
    );
    let overview = h_clean.service.get_overview();
    assert!(overview.threats_snapshot_loaded);
    assert!(overview.affected_files.is_empty());
    assert_eq!(overview.affected_files_total, 0);
    assert!(overview
        .notes
        .iter()
        .any(|n| n.contains("No unresolved threats")));

    let h_unloaded = harness(None, FakeApps::ok(vec![]));
    let overview = h_unloaded.service.get_overview();
    assert!(!overview.threats_snapshot_loaded);
    assert!(overview.affected_files.is_empty());
    assert!(overview
        .notes
        .iter()
        .any(|n| n.contains("has not been loaded")));
}

#[test]
fn real_registry_provider_lists_installed_apps_read_only() {
    let shutdown = AtomicBool::new(false);
    let apps = RegistryAppsProvider
        .list_installed_apps(&shutdown)
        .expect("installed apps query should succeed on Windows");
    for app in &apps {
        assert!(!app.name.is_empty());
    }
}
