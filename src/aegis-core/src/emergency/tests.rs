use super::*;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::defender::provider::{DefenderOverview, DefenderPreferences, DefenderStatus};
use crate::error::ErrorCode;
use crate::threats::types::{ThreatDetectionRecord, ThreatRecord, ThreatSeverity};
use crate::threats::{ThreatFetcher, ThreatSnapshotData};

fn base_overview() -> DefenderOverview {
    DefenderOverview {
        status: DefenderStatus {
            am_service_enabled: true,
            antivirus_enabled: true,
            real_time_protection_enabled: true,
            is_tamper_protected: Some(true),
            tamper_protection_source: Some("Signatures".to_string()),
            behavior_monitor_enabled: true,
            ioav_protection_enabled: true,
            nis_enabled: true,
            antispyware_enabled: Some(true),
            on_access_protection_enabled: Some(true),
            running_mode: Some("Normal".to_string()),
            antivirus_signature_version: "1.469.56.0".to_string(),
            antivirus_signature_last_updated: Some("2026-12-31T10:00:00Z".to_string()),
            antivirus_signature_age: 0,
            am_engine_version: "1.1".to_string(),
            am_product_version: "4.18".to_string(),
            am_service_version: "4.18".to_string(),
            defender_signatures_out_of_date: false,
            full_scan_required: false,
            reboot_required: false,
            quick_scan_age: Some(1),
            full_scan_age: Some(0),
            quick_scan_start_time: None,
            quick_scan_end_time: Some("2026-12-31T09:00:00Z".to_string()),
            full_scan_start_time: None,
            full_scan_end_time: Some("2026-12-30T19:00:00Z".to_string()),
            quick_scan_overdue: Some(false),
            full_scan_overdue: Some(false),
            captured_at_unix_ms: 1000,
        },
        preferences: Some(DefenderPreferences {
            maps_reporting: None,
            submit_samples_consent: None,
            cloud_block_level: None,
            pua_protection: None,
            enable_network_protection: None,
        }),
        from_cache: false,
    }
}

fn threat_row(id: i64, name: &str, severity_id: i64, active: bool) -> ThreatRecord {
    ThreatRecord {
        threat_id: id,
        threat_name: name.to_string(),
        severity: ThreatSeverity::from_id(severity_id),
        severity_id,
        category_id: 9,
        is_active: active,
        did_threat_execute: false,
        rollup_status: 0,
        type_id: 1,
        resources: vec![format!("C:\\bad\\{id}.exe")],
        detection_count: 0,
    }
}

fn detection_row(id: String, threat_id: i64, success: bool) -> ThreatDetectionRecord {
    ThreatDetectionRecord {
        detection_id: id,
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
        am_product_version: Some("4.18".to_string()),
        process_name: None,
        domain_user: None,
        resources: vec![],
    }
}

struct NoopFetcher;

impl ThreatFetcher for NoopFetcher {
    fn fetch(&self, _: &AtomicBool) -> Result<ThreatSnapshotData, CoreError> {
        Err(CoreError::invalid_request("unused"))
    }
}

fn unique_dir() -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "aegis-emergency-test-{}-{nanos}",
        std::process::id()
    ))
}

struct Harness {
    service: Arc<EmergencyService>,
    shutdown: Arc<AtomicBool>,
    dir: PathBuf,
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
    overview: Result<DefenderOverview, CoreError>,
    snapshot: Option<(Vec<ThreatRecord>, Vec<ThreatDetectionRecord>)>,
) -> Harness {
    let dir = unique_dir();
    let store = Arc::new(ScanHistoryStore::open_in_dir(&dir).unwrap());
    if let Some((threats, detections)) = &snapshot {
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
    let overview_shared = Arc::new(MutexWrapper(std::sync::Mutex::new(overview)));
    let provider: OverviewProvider = Arc::new(move |_force| {
        let guard = overview_shared.0.lock().unwrap();
        match &*guard {
            Ok(o) => Ok(o.clone()),
            Err(e) => Err(e.clone()),
        }
    });
    let service = EmergencyService::new(
        Some(Arc::clone(&store)),
        Arc::clone(&threats),
        provider,
        Arc::clone(&shutdown),
        Arc::new(|| 7000),
    );
    Harness {
        service,
        shutdown,
        dir,
        threats,
    }
}

struct MutexWrapper(std::sync::Mutex<Result<DefenderOverview, CoreError>>);

#[test]
fn normal_health_produces_normal_level_and_no_cleanup_steps() {
    let h = harness(
        Ok(base_overview()),
        Some((
            vec![threat_row(1, "Old", 1, false)],
            vec![detection_row("{D1}".to_string(), 1, true)],
        )),
    );
    let status = h.service.get_status();
    assert_eq!(status.generated_at_unix_ms, 7000);
    assert_eq!(status.level, IncidentLevel::Normal);
    assert_eq!(status.title, "No active incident detected");
    assert!(status.overview_available);
    assert!(status.threats_snapshot_loaded);
    assert!(status.signals.iter().all(|s| s.status == "ok"));
    assert_eq!(status.steps.len(), 1);
    assert_eq!(status.steps[0].action_kind, "none");
    assert!(!status.high_volume);
    assert!(status.high_volume_note.is_none());
    assert_eq!(status.unresolved_threats_total, 0);
}

#[test]
fn active_threats_produce_critical_level_and_windows_security_guidance() {
    let h = harness(
        Ok(base_overview()),
        Some((
            vec![threat_row(10, "ActiveThreat", 3, true)],
            vec![detection_row("{A}".to_string(), 10, false)],
        )),
    );
    let status = h.service.get_status();
    assert_eq!(status.level, IncidentLevel::Critical);
    assert_eq!(status.active_threats, 1);
    assert_eq!(status.unresolved_threats_total, 1);
    assert_eq!(status.unresolved_threats[0].threat_id, 10);
    let active_signal = status
        .signals
        .iter()
        .find(|s| s.id == "active_threats")
        .unwrap();
    assert_eq!(active_signal.status, "critical");
    let first_step = &status.steps[0];
    assert_eq!(first_step.order, 1);
    assert_eq!(first_step.action_kind, "open_windows_security");
    assert!(first_step.title.contains("active threats"));
}

#[test]
fn missing_overview_and_unloaded_threats_produce_watch_level_with_guidance() {
    let h = harness(
        Err(CoreError::defender_unavailable("simulated outage")),
        None,
    );
    let status = h.service.get_status();
    assert_eq!(status.level, IncidentLevel::Watch);
    assert!(!status.overview_available);
    assert!(status
        .overview_error
        .as_deref()
        .unwrap()
        .contains("simulated"));
    assert!(!status.threats_snapshot_loaded);
    let kinds: Vec<&str> = status
        .steps
        .iter()
        .map(|s| s.action_kind.as_str())
        .collect();
    assert!(kinds.contains(&"open_windows_security"));
    assert!(kinds.contains(&"load_threat_data"));
    assert!(!kinds.contains(&"none"));
    let protection = status
        .signals
        .iter()
        .find(|s| s.id == "protection")
        .unwrap();
    assert_eq!(protection.status, "unknown");
}

#[test]
fn warnings_without_critical_produce_elevated_level() {
    let mut overview = base_overview();
    overview.status.antivirus_signature_age = 4;
    overview.status.quick_scan_age = Some(12);
    overview.status.quick_scan_overdue = Some(true);
    let h = harness(
        Ok(overview),
        Some((
            vec![threat_row(11, "Failed", 2, false)],
            vec![detection_row("{F}".to_string(), 11, false)],
        )),
    );
    let status = h.service.get_status();
    assert_eq!(status.level, IncidentLevel::Elevated);
    let sig = status
        .signals
        .iter()
        .find(|s| s.id == "signatures")
        .unwrap();
    assert_eq!(sig.status, "warning");
    let kinds: Vec<&str> = status
        .steps
        .iter()
        .map(|s| s.action_kind.as_str())
        .collect();
    assert!(kinds.contains(&"open_threat_center"));
    assert!(kinds.contains(&"update_signatures"));
    assert!(kinds.contains(&"scan_page"));
    assert!(!kinds.contains(&"none"));
    for (index, step) in status.steps.iter().enumerate() {
        assert_eq!(step.order, index as i64 + 1);
    }
}

#[test]
fn disabled_real_time_protection_is_critical_with_restore_protection_first() {
    let mut overview = base_overview();
    overview.status.real_time_protection_enabled = false;
    let h = harness(Ok(overview), None);
    let status = h.service.get_status();
    assert_eq!(status.level, IncidentLevel::Critical);
    assert_eq!(status.steps[0].action_kind, "open_windows_security");
    assert!(status.steps[0].title.contains("restore protection"));
    let protection = status
        .signals
        .iter()
        .find(|s| s.id == "protection")
        .unwrap();
    assert_eq!(protection.status, "critical");
    assert_eq!(
        ErrorCode::DefenderUnavailable,
        CoreError::defender_unavailable("x").code
    );
}

#[test]
fn high_volume_history_is_flagged_without_loading_everything_in_ui() {
    let detections: Vec<ThreatDetectionRecord> = (0..501)
        .map(|i| detection_row(format!("{{D{i}}}"), 1, true))
        .collect();
    let h = harness(
        Ok(base_overview()),
        Some((vec![threat_row(1, "Old", 1, false)], detections)),
    );
    let status = h.service.get_status();
    assert_eq!(status.level, IncidentLevel::Normal);
    assert!(status.high_volume);
    assert!(status
        .high_volume_note
        .as_deref()
        .unwrap()
        .contains("501 detections"));
    assert_eq!(status.detections_total, 501);
    assert!(status.unresolved_threats.len() <= 50);
}
