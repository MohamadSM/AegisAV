use super::*;
use std::collections::VecDeque;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::AtomicU64;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::defender::provider::{DefenderOverview, DefenderPreferences, DefenderStatus};
use crate::error::ErrorCode;
use crate::scan::elevation::{ElevatedLauncher, HelperAction, LauncherCallback, LauncherEvent};
use crate::threats::types::{
    ThreatDetectionRecord, ThreatRecord, ThreatRefreshState, ThreatSeverity,
};
use crate::threats::{ThreatFetcher, ThreatService, ThreatSnapshotData};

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
            maps_reporting: Some(2),
            submit_samples_consent: Some(2),
            cloud_block_level: Some(0),
            pua_protection: Some(1),
            enable_network_protection: Some(0),
        }),
        from_cache: false,
    }
}

struct FakeOverview {
    queue: Mutex<VecDeque<Result<DefenderOverview, CoreError>>>,
    calls: Mutex<Vec<bool>>,
    fallback: Mutex<Option<DefenderOverview>>,
}

impl FakeOverview {
    fn new(results: Vec<Result<DefenderOverview, CoreError>>) -> Arc<Self> {
        let fallback = results.iter().rev().find_map(|r| r.as_ref().ok().cloned());
        Arc::new(Self {
            queue: Mutex::new(results.into()),
            calls: Mutex::new(Vec::new()),
            fallback: Mutex::new(fallback),
        })
    }

    fn provider(self: &Arc<Self>) -> OverviewProvider {
        let inner = Arc::clone(self);
        Arc::new(move |force| {
            inner.calls.lock().unwrap().push(force);
            let mut queue = inner.queue.lock().unwrap();
            if let Some(result) = queue.pop_front() {
                return result;
            }
            match inner.fallback.lock().unwrap().clone() {
                Some(overview) => Ok(overview),
                None => Err(CoreError::defender_unavailable("no overview fixture")),
            }
        })
    }

    fn calls(&self) -> Vec<bool> {
        self.calls.lock().unwrap().clone()
    }
}

struct FakeLauncher {
    launches: Mutex<Vec<(HelperAction, LauncherCallback)>>,
    returned: Mutex<Vec<HelperAction>>,
}

impl FakeLauncher {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            launches: Mutex::new(Vec::new()),
            returned: Mutex::new(Vec::new()),
        })
    }

    /// Waits for and returns the next launch callback for `action` that has not been handed out yet.
    fn wait_callback(&self, action: HelperAction) -> LauncherCallback {
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            {
                let mut returned = self.returned.lock().unwrap();
                let already = returned.iter().filter(|a| **a == action).count();
                let launches = self.launches.lock().unwrap();
                let matching: Vec<&LauncherCallback> = launches
                    .iter()
                    .filter(|(recorded, _)| *recorded == action)
                    .map(|(_, callback)| callback)
                    .collect();
                if matching.len() > already {
                    let callback = Arc::clone(matching[already]);
                    returned.push(action);
                    return callback;
                }
            }
            assert!(
                Instant::now() < deadline,
                "launcher was never called for {action:?}"
            );
            thread::sleep(Duration::from_millis(5));
        }
    }
}

impl ElevatedLauncher for FakeLauncher {
    fn launch(&self, action: HelperAction, callback: LauncherCallback) {
        self.launches.lock().unwrap().push((action, callback));
    }
}

struct NoopFetcher;

impl ThreatFetcher for NoopFetcher {
    fn fetch(&self, _shutdown: &AtomicBool) -> Result<ThreatSnapshotData, CoreError> {
        Err(CoreError::invalid_request("not used in smart tests"))
    }
}

fn unique_dir() -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("aegis-smart-test-{}-{nanos}", std::process::id()))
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

fn detection_row(id: &str, threat_id: i64, success: bool) -> ThreatDetectionRecord {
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
        am_product_version: Some("4.18".to_string()),
        process_name: None,
        domain_user: None,
        resources: vec![],
    }
}

struct Harness {
    service: Arc<SmartService>,
    launcher: Arc<FakeLauncher>,
    overview: Arc<FakeOverview>,
    store: Arc<ScanHistoryStore>,
    statuses: Arc<Mutex<Vec<SignatureUpdateStatus>>>,
    shutdown: Arc<AtomicBool>,
    dir: PathBuf,
    threats: Arc<ThreatService>,
}

impl Harness {
    fn new(
        overview_results: Vec<Result<DefenderOverview, CoreError>>,
        snapshot: Option<(Vec<ThreatRecord>, Vec<ThreatDetectionRecord>)>,
    ) -> Self {
        let dir = unique_dir();
        let store = Arc::new(ScanHistoryStore::open_in_dir(&dir).expect("store"));
        if let Some((threats, detections)) = &snapshot {
            store
                .replace_threat_snapshot(threats, detections, 5000, 100)
                .expect("snapshot");
        }
        let shutdown = Arc::new(AtomicBool::new(false));
        let threats = ThreatService::new(
            Some(Arc::clone(&store)),
            Arc::new(NoopFetcher),
            Arc::clone(&shutdown),
            Arc::new(|_| {}),
            Arc::new(|| 5000),
        );
        let launcher = FakeLauncher::new();
        let overview = FakeOverview::new(overview_results);
        let statuses = Arc::new(Mutex::new(Vec::new()));
        let statuses_c = Arc::clone(&statuses);
        let clock = Arc::new(AtomicU64::new(1000));
        let clock_action = Arc::clone(&clock);
        let clock_c = Arc::clone(&clock);
        let action_log = ActionLog::new(
            Some(Arc::clone(&store)),
            Arc::new(move || clock_action.load(Ordering::SeqCst)),
        );
        let service = SmartService::new(SmartServiceConfig {
            store: Some(Arc::clone(&store)),
            threats: Arc::clone(&threats),
            launcher: Arc::clone(&launcher) as Arc<dyn ElevatedLauncher>,
            action_log,
            overview_provider: overview.provider(),
            shutdown: Arc::clone(&shutdown),
            clock: Arc::new(move || clock_c.load(Ordering::SeqCst)),
            on_update_status: Arc::new(move |status| statuses_c.lock().unwrap().push(status)),
        });
        Self {
            service,
            launcher,
            overview,
            store,
            statuses,
            shutdown,
            dir,
            threats,
        }
    }

    fn wait_idle(&self) -> SignatureUpdateStatus {
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let status = self.service.get_update_status();
            if status.phase == SignatureUpdatePhase::Idle {
                return status;
            }
            assert!(
                Instant::now() < deadline,
                "update did not settle: {status:?}"
            );
            thread::sleep(Duration::from_millis(5));
        }
    }

    fn actions(&self) -> Vec<crate::actions::types::ActionRecord> {
        self.store.list_actions(20, 0, None).unwrap().0
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        self.threats.shutdown();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn healthy_signals_produce_full_score_and_no_action_recommendation() {
    let h = Harness::new(
        vec![Ok(base_overview())],
        Some((
            vec![threat_row(1, "OldThreat", 1, false)],
            vec![detection_row("{D1}", 1, true)],
        )),
    );
    let health = h.service.get_health();
    assert!(health.overview_available);
    assert!(health.threats_snapshot_loaded);
    assert_eq!(health.score, 100);
    assert_eq!(health.band, "healthy");
    assert_eq!(health.factors.len(), 7);
    assert!(health
        .factors
        .iter()
        .all(|f| f.status == HealthFactorStatus::Pass));
    assert_eq!(health.recommendations.len(), 1);
    assert_eq!(health.recommendations[0].kind, "none");
    assert_eq!(health.unresolved_threats_total, 0);
    assert!(health.unresolved_threats.is_empty());
    assert_eq!(h.overview.calls(), vec![false]);
    let _ = ThreatRefreshState::Idle;
}

#[test]
fn risky_signals_lower_score_and_emit_prioritized_recommendations() {
    let mut overview = base_overview();
    overview.status.real_time_protection_enabled = false;
    overview.status.antivirus_signature_version = "1.400.0.0".to_string();
    overview.status.antivirus_signature_age = 9;
    overview.status.defender_signatures_out_of_date = true;
    overview.status.is_tamper_protected = Some(false);
    overview.status.running_mode = Some("Limited".to_string());
    overview.status.quick_scan_age = Some(12);
    overview.status.quick_scan_overdue = Some(true);
    overview.status.full_scan_age = Some(60);
    overview.status.full_scan_overdue = Some(true);
    overview.status.full_scan_required = true;

    let h = Harness::new(
        vec![Ok(overview)],
        Some((
            vec![
                threat_row(10, "ActiveThreat", 3, true),
                threat_row(11, "FailedThreat", 2, false),
            ],
            vec![
                detection_row("{A}", 10, false),
                detection_row("{B}", 11, false),
                detection_row("{C}", 11, true),
            ],
        )),
    );
    let health = h.service.get_health();
    assert!(health.overview_available);
    assert_eq!(health.band, "at_risk");
    assert!(health.score < 60, "score was {}", health.score);
    let factor = |id: &str| health.factors.iter().find(|f| f.id == id).unwrap();
    assert_eq!(
        factor("realtime_protection").status,
        HealthFactorStatus::Fail
    );
    assert_eq!(factor("signatures").status, HealthFactorStatus::Fail);
    assert_eq!(factor("active_threats").status, HealthFactorStatus::Fail);
    assert_eq!(factor("tamper").status, HealthFactorStatus::Fail);
    assert_eq!(factor("running_mode").status, HealthFactorStatus::Warn);
    assert_eq!(factor("quick_scan").status, HealthFactorStatus::Fail);
    assert_eq!(factor("full_scan").status, HealthFactorStatus::Warn);
    assert_eq!(health.unresolved_threats_total, 2);
    assert_eq!(health.unresolved_threats[0].threat_id, 10);
    assert!(health.unresolved_threats[0].is_active);
    assert_eq!(health.unresolved_threats[0].failed_detections, 1);
    assert_eq!(health.unresolved_threats[1].threat_id, 11);
    assert_eq!(health.unresolved_threats[1].failed_detections, 1);

    let kinds: Vec<&str> = health
        .recommendations
        .iter()
        .map(|r| r.kind.as_str())
        .collect();
    assert_eq!(kinds[0], "open_windows_security");
    assert!(kinds.contains(&"update_signatures"));
    assert!(kinds.contains(&"start_quick_scan"));
    assert!(kinds.contains(&"start_full_scan"));
    assert!(!kinds.contains(&"none"));
    // The update recommendation is placed before scan recommendations.
    let update_pos = kinds
        .iter()
        .position(|k| *k == "update_signatures")
        .unwrap();
    let quick_pos = kinds.iter().position(|k| *k == "start_quick_scan").unwrap();
    assert!(update_pos < quick_pos);
}

#[test]
fn missing_overview_and_unloaded_threats_are_reported_as_unknown_not_healthy() {
    let h = Harness::new(
        vec![Err(CoreError::defender_unavailable(
            "simulated status failure",
        ))],
        None,
    );
    let health = h.service.get_health();
    assert!(!health.overview_available);
    assert!(health
        .overview_error
        .as_deref()
        .unwrap()
        .contains("simulated"));
    assert!(!health.threats_snapshot_loaded);
    assert_eq!(health.score, 0);
    assert_eq!(health.band, "at_risk");
    assert!(health
        .factors
        .iter()
        .all(|f| f.status == HealthFactorStatus::Unknown));
    let kinds: Vec<&str> = health
        .recommendations
        .iter()
        .map(|r| r.kind.as_str())
        .collect();
    assert!(kinds.contains(&"open_windows_security"));
    assert!(kinds.contains(&"load_threat_data"));
    assert!(!kinds.contains(&"none"));
}

#[test]
fn unloaded_threats_reduce_score_and_request_loading() {
    let h = Harness::new(vec![Ok(base_overview())], None);
    let health = h.service.get_health();
    assert!(health.overview_available);
    assert!(!health.threats_snapshot_loaded);
    assert_eq!(health.score, 80);
    assert_eq!(health.band, "attention");
    let active = health
        .factors
        .iter()
        .find(|f| f.id == "active_threats")
        .unwrap();
    assert_eq!(active.status, HealthFactorStatus::Unknown);
    assert!(health
        .recommendations
        .iter()
        .any(|r| r.kind == "load_threat_data"));
}

#[test]
fn update_success_verifies_changed_signatures_and_records_action() {
    let mut before = base_overview();
    before.status.antivirus_signature_version = "1.0".to_string();
    before.status.antivirus_signature_last_updated = Some("t1".to_string());
    before.status.antivirus_signature_age = 3;
    let mut after = base_overview();
    after.status.antivirus_signature_version = "2.0".to_string();
    after.status.antivirus_signature_last_updated = Some("t2".to_string());
    after.status.antivirus_signature_age = 0;
    let h = Harness::new(vec![Ok(before), Ok(after)], None);

    let started = h.service.request_update().expect("accepted");
    assert_eq!(started.phase, SignatureUpdatePhase::RequestingApproval);
    assert!(started.started_at_unix_ms.is_some());

    let callback = h.launcher.wait_callback(HelperAction::UpdateSignatures);
    callback(
        HelperAction::UpdateSignatures,
        LauncherEvent::LaunchAccepted,
    );
    assert_eq!(
        h.service.get_update_status().phase,
        SignatureUpdatePhase::Updating
    );
    callback(
        HelperAction::UpdateSignatures,
        LauncherEvent::HelperExited(0),
    );
    let final_status = h.wait_idle();

    assert_eq!(final_status.phase, SignatureUpdatePhase::Idle);
    assert_eq!(final_status.verified, Some(true));
    assert_eq!(
        final_status.before.as_ref().unwrap().version.as_deref(),
        Some("1.0")
    );
    assert_eq!(
        final_status.after.as_ref().unwrap().version.as_deref(),
        Some("2.0")
    );
    assert!(
        final_status.message.contains("updated and verified"),
        "{}",
        final_status.message
    );
    assert!(final_status.message.contains("1.0"));
    assert!(final_status.message.contains("2.0"));
    assert!(final_status.last_error.is_none());
    assert!(final_status.finished_at_unix_ms.is_some());
    assert_eq!(h.overview.calls(), vec![false, true]);

    let actions = h.actions();
    assert_eq!(actions.len(), 1);
    let action = &actions[0];
    assert_eq!(action.action_type, "update.signatures");
    assert_eq!(action.target.as_deref(), Some("signatures"));
    assert_eq!(
        action.status,
        crate::actions::types::ActionStatus::Succeeded
    );
    assert!(!action.reversible);
    assert!(action.outcome.as_deref().unwrap().contains("verified"));
    assert!(action.completed_at_unix_ms.is_some());
    let emitted = h.statuses.lock().unwrap().clone();
    assert!(emitted
        .iter()
        .any(|s| s.phase == SignatureUpdatePhase::Verifying));
}

#[test]
fn update_uac_cancelled_records_declined_action() {
    let h = Harness::new(vec![Ok(base_overview())], None);
    h.service.request_update().unwrap();
    let callback = h.launcher.wait_callback(HelperAction::UpdateSignatures);
    callback(
        HelperAction::UpdateSignatures,
        LauncherEvent::LaunchCancelled,
    );
    let status = h.service.get_update_status();
    assert_eq!(status.phase, SignatureUpdatePhase::Idle);
    assert!(status.message.contains("cancelled"), "{}", status.message);
    assert_eq!(status.verified, None);
    assert!(status.last_error.is_none());
    let actions = h.actions();
    assert_eq!(actions.len(), 1);
    assert_eq!(
        actions[0].status,
        crate::actions::types::ActionStatus::Declined
    );
    assert_eq!(
        actions[0].error_code.as_deref(),
        Some("elevation_cancelled")
    );
    assert_eq!(h.overview.calls(), vec![false]);
}

#[test]
fn update_launch_failed_and_helper_failure_record_failed_actions() {
    let h = Harness::new(vec![Ok(base_overview())], None);
    h.service.request_update().unwrap();
    let callback = h.launcher.wait_callback(HelperAction::UpdateSignatures);
    callback(
        HelperAction::UpdateSignatures,
        LauncherEvent::LaunchFailed("Access is denied.".to_string()),
    );
    let status = h.service.get_update_status();
    assert_eq!(status.phase, SignatureUpdatePhase::Idle);
    assert!(status.message.contains("failed"));
    assert!(status
        .last_error
        .as_deref()
        .unwrap()
        .contains("Access is denied"));
    let actions = h.actions();
    assert_eq!(
        actions[0].status,
        crate::actions::types::ActionStatus::Failed
    );
    assert_eq!(actions[0].error_code.as_deref(), Some("elevation_failed"));

    h.service.request_update().expect("second attempt accepted");
    let callback = h.launcher.wait_callback(HelperAction::UpdateSignatures);
    callback(
        HelperAction::UpdateSignatures,
        LauncherEvent::LaunchAccepted,
    );
    callback(
        HelperAction::UpdateSignatures,
        LauncherEvent::HelperExited(10),
    );
    let status = h.service.get_update_status();
    assert_eq!(status.phase, SignatureUpdatePhase::Idle);
    assert!(status
        .last_error
        .as_deref()
        .unwrap()
        .contains("access denied"));
    assert!(status.message.contains("failed"));
    assert_eq!(status.verified, None);
    assert_eq!(
        h.overview.calls(),
        vec![false, false],
        "no verification after helper failure"
    );
    let actions = h.actions();
    assert_eq!(actions.len(), 2);
    assert_eq!(
        actions[0].status,
        crate::actions::types::ActionStatus::Failed
    );
    assert_eq!(actions[0].error_code.as_deref(), Some("helper_exit_10"));
}

#[test]
fn update_unchanged_signatures_reports_honest_unverified_change() {
    let h = Harness::new(vec![Ok(base_overview()), Ok(base_overview())], None);
    h.service.request_update().unwrap();
    let callback = h.launcher.wait_callback(HelperAction::UpdateSignatures);
    callback(
        HelperAction::UpdateSignatures,
        LauncherEvent::LaunchAccepted,
    );
    callback(
        HelperAction::UpdateSignatures,
        LauncherEvent::HelperExited(0),
    );
    let status = h.wait_idle();
    assert_eq!(status.verified, Some(false));
    assert!(
        status.message.contains("still reports"),
        "{}",
        status.message
    );
    assert!(status.message.contains("already have been current"));
    assert!(status.last_error.is_none());
    assert_eq!(
        h.actions()[0].status,
        crate::actions::types::ActionStatus::Succeeded
    );
}

#[test]
fn update_verification_failure_is_reported_honestly() {
    let h = Harness::new(
        vec![
            Ok(base_overview()),
            Err(CoreError::defender_unavailable("verification query failed")),
        ],
        None,
    );
    h.service.request_update().unwrap();
    let callback = h.launcher.wait_callback(HelperAction::UpdateSignatures);
    callback(
        HelperAction::UpdateSignatures,
        LauncherEvent::LaunchAccepted,
    );
    callback(
        HelperAction::UpdateSignatures,
        LauncherEvent::HelperExited(0),
    );
    let status = h.wait_idle();
    assert_eq!(status.verified, None);
    assert!(status.after.is_none());
    assert!(status.message.contains("verification with Defender failed"));
    assert!(status
        .last_error
        .as_deref()
        .unwrap()
        .contains("verification query failed"));
    assert_eq!(
        h.actions()[0].status,
        crate::actions::types::ActionStatus::Succeeded
    );
}

#[test]
fn update_without_before_state_is_not_claimed_verified() {
    let h = Harness::new(
        vec![
            Err(CoreError::defender_unavailable("before query failed")),
            Ok(base_overview()),
        ],
        None,
    );
    h.service.request_update().unwrap();
    let callback = h.launcher.wait_callback(HelperAction::UpdateSignatures);
    callback(
        HelperAction::UpdateSignatures,
        LauncherEvent::LaunchAccepted,
    );
    callback(
        HelperAction::UpdateSignatures,
        LauncherEvent::HelperExited(0),
    );
    let status = h.wait_idle();
    assert_eq!(status.verified, None);
    assert!(status.message.contains("no before-state"));
    assert!(status.after.is_some());
}

#[test]
fn concurrent_update_requests_return_busy_and_reset_after_cancel() {
    let h = Harness::new(vec![Ok(base_overview())], None);
    h.service.request_update().unwrap();
    let err = h.service.request_update().unwrap_err();
    assert_eq!(err.code, ErrorCode::Busy);
    let callback = h.launcher.wait_callback(HelperAction::UpdateSignatures);
    callback(
        HelperAction::UpdateSignatures,
        LauncherEvent::LaunchCancelled,
    );
    assert_eq!(
        h.service.get_update_status().phase,
        SignatureUpdatePhase::Idle
    );
    assert!(h.service.request_update().is_ok());
    let callback = h.launcher.wait_callback(HelperAction::UpdateSignatures);
    callback(
        HelperAction::UpdateSignatures,
        LauncherEvent::LaunchCancelled,
    );
    assert_eq!(h.actions().len(), 2);
}
