use super::*;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize};
use std::sync::mpsc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use crate::error::{CoreError, ErrorCode};
use crate::storage::ScanHistoryStore;

struct FakeFetcher {
    result: Mutex<Result<ThreatSnapshotData, CoreError>>,
    calls: AtomicUsize,
    delay_ms: u64,
}

impl FakeFetcher {
    fn ok(data: ThreatSnapshotData) -> Arc<Self> {
        Arc::new(Self {
            result: Mutex::new(Ok(data)),
            calls: AtomicUsize::new(0),
            delay_ms: 0,
        })
    }

    fn slow(data: ThreatSnapshotData, delay_ms: u64) -> Arc<Self> {
        Arc::new(Self {
            result: Mutex::new(Ok(data)),
            calls: AtomicUsize::new(0),
            delay_ms,
        })
    }

    fn set_error(&self, code: ErrorCode, message: &str) {
        *self.result.lock().unwrap() = Err(CoreError::new(code, message, true));
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl ThreatFetcher for FakeFetcher {
    fn fetch(&self, shutdown: &AtomicBool) -> Result<ThreatSnapshotData, CoreError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.delay_ms > 0 {
            let deadline = Instant::now() + Duration::from_millis(self.delay_ms);
            while Instant::now() < deadline {
                if shutdown.load(Ordering::SeqCst) {
                    return Err(CoreError::shutting_down());
                }
                thread::sleep(Duration::from_millis(5));
            }
        }
        self.result.lock().unwrap().clone()
    }
}

struct BlockingFetcher {
    release: Mutex<mpsc::Receiver<()>>,
    entered: Mutex<mpsc::Sender<()>>,
}

impl ThreatFetcher for BlockingFetcher {
    fn fetch(&self, _shutdown: &AtomicBool) -> Result<ThreatSnapshotData, CoreError> {
        let _ = self.entered.lock().unwrap().send(());
        let _ = self.release.lock().unwrap().recv();
        Ok(sample_data())
    }
}

fn unique_dir() -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("aegis-threats-test-{}-{nanos}", std::process::id()))
}

fn open_store(dir: &Path) -> Arc<ScanHistoryStore> {
    Arc::new(ScanHistoryStore::open_in_dir(dir).expect("store"))
}

struct ServiceHarness {
    service: Arc<ThreatService>,
    statuses: Arc<Mutex<Vec<ThreatsStatus>>>,
    shutdown: Arc<AtomicBool>,
    dir: Option<PathBuf>,
}

impl ServiceHarness {
    fn new(
        store: Option<Arc<ScanHistoryStore>>,
        fetcher: Arc<dyn ThreatFetcher>,
        dir: Option<PathBuf>,
    ) -> Self {
        let statuses = Arc::new(Mutex::new(Vec::new()));
        let shutdown = Arc::new(AtomicBool::new(false));
        let statuses_c = Arc::clone(&statuses);
        let clock = Arc::new(AtomicU64::new(2_000_000));
        let clock_c = Arc::clone(&clock);
        let service = ThreatService::new(
            store,
            fetcher,
            Arc::clone(&shutdown),
            Arc::new(move |status| statuses_c.lock().unwrap().push(status)),
            Arc::new(move || clock_c.load(Ordering::SeqCst)),
        );
        Self {
            service,
            statuses,
            shutdown,
            dir,
        }
    }

    fn wait_idle(&self) -> ThreatOverview {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let overview = self.service.overview();
            if overview.refresh_state != ThreatRefreshState::Running {
                return overview;
            }
            assert!(Instant::now() < deadline, "refresh did not finish in time");
            thread::sleep(Duration::from_millis(5));
        }
    }
}

impl Drop for ServiceHarness {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        self.service.shutdown();
        if let Some(dir) = &self.dir {
            let _ = fs::remove_dir_all(dir);
        }
    }
}

fn sample_data() -> ThreatSnapshotData {
    let threat = |id: i64,
                  name: &str,
                  severity_id: i64,
                  active: bool,
                  executed: bool,
                  resources: &[&str]| ThreatRecord {
        threat_id: id,
        threat_name: name.to_string(),
        severity: ThreatSeverity::from_id(severity_id),
        severity_id,
        category_id: 9,
        is_active: active,
        did_threat_execute: executed,
        rollup_status: 0,
        type_id: 1,
        resources: resources.iter().map(|s| s.to_string()).collect(),
        detection_count: 0,
    };
    let detection = |id: &str, threat_id: i64, time: Option<i64>, success: bool, action: i64| {
        ThreatDetectionRecord {
            detection_id: id.to_string(),
            threat_id,
            threat_name: None,
            initial_detection_unix_ms: time,
            last_status_change_unix_ms: time.map(|t| t + 10),
            remediation_unix_ms: None,
            threat_status_id: if success { 3 } else { 1 },
            cleaning_action_id: action,
            action_success: success,
            detection_source_type_id: 2,
            current_execution_status_id: 0,
            additional_actions_bitmask: 0,
            threat_status_error_code: 0,
            am_product_version: Some("4.18.26110.10".to_string()),
            process_name: None,
            domain_user: None,
            resources: vec!["C:\\bad\\file.exe".to_string()],
        }
    };
    ThreatSnapshotData {
        threats: vec![
            threat(
                101,
                "Trojan:Win32/Alpha",
                3,
                true,
                true,
                &["C:\\bad\\a.exe"],
            ),
            threat(102, "PUA:Win32/Beta", 4, false, false, &[]),
            threat(103, "Adware:Win32/Gamma", 1, false, false, &[]),
            threat(
                104,
                "Worm:Win32/Delta",
                2,
                true,
                false,
                &["C:\\bad\\d.exe", "C:\\bad\\e.exe"],
            ),
        ],
        detections: vec![
            detection("{D1}", 101, Some(3000), false, 2),
            detection("{D2}", 101, Some(1000), true, 2),
            detection("{D3}", 102, Some(2000), true, 2),
            detection("{D4}", 102, None, true, 9),
        ],
    }
}

#[test]
fn snapshot_script_is_fixed_read_only_and_targets_the_expected_classes() {
    assert!(THREATS_SNAPSHOT_SCRIPT.contains("Get-CimInstance"));
    assert!(THREATS_SNAPSHOT_SCRIPT.contains("MSFT_MpThreat"));
    assert!(THREATS_SNAPSHOT_SCRIPT.contains("MSFT_MpThreatDetection"));
    assert!(THREATS_SNAPSHOT_SCRIPT.contains("root/Microsoft/Windows/Defender"));
    for forbidden in [
        "Set-MpPreference",
        "Add-MpPreference",
        "Remove-MpPreference",
        "Remove-MpThreat",
        "Start-MpScan",
        "Update-MpSignature",
        "MpCmdRun",
        "Remove-Item",
        "Invoke-Expression",
    ] {
        assert!(
            !THREATS_SNAPSHOT_SCRIPT.contains(forbidden),
            "threat script must not contain {forbidden}"
        );
    }
}

#[test]
fn parser_handles_full_partial_and_single_element_payloads() {
    let text = r#"{
      "threats": [
        {"threatId":335323,"threatName":"PUA:Win32/FRProxy","severityId":1,"categoryId":9,"isActive":true,"didThreatExecute":false,"rollupStatus":0,"typeId":1,"resources":["C:\\temp\\a.exe"]},
        {"threatId":42,"threatName":"","severityId":99,"categoryId":0,"isActive":false,"didThreatExecute":false,"rollupStatus":0,"typeId":0,"resources":[]}
      ],
      "detections": [
        {"detectionId":"{A}","threatId":335323,"initialDetectionTimeUnixMs":1798700000000,"lastThreatStatusChangeUnixMs":null,"remediationTimeUnixMs":null,"threatStatusId":3,"cleaningActionId":2,"actionSuccess":true,"detectionSourceTypeId":2,"currentExecutionStatusId":0,"additionalActionsBitmask":0,"threatStatusErrorCode":0,"amProductVersion":"4.18","processName":"","domainUser":"","resources":["C:\\temp\\a.exe"]},
        {"detectionId":"","threatId":1},
        {"threatId":2}
      ]
    }"#;
    let data = parse_snapshot_json(text).expect("parse");
    assert_eq!(data.threats.len(), 2);
    let first = data
        .threats
        .iter()
        .find(|t| t.threat_id == 335323)
        .expect("threat 335323");
    assert_eq!(first.severity, ThreatSeverity::Low);
    assert!(first.is_active);
    assert_eq!(first.resources, vec!["C:\\temp\\a.exe".to_string()]);
    let second = data
        .threats
        .iter()
        .find(|t| t.threat_id == 42)
        .expect("threat 42");
    assert_eq!(second.severity, ThreatSeverity::Unknown);
    assert_eq!(second.threat_name, "");
    assert_eq!(data.detections.len(), 1);
    assert_eq!(data.detections[0].detection_id, "{A}");
    assert_eq!(
        data.detections[0].initial_detection_unix_ms,
        Some(1798700000000)
    );
    assert_eq!(data.detections[0].process_name, None);
    assert_eq!(data.detections[0].domain_user, None);
    assert!(data.detections[0].action_success);
}

#[test]
fn parser_accepts_single_object_wrapper_and_single_resource_string() {
    let text = r#"{"threats":{"threatId":7,"threatName":"X","severityId":3,"categoryId":1,"isActive":false,"didThreatExecute":false,"rollupStatus":0,"typeId":0,"resources":"C:\\one.exe"},"detections":{"detectionId":"{ONE}","threatId":7,"threatStatusId":1,"cleaningActionId":1,"actionSuccess":false,"detectionSourceTypeId":1,"currentExecutionStatusId":0,"additionalActionsBitmask":0,"threatStatusErrorCode":0,"resources":"C:\\one.exe"}}"#;
    let data = parse_snapshot_json(text).expect("parse");
    assert_eq!(data.threats.len(), 1);
    assert_eq!(data.threats[0].resources, vec!["C:\\one.exe".to_string()]);
    assert_eq!(data.detections.len(), 1);
    assert_eq!(
        data.detections[0].resources,
        vec!["C:\\one.exe".to_string()]
    );
}

#[test]
fn parser_flattens_nested_resource_arrays_and_trims_values() {
    let text = r#"{"threats":[{"threatId":1,"threatName":"N","severityId":1,"categoryId":0,"isActive":false,"didThreatExecute":false,"rollupStatus":0,"typeId":0,"resources":[["C:\\a.exe"," C:\\b.exe ", ""]]}],"detections":[{"detectionId":"{X}","threatId":1,"threatStatusId":1,"cleaningActionId":1,"actionSuccess":false,"detectionSourceTypeId":1,"currentExecutionStatusId":0,"additionalActionsBitmask":0,"threatStatusErrorCode":0,"resources":[[["C:\\nested.exe"]]]}]}"#;
    let data = parse_snapshot_json(text).expect("nested resources parse");
    assert_eq!(
        data.threats[0].resources,
        vec!["C:\\a.exe".to_string(), "C:\\b.exe".to_string()]
    );
    assert_eq!(
        data.detections[0].resources,
        vec!["C:\\nested.exe".to_string()]
    );
    assert!(!THREATS_SNAPSHOT_SCRIPT.contains("Get-Resources"));
    assert!(THREATS_SNAPSHOT_SCRIPT.contains("resources = @($t.Resources | Where-Object"));
}

#[test]
fn parser_deduplicates_repeated_threat_and_detection_ids() {
    let text = r#"{"threats":[
        {"threatId":7,"threatName":"First","severityId":1,"categoryId":0,"isActive":false,"didThreatExecute":false,"rollupStatus":0,"typeId":0,"resources":["C:\\a.exe"]},
        {"threatId":7,"threatName":"Second","severityId":3,"categoryId":0,"isActive":true,"didThreatExecute":true,"rollupStatus":0,"typeId":0,"resources":["C:\\b.exe","C:\\a.exe"]}
      ],"detections":[
        {"detectionId":"{DUP}","threatId":7,"threatStatusId":1,"cleaningActionId":1,"actionSuccess":false,"detectionSourceTypeId":1,"currentExecutionStatusId":0,"additionalActionsBitmask":0,"threatStatusErrorCode":0,"resources":["C:\\old.exe"]},
        {"detectionId":"{dup}","threatId":7,"threatStatusId":3,"cleaningActionId":2,"actionSuccess":true,"detectionSourceTypeId":1,"currentExecutionStatusId":0,"additionalActionsBitmask":0,"threatStatusErrorCode":0,"resources":["C:\\new.exe"]}
      ]}"#;
    let data = parse_snapshot_json(text).expect("parse");
    assert_eq!(data.threats.len(), 1);
    let threat = &data.threats[0];
    assert_eq!(threat.threat_name, "Second");
    assert_eq!(threat.severity_id, 3);
    assert!(threat.is_active);
    assert!(threat.resources.contains(&"C:\\a.exe".to_string()));
    assert!(threat.resources.contains(&"C:\\b.exe".to_string()));
    assert_eq!(threat.resources.len(), 2);
    assert_eq!(data.detections.len(), 1);
    assert!(data.detections[0].action_success);
    assert_eq!(
        data.detections[0].resources,
        vec!["C:\\new.exe".to_string()]
    );
}

#[test]
fn parser_rejects_invalid_json_and_empty_snapshots_are_valid() {
    assert!(parse_snapshot_json("{oops").is_err());
    let empty = parse_snapshot_json(r#"{"threats":[],"detections":[]}"#).expect("empty");
    assert!(empty.threats.is_empty());
    assert!(empty.detections.is_empty());
}

#[test]
fn overview_starts_unloaded_and_storage_unavailable_without_store() {
    let harness = ServiceHarness::new(None, FakeFetcher::ok(sample_data()), None);
    let overview = harness.service.overview();
    assert!(!overview.loaded);
    assert_eq!(overview.refresh_state, ThreatRefreshState::Idle);
    assert_eq!(overview.summary.threats_total, 0);
    assert_eq!(
        overview.refresh_timeout_seconds,
        THREATS_QUERY_TIMEOUT.as_secs()
    );

    let err = harness.service.request_refresh().unwrap_err();
    assert_eq!(err.code, ErrorCode::StorageUnavailable);
    let err = harness.service.list_threats(None, None, false).unwrap_err();
    assert_eq!(err.code, ErrorCode::StorageUnavailable);
    let err = harness
        .service
        .list_detections(None, None, None)
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::StorageUnavailable);
}

#[test]
fn refresh_persists_snapshot_summary_and_paginated_lists() {
    let dir = unique_dir();
    let store = open_store(&dir);
    let fetcher = FakeFetcher::ok(sample_data());
    let harness = ServiceHarness::new(Some(Arc::clone(&store)), fetcher.clone(), Some(dir.clone()));

    let started = harness.service.request_refresh().expect("refresh accepted");
    assert_eq!(started.refresh_state, ThreatRefreshState::Running);
    let overview = harness.wait_idle();
    assert!(overview.loaded);
    assert_eq!(overview.refresh_state, ThreatRefreshState::Idle);
    assert!(overview.last_error.is_none());
    assert_eq!(overview.captured_at_unix_ms, Some(2_000_000));
    assert_eq!(overview.refresh_duration_ms, Some(0));
    assert_eq!(
        overview.summary,
        ThreatSummary {
            threats_total: 4,
            active_threats: 2,
            executed_threats: 1,
            detections_total: 4,
            failed_actions: 1,
        }
    );
    assert_eq!(fetcher.calls(), 1);
    let emitted = harness.statuses.lock().unwrap().clone();
    assert_eq!(emitted.len(), 2, "running + finished status events");
    assert_eq!(emitted[0].refresh_state, ThreatRefreshState::Running);
    assert_eq!(emitted[1].refresh_state, ThreatRefreshState::Idle);
    assert!(emitted[1].loaded);

    let page = harness.service.list_threats(None, None, false).unwrap();
    assert!(page.loaded);
    assert_eq!(page.total, 4);
    assert_eq!(page.items.len(), 4);
    assert!(!page.has_more);
    assert_eq!(page.items[0].threat_id, 101);
    assert_eq!(page.items[0].detection_count, 2);
    assert_eq!(page.items[1].threat_id, 104);
    assert_eq!(page.items[2].threat_id, 102);
    assert_eq!(page.items[3].threat_id, 103);
    assert_eq!(page.items[1].resources.len(), 2);

    let active = harness.service.list_threats(Some(10), None, true).unwrap();
    assert_eq!(active.total, 2);
    assert_eq!(active.items.len(), 2);
    assert!(active.items.iter().all(|t| t.is_active));

    let page1 = harness.service.list_threats(Some(2), None, false).unwrap();
    assert!(page1.has_more);
    assert_eq!(page1.items.len(), 2);
    let page2 = harness
        .service
        .list_threats(Some(2), Some(2), false)
        .unwrap();
    assert!(!page2.has_more);
    assert_eq!(page2.items[0].threat_id, 102);
    assert_eq!(page2.items[1].threat_id, 103);

    let detections = harness.service.list_detections(None, None, None).unwrap();
    assert_eq!(detections.total, 4);
    assert_eq!(detections.items[0].detection_id, "{D1}");
    assert_eq!(
        detections.items[0].threat_name.as_deref(),
        Some("Trojan:Win32/Alpha")
    );
    assert_eq!(detections.items[0].initial_detection_unix_ms, Some(3000));
    assert_eq!(detections.items[1].detection_id, "{D3}");
    assert_eq!(detections.items[2].detection_id, "{D2}");
    assert_eq!(detections.items[3].detection_id, "{D4}");
    assert_eq!(detections.items[3].initial_detection_unix_ms, None);
    assert_eq!(detections.items[3].cleaning_action_id, 9);

    let filtered = harness
        .service
        .list_detections(Some(10), None, Some(101))
        .unwrap();
    assert_eq!(filtered.total, 2);
    assert!(filtered.items.iter().all(|d| d.threat_id == 101));
    assert_eq!(filtered.items[0].detection_id, "{D1}");
    assert_eq!(filtered.items[1].detection_id, "{D2}");

    // A fresh service over the same database reports the cached snapshot without re-querying.
    let reopened = ServiceHarness::new(
        Some(Arc::clone(&store)),
        FakeFetcher::ok(sample_data()),
        None,
    );
    let overview = reopened.service.overview();
    assert!(overview.loaded);
    assert_eq!(overview.captured_at_unix_ms, Some(2_000_000));
    assert_eq!(overview.summary.threats_total, 4);
    assert_eq!(
        reopened
            .service
            .list_threats(None, None, false)
            .unwrap()
            .total,
        4
    );
}

#[test]
fn failed_refresh_keeps_previous_snapshot_and_reports_error() {
    let dir = unique_dir();
    let store = open_store(&dir);
    let fetcher = FakeFetcher::ok(sample_data());
    let harness = ServiceHarness::new(Some(Arc::clone(&store)), fetcher.clone(), Some(dir.clone()));

    harness.service.request_refresh().unwrap();
    let first = harness.wait_idle();
    assert!(first.loaded);
    assert_eq!(first.captured_at_unix_ms, Some(2_000_000));

    fetcher.set_error(
        ErrorCode::DefenderUnavailable,
        "Defender threat query failed: simulated",
    );
    harness.service.request_refresh().unwrap();
    let failed = harness.wait_idle();
    assert_eq!(failed.refresh_state, ThreatRefreshState::Failed);
    assert!(failed.loaded, "previous snapshot stays available");
    assert_eq!(failed.captured_at_unix_ms, Some(2_000_000));
    assert_eq!(failed.summary.threats_total, 4);
    assert!(failed.last_error.as_deref().unwrap().contains("simulated"));
    assert_eq!(
        harness
            .service
            .list_threats(None, None, false)
            .unwrap()
            .total,
        4
    );

    // A later successful refresh clears the error.
    *fetcher.result.lock().unwrap() = Ok(sample_data());
    harness.service.request_refresh().unwrap();
    let recovered = harness.wait_idle();
    assert_eq!(recovered.refresh_state, ThreatRefreshState::Idle);
    assert!(recovered.last_error.is_none());
    assert_eq!(fetcher.calls(), 3);
}

#[test]
fn concurrent_refresh_returns_busy() {
    let dir = unique_dir();
    let store = open_store(&dir);
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let fetcher = Arc::new(BlockingFetcher {
        release: Mutex::new(release_rx),
        entered: Mutex::new(entered_tx),
    });
    let harness = ServiceHarness::new(Some(store), fetcher, Some(dir.clone()));

    harness.service.request_refresh().expect("first accepted");
    entered_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("worker entered fetch");
    let err = harness.service.request_refresh().unwrap_err();
    assert_eq!(err.code, ErrorCode::Busy);

    release_tx.send(()).unwrap();
    let overview = harness.wait_idle();
    assert!(overview.loaded);
    assert_eq!(overview.summary.threats_total, 4);
}

#[test]
fn shutdown_cancels_running_refresh_and_joins_worker() {
    let dir = unique_dir();
    let store = open_store(&dir);
    let fetcher = FakeFetcher::slow(sample_data(), 10_000);
    let harness = ServiceHarness::new(Some(store), fetcher, Some(dir.clone()));
    harness.service.request_refresh().unwrap();
    thread::sleep(Duration::from_millis(20));
    harness.shutdown.store(true, Ordering::SeqCst);
    let started = Instant::now();
    harness.service.shutdown();
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "shutdown must not wait for the slow query"
    );
    let status = harness.service.status();
    assert_eq!(status.refresh_state, ThreatRefreshState::Failed);
    assert!(status.last_error.as_deref().unwrap().contains("shutdown"));
}

#[test]
fn list_validation_errors() {
    let dir = unique_dir();
    let store = open_store(&dir);
    let harness = ServiceHarness::new(
        Some(store),
        FakeFetcher::ok(sample_data()),
        Some(dir.clone()),
    );
    for (limit, offset) in [
        (Some(0), None),
        (Some(201), None),
        (None, Some(-1)),
        (None, Some(1_000_001)),
    ] {
        let err = harness
            .service
            .list_threats(limit, offset, false)
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidParams);
        let err = harness
            .service
            .list_detections(limit, offset, None)
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidParams);
    }
    let err = harness
        .service
        .list_detections(None, None, Some(0))
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidParams);
}
