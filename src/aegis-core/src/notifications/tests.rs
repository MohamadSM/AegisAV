use super::*;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::actions::types::{ActionStatus, ACTION_SCAN_CANCEL, ACTION_SCAN_START};
use crate::actions::ActionLog;
use crate::error::ErrorCode;
use crate::scan::types::{RecordStatus, ScanSource, ScanType};
use crate::storage::ScanRecordDraft;
use crate::threats::types::{ThreatDetectionRecord, ThreatRecord, ThreatSeverity};

fn unique_dir() -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("aegis-notify-test-{}-{nanos}", std::process::id()))
}

fn threat(id: i64, name: &str) -> ThreatRecord {
    ThreatRecord {
        threat_id: id,
        threat_name: name.to_string(),
        severity: ThreatSeverity::High,
        severity_id: 3,
        category_id: 9,
        is_active: false,
        did_threat_execute: false,
        rollup_status: 0,
        type_id: 1,
        resources: vec![],
        detection_count: 0,
    }
}

fn detection(
    id: &str,
    threat_id: i64,
    time: i64,
    success: bool,
    resource: String,
) -> ThreatDetectionRecord {
    ThreatDetectionRecord {
        detection_id: id.to_string(),
        threat_id,
        threat_name: None,
        initial_detection_unix_ms: Some(time),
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
        resources: vec![resource],
    }
}

#[test]
fn feed_correlates_sources_sorts_dedupes_and_verifies_current_files() {
    let dir = unique_dir();
    fs::create_dir_all(&dir).unwrap();
    let existing_file = dir.join("still-here.exe");
    fs::write(&existing_file, b"x").unwrap();
    let missing_file = dir.join("gone.exe");
    let store = Arc::new(ScanHistoryStore::open_in_dir(&dir.join("data")).unwrap());

    let detections = vec![
        detection(
            "{D1}",
            1,
            3000,
            false,
            format!("file:_{}", existing_file.to_string_lossy()),
        ),
        detection(
            "{D2}",
            1,
            1000,
            true,
            format!("file:_{}", missing_file.to_string_lossy()),
        ),
    ];
    store
        .replace_threat_snapshot(&[threat(1, "Trojan:Win32/Feed")], &detections, 5000, 100)
        .unwrap();

    let mut scan = ScanRecordDraft::new(
        ScanType::Quick,
        ScanSource::Aegisav,
        RecordStatus::Completed,
    )
    .with_scan_id("{SCAN-1}")
    .with_started_at(1000)
    .with_ended_at(5000);
    scan.initiator = Some("DEVBOX\\MohamadSM".to_string());
    scan.scan_time_seconds = Some(4);
    store.upsert(&scan).unwrap();

    let clock = Arc::new(std::sync::atomic::AtomicU64::new(1900));
    let clock_log = Arc::clone(&clock);
    let log = ActionLog::new(
        Some(Arc::clone(&store)),
        Arc::new(move || clock_log.load(std::sync::atomic::Ordering::SeqCst)),
    );
    let declined_id = log.begin(ACTION_SCAN_CANCEL, Some("quick"), false, None);
    clock.store(2000, std::sync::atomic::Ordering::SeqCst);
    log.finish(
        declined_id,
        ActionStatus::Declined,
        Some("Windows elevation was cancelled."),
        Some("elevation_cancelled"),
    );
    clock.store(4500, std::sync::atomic::Ordering::SeqCst);
    let ok_id = log.begin(ACTION_SCAN_START, Some("quick"), false, None);
    clock.store(4600, std::sync::atomic::Ordering::SeqCst);
    log.finish(
        ok_id,
        ActionStatus::Succeeded,
        Some("Quick scan started."),
        None,
    );

    let feed = build_feed(&store, Some(10), None).expect("feed");
    assert_eq!(feed.total, 5);
    assert!(!feed.has_more);
    assert_eq!(feed.items.len(), 5);
    let ids: Vec<&str> = feed.items.iter().map(|i| i.id.as_str()).collect();
    assert_eq!(ids[0], "scan:{SCAN-1}");
    assert_eq!(ids[1], "action:2");
    assert_eq!(ids[2], "detection:{D1}");
    assert_eq!(ids[3], "action:1");
    assert_eq!(ids[4], "detection:{D2}");

    assert_eq!(feed.items[0].kind, "scan");
    assert_eq!(feed.items[0].title, "Quick scan completed");
    assert_eq!(feed.items[0].severity, "info");
    assert!(feed.items[0].detail.contains("aegisav"));
    assert!(feed.items[0].detail.contains("DEVBOX\\MohamadSM"));

    assert_eq!(feed.items[1].title, "Scan start · quick");
    assert!(feed.items[1].detail.contains("Quick scan started."));
    assert_eq!(feed.items[3].title, "Scan cancel · quick");
    assert!(feed.items[3].detail.contains("elevation_cancelled"));

    let d1 = &feed.items[2];
    assert_eq!(d1.title, "Defender detection: Trojan:Win32/Feed");
    assert_eq!(d1.severity, "warning");
    assert_eq!(d1.file_verification.as_deref(), Some("present"));
    assert!(d1
        .verification_detail
        .as_deref()
        .unwrap()
        .contains("still present"));
    assert_eq!(d1.threat_id, Some(1));

    let d2 = &feed.items[4];
    assert_eq!(d2.severity, "info");
    assert_eq!(d2.file_verification.as_deref(), Some("missing"));
    assert!(d2
        .verification_detail
        .as_deref()
        .unwrap()
        .contains("no longer present"));

    assert!(feed
        .notes
        .iter()
        .any(|n| n.contains("no desktop notification")));

    // Paging slices the sorted feed and reports has_more honestly.
    let page = build_feed(&store, Some(2), Some(1)).expect("page");
    assert_eq!(page.total, 5);
    assert_eq!(page.items.len(), 2);
    assert!(page.has_more);
    assert_eq!(page.items[0].id, "action:2");
    assert_eq!(page.items[1].id, "detection:{D1}");
    let last_page = build_feed(&store, Some(2), Some(4)).expect("last page");
    assert!(!last_page.has_more);
    assert_eq!(last_page.items.len(), 1);

    // Detections without local file paths simply skip file verification.
    let store2_dir = dir.join("data2");
    let store2 = Arc::new(ScanHistoryStore::open_in_dir(&store2_dir).unwrap());
    store2
        .replace_threat_snapshot(
            &[threat(2, "PUA:Win32/Net")],
            &[detection("{D9}", 2, 7000, true, "pid:1234".to_string())],
            8000,
            10,
        )
        .unwrap();
    let feed2 = build_feed(&store2, None, None).unwrap();
    assert_eq!(feed2.items.len(), 1);
    assert_eq!(feed2.items[0].file_verification, None);
    assert_eq!(feed2.items[0].verification_detail, None);
    assert_eq!(feed2.limit, 50);

    let err = build_feed(&store, Some(0), None).unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidParams);
    let err = build_feed(&store, Some(101), None).unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidParams);
    let err = build_feed(&store, None, Some(-1)).unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidParams);

    let _ = fs::remove_dir_all(&dir);
}
