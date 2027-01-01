use std::sync::Arc;
use std::time::Instant;

use serde::Serialize;

use crate::storage::ScanHistoryStore;
use crate::system::{self, PROTOCOL_VERSION};
use crate::threats::types::ThreatRefreshState;
use crate::threats::ThreatService;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Diagnostics {
    pub generated_at_unix_ms: u64,
    pub core_version: &'static str,
    pub protocol_version: u32,
    pub pid: u32,
    pub uptime_ms: u64,
    pub database_size_bytes: Option<u64>,
    pub scan_runs: i64,
    pub threat_records: i64,
    pub detection_records: i64,
    pub action_records: i64,
    pub active_startup_isolations: i64,
    pub threats_snapshot_loaded: bool,
    pub last_threat_refresh_state: ThreatRefreshState,
    pub last_threat_refresh_duration_ms: Option<i64>,
}

pub fn collect(
    store: Option<&Arc<ScanHistoryStore>>,
    threats: &ThreatService,
    started: Instant,
) -> Diagnostics {
    let counts = store.and_then(|s| s.counts().ok()).unwrap_or_default();
    let overview = threats.overview();
    Diagnostics {
        generated_at_unix_ms: system::now_unix_ms(),
        core_version: env!("CARGO_PKG_VERSION"),
        protocol_version: PROTOCOL_VERSION,
        pid: std::process::id(),
        uptime_ms: started.elapsed().as_millis() as u64,
        database_size_bytes: store.and_then(|s| s.database_size_bytes()),
        scan_runs: counts.scan_runs,
        threat_records: counts.threats,
        detection_records: counts.threat_detections,
        action_records: counts.actions,
        active_startup_isolations: counts.active_startup_isolations,
        threats_snapshot_loaded: overview.loaded,
        last_threat_refresh_state: overview.refresh_state,
        last_threat_refresh_duration_ms: overview.refresh_duration_ms,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;

    use crate::threats::{ThreatFetcher, ThreatSnapshotData};

    struct NoopFetcher;

    impl ThreatFetcher for NoopFetcher {
        fn fetch(&self, _: &AtomicBool) -> Result<ThreatSnapshotData, crate::error::CoreError> {
            Err(crate::error::CoreError::invalid_request("unused"))
        }
    }

    #[test]
    fn diagnostics_reports_bounded_local_metrics() {
        let threats = ThreatService::new(
            None,
            Arc::new(NoopFetcher),
            Arc::new(AtomicBool::new(false)),
            Arc::new(|_| {}),
            Arc::new(|| 1),
        );
        let diagnostics = collect(None, &threats, Instant::now());
        assert_eq!(diagnostics.core_version, env!("CARGO_PKG_VERSION"));
        assert_eq!(diagnostics.protocol_version, PROTOCOL_VERSION);
        assert!(diagnostics.pid > 0);
        assert!(diagnostics.generated_at_unix_ms > 0);
        assert_eq!(diagnostics.database_size_bytes, None);
        assert_eq!(diagnostics.scan_runs, 0);
        assert_eq!(diagnostics.threat_records, 0);
        assert_eq!(diagnostics.detection_records, 0);
        assert_eq!(diagnostics.action_records, 0);
        assert_eq!(diagnostics.active_startup_isolations, 0);
        assert!(!diagnostics.threats_snapshot_loaded);
        assert_eq!(
            diagnostics.last_threat_refresh_state,
            ThreatRefreshState::Idle
        );
        let value = serde_json::to_value(&diagnostics).unwrap();
        assert!(value.get("coreVersion").is_some());
        assert!(value.get("threatsSnapshotLoaded").is_some());
        assert!(value.get("core_version").is_none());
    }
}
