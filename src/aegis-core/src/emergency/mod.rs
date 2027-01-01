use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::defender::provider::DefenderStatus;
use crate::error::{sanitize_message, CoreError};
use crate::log;
use crate::smart::OverviewProvider;
use crate::storage::ScanHistoryStore;
use crate::threats::types::UnresolvedThreat;
use crate::threats::ThreatService;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IncidentLevel {
    Normal,
    Watch,
    Elevated,
    Critical,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IncidentSignal {
    pub id: String,
    pub title: String,
    /// `ok` | `warning` | `critical` | `unknown`
    pub status: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CleanupStep {
    pub order: i64,
    pub title: String,
    pub detail: String,
    /// `open_windows_security` | `open_threat_center` | `update_signatures` | `scan_page` | `load_threat_data` | `none`
    pub action_kind: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EmergencyStatus {
    pub generated_at_unix_ms: u64,
    pub level: IncidentLevel,
    pub title: String,
    pub summary: String,
    pub overview_available: bool,
    pub overview_error: Option<String>,
    pub threats_snapshot_loaded: bool,
    pub active_threats: i64,
    pub executed_threats: i64,
    pub failed_detections: i64,
    pub threats_total: i64,
    pub detections_total: i64,
    pub signals: Vec<IncidentSignal>,
    pub unresolved_threats: Vec<UnresolvedThreat>,
    pub unresolved_threats_total: i64,
    pub steps: Vec<CleanupStep>,
    pub high_volume: bool,
    pub high_volume_note: Option<String>,
}

fn signal(id: &str, title: &str, status: &str, detail: String) -> IncidentSignal {
    IncidentSignal {
        id: id.to_string(),
        title: title.to_string(),
        status: status.to_string(),
        detail,
    }
}

fn step(order: i64, title: &str, detail: String, kind: &str) -> CleanupStep {
    CleanupStep {
        order,
        title: title.to_string(),
        detail,
        action_kind: kind.to_string(),
    }
}

/// Derives an incident level and a guided, consent-based cleanup plan from real Defender data.
/// It never remediates, deletes, changes settings, or runs commands on its own.
pub struct EmergencyService {
    store: Option<Arc<ScanHistoryStore>>,
    threats: Arc<ThreatService>,
    overview_provider: OverviewProvider,
    shutdown: Arc<AtomicBool>,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
}

impl EmergencyService {
    pub fn new(
        store: Option<Arc<ScanHistoryStore>>,
        threats: Arc<ThreatService>,
        overview_provider: OverviewProvider,
        shutdown: Arc<AtomicBool>,
        clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    ) -> Arc<Self> {
        Arc::new(Self {
            store,
            threats,
            overview_provider,
            shutdown,
            clock,
        })
    }

    pub fn get_status(&self) -> EmergencyStatus {
        let now = (self.clock)();
        self.build_status(now)
    }

    fn build_status(&self, now: u64) -> EmergencyStatus {
        let overview_result = if self.shutdown.load(std::sync::atomic::Ordering::SeqCst) {
            Err(CoreError::shutting_down())
        } else {
            (self.overview_provider)(false)
        };
        let (overview_available, overview_error, status): (
            bool,
            Option<String>,
            Option<DefenderStatus>,
        ) = match overview_result {
            Ok(overview) => (true, None, Some(overview.status)),
            Err(err) => (false, Some(sanitize_message(&err.message, 200)), None),
        };
        let threat_status = self.threats.overview();
        let loaded = threat_status.loaded;
        let summary = threat_status.summary.clone();
        let (unresolved, unresolved_total) = if loaded {
            match &self.store {
                Some(store) => match store.list_unresolved_threats(50) {
                    Ok((items, total)) => (items, total),
                    Err(err) => {
                        log::warn(
                            "emergency_unresolved_query_failed",
                            &sanitize_message(&err.to_string(), 160),
                        );
                        (Vec::new(), 0)
                    }
                },
                None => (Vec::new(), 0),
            }
        } else {
            (Vec::new(), 0)
        };

        let mut signals = Vec::new();
        let mut steps = Vec::new();
        let mut order = 0i64;

        // Protection state.
        let (protection_status, protection_detail) = match &status {
            Some(s) if s.am_service_enabled && s.antivirus_enabled && s.real_time_protection_enabled => (
                "ok",
                "Defender service, antivirus engine, and real-time protection are enabled.".to_string(),
            ),
            Some(s) => (
                "critical",
                format!(
                    "Defender reports: service running={}, antivirus enabled={}, real-time protection={}.",
                    s.am_service_enabled, s.antivirus_enabled, s.real_time_protection_enabled
                ),
            ),
            None => (
                "unknown",
                overview_error
                    .as_ref()
                    .map(|e| format!("Defender status could not be read: {e}"))
                    .unwrap_or_else(|| "Defender status could not be read.".to_string()),
            ),
        };
        signals.push(signal(
            "protection",
            "Real-time protection",
            protection_status,
            protection_detail.clone(),
        ));
        if protection_status == "critical" {
            order += 1;
            steps.push(step(
                order,
                "Open Windows Security to restore protection",
                "Real-time protection is not fully active. AegisAV never changes Defender settings itself; open Windows Security to review and re-enable protection.".to_string(),
                "open_windows_security",
            ));
        }
        if protection_status == "unknown" {
            order += 1;
            steps.push(step(
                order,
                "Open Windows Security to review protection status",
                "AegisAV could not read Defender status. Open Windows Security to review it directly.".to_string(),
                "open_windows_security",
            ));
        }

        // Threats and remediations.
        let (threat_status_code, threat_detail) = if !loaded {
            (
                "unknown",
                "The Defender threat snapshot has not been loaded. Load threat data in Threat Center to assess active threats.".to_string(),
            )
        } else if summary.active_threats > 0 {
            (
                "critical",
                format!(
                    "{} active threat(s) reported by Defender's saved snapshot. Windows Defender performs remediation; review them in Windows Security.",
                    summary.active_threats
                ),
            )
        } else if summary.failed_actions > 0 {
            (
                "warning",
                format!(
                    "No active threats reported, but {} detection(s) report an action that did not succeed. Review them in Threat Center and Windows Security.",
                    summary.failed_actions
                ),
            )
        } else {
            (
                "ok",
                format!(
                    "Saved snapshot reports no active threats and no failed actions ({} threats, {} detections).",
                    summary.threats_total, summary.detections_total
                ),
            )
        };
        signals.push(signal(
            "active_threats",
            "Active threats and remediation",
            threat_status_code,
            threat_detail,
        ));
        if loaded && summary.active_threats > 0 {
            order += 1;
            steps.push(step(
                order,
                "Review and remediate active threats in Windows Security",
                format!(
                    "{} active threat(s) are reported. Open Windows Security to let Defender remediate them using its own settings; AegisAV does not remove or quarantine files.",
                    summary.active_threats
                ),
                "open_windows_security",
            ));
        } else if loaded && summary.failed_actions > 0 {
            order += 1;
            steps.push(step(
                order,
                "Review detections whose action did not succeed",
                format!(
                    "{} detection(s) report ActionSuccess=false. Review them in Threat Center; Windows Security can apply further remediation if needed.",
                    summary.failed_actions
                ),
                "open_threat_center",
            ));
        }
        if !loaded {
            order += 1;
            steps.push(step(
                order,
                "Load Defender threat data",
                "Open Threat Center and load the read-only Defender threat snapshot (can take several minutes on large histories).".to_string(),
                "load_threat_data",
            ));
        }

        // Signatures.
        let (sig_status, sig_detail) = match &status {
            Some(s) => {
                let version = if s.antivirus_signature_version.trim().is_empty() {
                    "unknown".to_string()
                } else {
                    s.antivirus_signature_version.clone()
                };
                let age = s.antivirus_signature_age;
                if s.defender_signatures_out_of_date || age > 7 {
                    (
                        "critical",
                        format!(
                            "Security intelligence {version} is out of date or {age} day(s) old."
                        ),
                    )
                } else if age > 2 {
                    (
                        "warning",
                        format!("Security intelligence {version} is {age} day(s) old; consider updating."),
                    )
                } else {
                    (
                        "ok",
                        format!("Security intelligence {version} is current (age {age} day(s))."),
                    )
                }
            }
            None => (
                "unknown",
                "Security intelligence state is unavailable.".to_string(),
            ),
        };
        signals.push(signal(
            "signatures",
            "Security intelligence",
            sig_status,
            sig_detail,
        ));
        if matches!(sig_status, "critical" | "warning") {
            order += 1;
            steps.push(step(
                order,
                "Update security intelligence",
                "Use Smart Protection to update signatures (asks for Windows approval) or let Windows Update/Defender update them automatically.".to_string(),
                "update_signatures",
            ));
        }

        // Scans.
        let (scan_status, scan_detail) = match &status {
            Some(s) => {
                if s.quick_scan_overdue == Some(true)
                    || s.quick_scan_age.map(|a| a > 7).unwrap_or(false)
                {
                    (
                        "warning",
                        format!(
                            "Quick scan is overdue (age {} day(s)); consider running a Quick Scan.",
                            s.quick_scan_age
                                .map(|a| a.to_string())
                                .unwrap_or_else(|| "unknown".to_string())
                        ),
                    )
                } else if s.full_scan_required || s.full_scan_overdue == Some(true) {
                    (
                        "warning",
                        "Defender reports a full scan is required or overdue; consider running one when convenient.".to_string(),
                    )
                } else {
                    (
                        "ok",
                        "Scan recency looks acceptable in Defender's report.".to_string(),
                    )
                }
            }
            None => ("unknown", "Scan recency is unavailable.".to_string()),
        };
        signals.push(signal(
            "scans",
            "Scan recency",
            scan_status,
            scan_detail.clone(),
        ));
        if scan_status == "warning" {
            order += 1;
            steps.push(step(
                order,
                "Run a scan from the Scan page",
                scan_detail,
                "scan_page",
            ));
        }

        // Tamper protection.
        let (tamper_status, tamper_detail) =
            match status.as_ref().and_then(|s| s.is_tamper_protected) {
                Some(true) => ("ok", "Tamper protection is on.".to_string()),
                Some(false) => (
                    "warning",
                    "Defender reports tamper protection is off; review it in Windows Security."
                        .to_string(),
                ),
                None => (
                    "unknown",
                    "Tamper protection state is not reported by this Defender version.".to_string(),
                ),
            };
        signals.push(signal(
            "tamper",
            "Tamper protection",
            tamper_status,
            tamper_detail,
        ));

        let any_critical = signals.iter().any(|s| s.status == "critical");
        let any_warning = signals.iter().any(|s| s.status == "warning");
        let any_unknown = signals.iter().any(|s| s.status == "unknown");
        let level = if any_critical {
            IncidentLevel::Critical
        } else if any_warning {
            IncidentLevel::Elevated
        } else if any_unknown {
            IncidentLevel::Watch
        } else {
            IncidentLevel::Normal
        };
        let (title, summary_text) = match level {
            IncidentLevel::Normal => (
                "No active incident detected",
                "Defender's reported protection, threat, signature, and scan signals look normal in the current data.",
            ),
            IncidentLevel::Watch => (
                "Some protection data is unavailable",
                "AegisAV cannot fully assess this device until Defender status and threat data are readable. Follow the steps below to complete the picture.",
            ),
            IncidentLevel::Elevated => (
                "Protection needs attention",
                "Defender reports warnings that should be reviewed (such as unsuccessful remediation actions, outdated signatures, or overdue scans). No automatic remediation is attempted.",
            ),
            IncidentLevel::Critical => (
                "Active protection incident",
                "Defender reports active threats or disabled protection. Follow the guided steps; Windows Defender performs remediation using its own settings.",
            ),
        };

        if steps.is_empty() {
            steps.push(step(
                0,
                "No cleanup steps needed",
                "All checked signals look normal in Defender's current report.".to_string(),
                "none",
            ));
        }

        let high_volume = loaded && (summary.detections_total > 500 || summary.threats_total > 200);
        let high_volume_note = high_volume.then(|| {
            format!(
                "Large Defender history ({} threats, {} detections): AegisAV queries it only through a bounded background refresh and serves paginated views from the local SQLite cache; the full list is never loaded into the UI at once.",
                summary.threats_total, summary.detections_total
            )
        });

        EmergencyStatus {
            generated_at_unix_ms: now,
            level,
            title: title.to_string(),
            summary: summary_text.to_string(),
            overview_available,
            overview_error,
            threats_snapshot_loaded: loaded,
            active_threats: summary.active_threats,
            executed_threats: summary.executed_threats,
            failed_detections: summary.failed_actions,
            threats_total: summary.threats_total,
            detections_total: summary.detections_total,
            signals,
            unresolved_threats: unresolved,
            unresolved_threats_total: unresolved_total,
            steps,
            high_volume,
            high_volume_note,
        }
    }
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
