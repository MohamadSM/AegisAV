use serde::{Deserialize, Serialize};

use crate::threats::types::UnresolvedThreat;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HealthFactorStatus {
    Pass,
    Warn,
    Fail,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HealthFactor {
    pub id: String,
    pub title: String,
    pub status: HealthFactorStatus,
    pub weight: i64,
    pub earned: i64,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SmartRecommendation {
    pub id: String,
    pub title: String,
    pub detail: String,
    /// `open_windows_security` | `update_signatures` | `start_quick_scan` | `start_full_scan` | `load_threat_data` | `none`
    pub kind: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SmartHealth {
    pub generated_at_unix_ms: u64,
    pub score: i64,
    /// `healthy` | `attention` | `at_risk`
    pub band: String,
    pub overview_available: bool,
    pub overview_error: Option<String>,
    pub threats_snapshot_loaded: bool,
    pub factors: Vec<HealthFactor>,
    pub recommendations: Vec<SmartRecommendation>,
    pub unresolved_threats: Vec<UnresolvedThreat>,
    pub unresolved_threats_total: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct SignatureInfo {
    pub version: Option<String>,
    pub last_updated_iso: Option<String>,
    pub age_days: Option<i64>,
    pub out_of_date: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SignatureUpdatePhase {
    Idle,
    RequestingApproval,
    Updating,
    Verifying,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignatureUpdateStatus {
    pub phase: SignatureUpdatePhase,
    pub started_at_unix_ms: Option<u64>,
    pub finished_at_unix_ms: Option<u64>,
    pub before: Option<SignatureInfo>,
    pub after: Option<SignatureInfo>,
    pub verified: Option<bool>,
    pub message: String,
    pub last_error: Option<String>,
}

impl Default for SignatureUpdateStatus {
    fn default() -> Self {
        Self {
            phase: SignatureUpdatePhase::Idle,
            started_at_unix_ms: None,
            finished_at_unix_ms: None,
            before: None,
            after: None,
            verified: None,
            message: "No signature update has been run in this session.".to_string(),
            last_error: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_names_match_contract() {
        let health = SmartHealth {
            generated_at_unix_ms: 1,
            score: 80,
            band: "attention".to_string(),
            overview_available: true,
            overview_error: None,
            threats_snapshot_loaded: false,
            factors: vec![],
            recommendations: vec![],
            unresolved_threats: vec![UnresolvedThreat {
                threat_id: 1,
                threat_name: "X".to_string(),
                severity: crate::threats::types::ThreatSeverity::High,
                severity_id: 3,
                is_active: true,
                failed_detections: 0,
                detections: 1,
            }],
            unresolved_threats_total: 1,
        };
        let value = serde_json::to_value(&health).unwrap();
        assert_eq!(value["generatedAtUnixMs"], 1);
        assert_eq!(value["overviewAvailable"], true);
        assert_eq!(value["threatsSnapshotLoaded"], false);
        assert_eq!(value["unresolvedThreatsTotal"], 1);
        assert_eq!(
            serde_json::to_string(&SignatureUpdatePhase::RequestingApproval).unwrap(),
            "\"requestingApproval\""
        );
        assert_eq!(
            serde_json::to_string(&HealthFactorStatus::Pass).unwrap(),
            "\"pass\""
        );
    }
}
