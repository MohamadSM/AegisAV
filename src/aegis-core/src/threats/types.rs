use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ThreatSeverity {
    Low,
    Moderate,
    High,
    Severe,
    Unknown,
}

impl ThreatSeverity {
    pub fn from_id(severity_id: i64) -> Self {
        match severity_id {
            1 => Self::Low,
            2 => Self::Moderate,
            3 => Self::High,
            4 => Self::Severe,
            _ => Self::Unknown,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ThreatRefreshState {
    Idle,
    Running,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ThreatRecord {
    pub threat_id: i64,
    pub threat_name: String,
    pub severity: ThreatSeverity,
    pub severity_id: i64,
    pub category_id: i64,
    pub is_active: bool,
    pub did_threat_execute: bool,
    pub rollup_status: i64,
    pub type_id: i64,
    pub resources: Vec<String>,
    #[serde(default)]
    pub detection_count: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ThreatDetectionRecord {
    pub detection_id: String,
    pub threat_id: i64,
    #[serde(default)]
    pub threat_name: Option<String>,
    #[serde(default)]
    pub initial_detection_unix_ms: Option<i64>,
    #[serde(default)]
    pub last_status_change_unix_ms: Option<i64>,
    #[serde(default)]
    pub remediation_unix_ms: Option<i64>,
    pub threat_status_id: i64,
    pub cleaning_action_id: i64,
    pub action_success: bool,
    pub detection_source_type_id: i64,
    pub current_execution_status_id: i64,
    pub additional_actions_bitmask: i64,
    pub threat_status_error_code: i64,
    #[serde(default)]
    pub am_product_version: Option<String>,
    #[serde(default)]
    pub process_name: Option<String>,
    #[serde(default)]
    pub domain_user: Option<String>,
    #[serde(default)]
    pub resources: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ThreatSummary {
    pub threats_total: i64,
    pub active_threats: i64,
    pub executed_threats: i64,
    pub detections_total: i64,
    pub failed_actions: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ThreatsStatus {
    pub loaded: bool,
    pub captured_at_unix_ms: Option<i64>,
    pub refresh_state: ThreatRefreshState,
    pub refresh_started_at_unix_ms: Option<i64>,
    pub last_error: Option<String>,
    pub refresh_duration_ms: Option<i64>,
    pub summary: ThreatSummary,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ThreatOverview {
    pub loaded: bool,
    pub captured_at_unix_ms: Option<i64>,
    pub refresh_state: ThreatRefreshState,
    pub refresh_started_at_unix_ms: Option<i64>,
    pub last_error: Option<String>,
    pub refresh_duration_ms: Option<i64>,
    pub summary: ThreatSummary,
    pub refresh_timeout_seconds: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ThreatPage {
    pub items: Vec<ThreatRecord>,
    pub total: i64,
    pub offset: i64,
    pub limit: i64,
    pub has_more: bool,
    pub loaded: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UnresolvedThreat {
    pub threat_id: i64,
    pub threat_name: String,
    pub severity: ThreatSeverity,
    pub severity_id: i64,
    pub is_active: bool,
    pub failed_detections: i64,
    pub detections: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ThreatDetectionPage {
    pub items: Vec<ThreatDetectionRecord>,
    pub total: i64,
    pub offset: i64,
    pub limit: i64,
    pub has_more: bool,
    pub loaded: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_mapping_is_conservative() {
        assert_eq!(ThreatSeverity::from_id(1), ThreatSeverity::Low);
        assert_eq!(ThreatSeverity::from_id(2), ThreatSeverity::Moderate);
        assert_eq!(ThreatSeverity::from_id(3), ThreatSeverity::High);
        assert_eq!(ThreatSeverity::from_id(4), ThreatSeverity::Severe);
        assert_eq!(ThreatSeverity::from_id(0), ThreatSeverity::Unknown);
        assert_eq!(ThreatSeverity::from_id(99), ThreatSeverity::Unknown);
    }

    #[test]
    fn wire_names_are_camel_case() {
        let page = ThreatPage {
            items: vec![],
            total: 0,
            offset: 0,
            limit: 50,
            has_more: false,
            loaded: true,
        };
        let value = serde_json::to_value(&page).unwrap();
        assert_eq!(value["hasMore"], false);
        assert!(value.get("has_more").is_none());
        assert_eq!(
            serde_json::to_string(&ThreatSeverity::Moderate).unwrap(),
            "\"moderate\""
        );
        assert_eq!(
            serde_json::to_string(&ThreatRefreshState::Running).unwrap(),
            "\"running\""
        );
    }
}
