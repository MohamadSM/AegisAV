use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScanType {
    Quick,
    Full,
    Custom,
    Unknown,
}

impl ScanType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Quick => "quick",
            Self::Full => "full",
            Self::Custom => "custom",
            Self::Unknown => "unknown",
        }
    }

    pub fn from_str(value: &str) -> Self {
        match value {
            "quick" => Self::Quick,
            "full" => Self::Full,
            "custom" => Self::Custom,
            _ => Self::Unknown,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScanSource {
    Aegisav,
    External,
}

impl ScanSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Aegisav => "aegisav",
            Self::External => "external",
        }
    }

    pub fn from_str(value: &str) -> Self {
        match value {
            "aegisav" => Self::Aegisav,
            _ => Self::External,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RecordStatus {
    Running,
    Completed,
    Stopped,
    Failed,
    StartFailed,
    Interrupted,
}

impl RecordStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Stopped => "stopped",
            Self::Failed => "failed",
            Self::StartFailed => "startFailed",
            Self::Interrupted => "interrupted",
        }
    }

    pub fn from_str(value: &str) -> Self {
        match value {
            "running" => Self::Running,
            "completed" => Self::Completed,
            "stopped" => Self::Stopped,
            "failed" => Self::Failed,
            "startFailed" => Self::StartFailed,
            "interrupted" => Self::Interrupted,
            _ => Self::Stopped,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ActiveScanPhase {
    ElevationPending,
    Starting,
    Running,
    Paused,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum PendingAction {
    StartQuick,
    StartFull,
    Cancel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NoticeSeverity {
    Info,
    Warning,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanNotice {
    pub code: String,
    pub severity: NoticeSeverity,
    pub message: String,
    pub at_unix_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActiveScan {
    pub scan_id: Option<String>,
    pub scan_type: ScanType,
    pub phase: ActiveScanPhase,
    pub source: ScanSource,
    pub started_at_unix_ms: Option<u64>,
    pub initiator: Option<String>,
    pub trigger: Option<String>,
    pub cancel_requested: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanRecord {
    pub id: i64,
    pub scan_id: Option<String>,
    pub scan_type: ScanType,
    pub source: ScanSource,
    pub status: RecordStatus,
    pub started_at_unix_ms: Option<i64>,
    pub ended_at_unix_ms: Option<i64>,
    pub scan_time_seconds: Option<i64>,
    pub initiator: Option<String>,
    pub trigger: Option<String>,
    pub resources: Option<String>,
    pub stop_reason: Option<String>,
    pub error_code: Option<String>,
    pub error_message: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanStatus {
    pub active: Option<ActiveScan>,
    pub pending_action: Option<PendingAction>,
    pub notice: Option<ScanNotice>,
    pub last_scan: Option<ScanRecord>,
    pub monitoring_ok: bool,
    pub can_start_quick: bool,
    pub can_start_full: bool,
    pub can_cancel: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanAccepted {
    pub accepted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanHistoryPage {
    pub items: Vec<ScanRecord>,
    pub has_more: bool,
}

impl Default for ScanStatus {
    fn default() -> Self {
        Self {
            active: None,
            pending_action: None,
            notice: None,
            last_scan: None,
            monitoring_ok: false,
            can_start_quick: false,
            can_start_full: false,
            can_cancel: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_names_match_contract() {
        assert_eq!(serde_json::to_string(&ScanType::Quick).unwrap(), "\"quick\"");
        assert_eq!(serde_json::to_string(&ScanSource::Aegisav).unwrap(), "\"aegisav\"");
        assert_eq!(serde_json::to_string(&RecordStatus::StartFailed).unwrap(), "\"startFailed\"");
        assert_eq!(
            serde_json::to_string(&ActiveScanPhase::ElevationPending).unwrap(),
            "\"elevationPending\""
        );
        assert_eq!(serde_json::to_string(&PendingAction::StartQuick).unwrap(), "\"startQuick\"");
        assert_eq!(serde_json::to_string(&NoticeSeverity::Warning).unwrap(), "\"warning\"");
    }

    #[test]
    fn scan_type_roundtrips_through_strings() {
        for value in [ScanType::Quick, ScanType::Full, ScanType::Custom, ScanType::Unknown] {
            assert_eq!(ScanType::from_str(value.as_str()), value);
        }
        assert_eq!(ScanType::from_str("offline"), ScanType::Unknown);
    }

    #[test]
    fn status_serializes_camel_case_fields() {
        let status = ScanStatus {
            active: Some(ActiveScan {
                scan_id: None,
                scan_type: ScanType::Quick,
                phase: ActiveScanPhase::ElevationPending,
                source: ScanSource::Aegisav,
                started_at_unix_ms: None,
                initiator: None,
                trigger: None,
                cancel_requested: false,
            }),
            pending_action: Some(PendingAction::StartQuick),
            notice: None,
            last_scan: None,
            monitoring_ok: true,
            can_start_quick: false,
            can_start_full: false,
            can_cancel: false,
        };
        let value = serde_json::to_value(&status).unwrap();
        assert_eq!(value["pendingAction"], "startQuick");
        assert_eq!(value["monitoringOk"], true);
        assert!(value.get("monitoring_ok").is_none());
        assert_eq!(value["active"]["phase"], "elevationPending");
        assert_eq!(value["active"]["cancelRequested"], false);
        assert!(value["active"]["scanId"].is_null());
    }
}
