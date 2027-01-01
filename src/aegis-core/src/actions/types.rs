use serde::{Deserialize, Serialize};

pub const ACTION_SCAN_START: &str = "scan.start";
pub const ACTION_SCAN_CANCEL: &str = "scan.cancel";
pub const ACTION_UPDATE_SIGNATURES: &str = "update.signatures";
#[allow(dead_code)]
pub const ACTION_STARTUP_DISABLE: &str = "startup.disable";
#[allow(dead_code)]
pub const ACTION_STARTUP_RESTORE: &str = "startup.restore";
#[allow(dead_code)]
pub const ACTION_APP_REPAIR: &str = "app.repair";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ActionStatus {
    Pending,
    Succeeded,
    Failed,
    Declined,
}

impl ActionStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Declined => "declined",
        }
    }

    pub fn from_str(value: &str) -> Self {
        match value {
            "pending" => Self::Pending,
            "succeeded" => Self::Succeeded,
            "failed" => Self::Failed,
            "declined" => Self::Declined,
            _ => Self::Failed,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActionRecord {
    pub id: i64,
    pub action_type: String,
    pub target: Option<String>,
    pub status: ActionStatus,
    pub requested_at_unix_ms: i64,
    pub completed_at_unix_ms: Option<i64>,
    pub outcome: Option<String>,
    pub error_code: Option<String>,
    pub reversible: bool,
    pub undo_info: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActionPage {
    pub items: Vec<ActionRecord>,
    pub total: i64,
    pub offset: i64,
    pub limit: i64,
    pub has_more: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn action_status_wire_names_are_lowercase() {
        assert_eq!(
            serde_json::to_string(&ActionStatus::Declined).unwrap(),
            "\"declined\""
        );
        assert_eq!(ActionStatus::from_str("succeeded"), ActionStatus::Succeeded);
        assert_eq!(ActionStatus::from_str("weird"), ActionStatus::Failed);
    }
}
