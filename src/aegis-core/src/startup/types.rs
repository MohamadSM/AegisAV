use serde::{Deserialize, Serialize};

pub const LOC_HKCU_RUN: &str = "hkcu_run";
pub const LOC_HKLM_RUN: &str = "hklm_run";
pub const LOC_HKLM_RUN_32: &str = "hklm_run_32";
pub const LOC_USER_STARTUP: &str = "user_startup_folder";
pub const LOC_MACHINE_STARTUP: &str = "machine_startup_folder";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StartupEntry {
    pub id: String,
    pub name: String,
    pub command: String,
    pub location: String,
    /// `user` | `machine`
    pub scope: String,
    /// `active` | `isolated`
    pub state: String,
    pub can_disable: bool,
    pub can_restore: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StartupInventory {
    pub generated_at_unix_ms: u64,
    pub entries: Vec<StartupEntry>,
    pub isolated_count: i64,
    pub limitations_note: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartupIsolation {
    pub id: String,
    pub location: String,
    pub name: String,
    pub command: String,
    pub backup_kind: Option<i64>,
    pub backup_path: Option<String>,
    pub original_path: Option<String>,
    pub isolated_at_unix_ms: i64,
    pub restored_at_unix_ms: Option<i64>,
}
