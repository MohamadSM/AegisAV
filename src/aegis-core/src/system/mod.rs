use serde::Serialize;
use std::time::{SystemTime, UNIX_EPOCH};

pub const PROTOCOL_VERSION: u32 = 5;

#[link(name = "kernel32")]
extern "system" {
    fn GetTickCount64() -> u64;
}

/// Milliseconds since the system started (used to detect pre-boot stale scan events).
pub fn uptime_ms() -> u64 {
    // SAFETY: GetTickCount64 has no preconditions and cannot fail.
    unsafe { GetTickCount64() }
}

pub fn boot_time_unix_ms() -> i64 {
    now_unix_ms() as i64 - uptime_ms() as i64
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CoreHealth {
    pub core_version: &'static str,
    pub protocol_version: u32,
    pub pid: u32,
    pub uptime_ms: u64,
}

pub fn health(uptime_ms: u64) -> CoreHealth {
    CoreHealth {
        core_version: env!("CARGO_PKG_VERSION"),
        protocol_version: PROTOCOL_VERSION,
        pid: std::process::id(),
        uptime_ms,
    }
}

pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
