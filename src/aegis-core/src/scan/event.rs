use serde::{Deserialize, Serialize};

use crate::scan::types::ScanType;

pub const EVENT_SCAN_STARTED: u32 = 1000;
pub const EVENT_SCAN_FINISHED: u32 = 1001;
pub const EVENT_SCAN_STOPPED: u32 = 1002;
pub const EVENT_SCAN_PAUSED: u32 = 1003;
pub const EVENT_SCAN_RESUMED: u32 = 1004;
pub const EVENT_SCAN_ERROR: u32 = 1005;

pub fn is_scan_event_id(id: u32) -> bool {
    (EVENT_SCAN_STARTED..=EVENT_SCAN_ERROR).contains(&id)
}

/// A scan-related event from `Microsoft-Windows-Windows Defender/Operational`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanEvent {
    pub record_id: u64,
    pub event_id: u32,
    pub time_unix_ms: i64,
    pub scan_id: Option<String>,
    pub scan_parameters: Option<String>,
    pub scan_parameters_index: Option<i64>,
    pub domain: Option<String>,
    pub user: Option<String>,
    pub trigger: Option<String>,
    pub trigger_index: Option<i64>,
    pub resources: Option<String>,
    pub stop_reason: Option<String>,
    pub stop_reason_index: Option<i64>,
    pub scan_time_hours: Option<i64>,
    pub scan_time_minutes: Option<i64>,
    pub scan_time_seconds: Option<i64>,
    pub error_code: Option<String>,
    pub error_description: Option<String>,
}

impl ScanEvent {
    pub fn scan_type(&self) -> ScanType {
        if let Some(text) = self.scan_parameters.as_deref() {
            match text.trim().to_ascii_lowercase().as_str() {
                "quick scan" => return ScanType::Quick,
                "full scan" => return ScanType::Full,
                "custom scan" => return ScanType::Custom,
                _ => {}
            }
        }
        match self.scan_parameters_index {
            Some(1) => ScanType::Quick,
            Some(2) => ScanType::Full,
            Some(3) => ScanType::Custom,
            _ => ScanType::Unknown,
        }
    }

    /// `DOMAIN\User`, or just the user name when the domain is missing.
    pub fn initiator(&self) -> Option<String> {
        let user = self.user.as_deref()?.trim();
        if user.is_empty() {
            return None;
        }
        match self
            .domain
            .as_deref()
            .map(str::trim)
            .filter(|d| !d.is_empty())
        {
            Some(domain) => Some(format!("{domain}\\{user}")),
            None => Some(user.to_string()),
        }
    }

    pub fn scan_time_total_seconds(&self) -> Option<i64> {
        if self.scan_time_hours.is_none()
            && self.scan_time_minutes.is_none()
            && self.scan_time_seconds.is_none()
        {
            return None;
        }
        let hours = self.scan_time_hours.unwrap_or(0).max(0);
        let minutes = self.scan_time_minutes.unwrap_or(0).max(0);
        let seconds = self.scan_time_seconds.unwrap_or(0).max(0);
        Some(hours.saturating_mul(3600) + minutes * 60 + seconds)
    }
}

/// One line emitted by the PowerShell event-log monitor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MonitorLine {
    Event(Box<ScanEvent>),
    /// First backlog pass completed (`{"ready": true}`).
    Ready,
    /// Periodic liveness line (`{"heartbeat": true}`) emitted while idle.
    Heartbeat,
    /// The script reported a query/parse error (`{"error": "..."}`).
    ScriptError(String),
    /// A line that could not be parsed or an event ID outside the scan set.
    Ignored(String),
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawMonitorLine {
    #[serde(default)]
    record_id: Option<u64>,
    #[serde(default)]
    event_id: Option<u32>,
    #[serde(default)]
    time_unix_ms: Option<i64>,
    #[serde(default)]
    scan_id: Option<String>,
    #[serde(default)]
    scan_parameters: Option<String>,
    #[serde(default)]
    scan_parameters_index: Option<i64>,
    #[serde(default)]
    domain: Option<String>,
    #[serde(default)]
    user: Option<String>,
    #[serde(default)]
    trigger: Option<String>,
    #[serde(default)]
    trigger_index: Option<i64>,
    #[serde(default)]
    resources: Option<String>,
    #[serde(default)]
    stop_reason: Option<String>,
    #[serde(default)]
    stop_reason_index: Option<i64>,
    #[serde(default)]
    scan_time_hours: Option<i64>,
    #[serde(default)]
    scan_time_minutes: Option<i64>,
    #[serde(default)]
    scan_time_seconds: Option<i64>,
    #[serde(default)]
    error_code: Option<String>,
    #[serde(default)]
    error_description: Option<String>,
    #[serde(default)]
    ready: Option<bool>,
    #[serde(default)]
    heartbeat: Option<bool>,
    #[serde(default)]
    error: Option<String>,
}

/// Parses one JSON line produced by `MONITOR_SCRIPT`. Never panics on bad input.
pub fn parse_monitor_line(line: &str) -> MonitorLine {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return MonitorLine::Ignored("empty line".to_string());
    }
    let raw: RawMonitorLine = match serde_json::from_str(trimmed) {
        Ok(raw) => raw,
        Err(_) => return MonitorLine::Ignored("malformed monitor line".to_string()),
    };
    if raw.ready == Some(true) {
        return MonitorLine::Ready;
    }
    if raw.heartbeat == Some(true) {
        return MonitorLine::Heartbeat;
    }
    if let Some(error) = raw
        .error
        .as_deref()
        .map(str::trim)
        .filter(|e| !e.is_empty())
    {
        return MonitorLine::ScriptError(error.to_string());
    }
    let Some(record_id) = raw.record_id else {
        return MonitorLine::Ignored("missing recordId".to_string());
    };
    let Some(event_id) = raw.event_id else {
        return MonitorLine::Ignored("missing eventId".to_string());
    };
    if !is_scan_event_id(event_id) {
        return MonitorLine::Ignored(format!("unsupported event id {event_id}"));
    }
    let Some(time_unix_ms) = raw.time_unix_ms else {
        return MonitorLine::Ignored("missing timeUnixMs".to_string());
    };

    MonitorLine::Event(Box::new(ScanEvent {
        record_id,
        event_id,
        time_unix_ms,
        scan_id: canonical_scan_id(raw.scan_id.as_deref()),
        scan_parameters: clean_opt(raw.scan_parameters),
        scan_parameters_index: raw.scan_parameters_index,
        domain: clean_opt(raw.domain),
        user: clean_opt(raw.user),
        trigger: clean_opt(raw.trigger),
        trigger_index: raw.trigger_index,
        resources: clean_opt(raw.resources),
        stop_reason: clean_opt(raw.stop_reason),
        stop_reason_index: raw.stop_reason_index,
        scan_time_hours: raw.scan_time_hours,
        scan_time_minutes: raw.scan_time_minutes,
        scan_time_seconds: raw.scan_time_seconds,
        error_code: clean_opt(raw.error_code),
        error_description: clean_opt(raw.error_description),
    }))
}

/// Scan IDs are compared and merged case-insensitively; store a canonical uppercase form.
pub fn canonical_scan_id(value: Option<&str>) -> Option<String> {
    let trimmed = value?.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(trimmed.to_ascii_uppercase())
}

fn clean_opt(value: Option<String>) -> Option<String> {
    let trimmed = value?;
    let trimmed = trimmed.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Fixtures mirror lines produced from real event XML on the development machine.
    const QUICK_START_SCHEDULED: &str = r#"{"recordId":5795,"eventId":1000,"timeUnixMs":1798695900883,"scanId":"{589d9ebd-6064-4f58-91c9-7198e30d78c2}","scanParameters":"Quick Scan","scanParametersIndex":1,"domain":"NT AUTHORITY","user":"SYSTEM","trigger":"Scheduled maintenance","triggerIndex":55,"resources":""}"#;
    const QUICK_SKIP_STOPPED: &str = r#"{"recordId":5796,"eventId":1002,"timeUnixMs":1798695900886,"scanId":"{589D9EBD-6064-4F58-91C9-7198E30D78C2}","scanParameters":"Quick Scan","scanParametersIndex":1,"domain":"NT AUTHORITY","user":"SYSTEM","stopReason":"Scheduled scan was skipped because the last successful scan was within the last 7 days","stopReasonIndex":4}"#;
    const FULL_START: &str = r#"{"recordId":5660,"eventId":1000,"timeUnixMs":1798649592822,"scanId":"{A5562953-9C51-4B77-8B67-C02C7ACF7144}","scanParameters":"Full Scan","scanParametersIndex":2,"domain":"DEVBOX","user":"MohamadSM","trigger":"Not specified","triggerIndex":0,"resources":""}"#;
    const FULL_FINISHED: &str = r#"{"recordId":5785,"eventId":1001,"timeUnixMs":1798668318282,"scanId":"{A5562953-9C51-4B77-8B67-C02C7ACF7144}","scanParameters":"Full Scan","scanParametersIndex":2,"domain":"DEVBOX","user":"MohamadSM","scanTimeHours":5,"scanTimeMinutes":12,"scanTimeSeconds":5}"#;
    const SCAN_ERROR: &str = r#"{"recordId":5900,"eventId":1005,"timeUnixMs":1798700000000,"scanId":"{BBBB}","scanParameters":"Custom Scan","scanParametersIndex":3,"domain":"DEVBOX","user":"MohamadSM","errorCode":"0x80508023","errorDescription":"The program could not find the malware definition it needs"}"#;

    fn expect_event(line: &str) -> ScanEvent {
        match parse_monitor_line(line) {
            MonitorLine::Event(event) => *event,
            other => panic!("expected event, got {other:?}"),
        }
    }

    #[test]
    fn parses_quick_start_event_with_canonical_scan_id() {
        let event = expect_event(QUICK_START_SCHEDULED);
        assert_eq!(event.record_id, 5795);
        assert_eq!(event.event_id, 1000);
        assert_eq!(event.time_unix_ms, 1798695900883);
        assert_eq!(
            event.scan_id.as_deref(),
            Some("{589D9EBD-6064-4F58-91C9-7198E30D78C2}")
        );
        assert_eq!(event.scan_type(), ScanType::Quick);
        assert_eq!(event.initiator().as_deref(), Some("NT AUTHORITY\\SYSTEM"));
        assert_eq!(event.trigger.as_deref(), Some("Scheduled maintenance"));
        assert_eq!(event.resources, None);
    }

    #[test]
    fn parses_stopped_event_with_reason() {
        let event = expect_event(QUICK_SKIP_STOPPED);
        assert_eq!(event.event_id, 1002);
        assert_eq!(event.scan_type(), ScanType::Quick);
        assert_eq!(
            event.stop_reason.as_deref(),
            Some("Scheduled scan was skipped because the last successful scan was within the last 7 days")
        );
        assert_eq!(event.stop_reason_index, Some(4));
    }

    #[test]
    fn parses_finished_event_and_converts_scan_time() {
        let start = expect_event(FULL_START);
        let finish = expect_event(FULL_FINISHED);
        assert_eq!(start.scan_id, finish.scan_id);
        assert_eq!(finish.event_id, 1001);
        assert_eq!(finish.initiator().as_deref(), Some("DEVBOX\\MohamadSM"));
        assert_eq!(
            finish.scan_time_total_seconds(),
            Some(5 * 3600 + 12 * 60 + 5)
        );
        assert_eq!(finish.trigger, None);
    }

    #[test]
    fn parses_error_event() {
        let event = expect_event(SCAN_ERROR);
        assert_eq!(event.event_id, 1005);
        assert_eq!(event.scan_type(), ScanType::Custom);
        assert_eq!(event.error_code.as_deref(), Some("0x80508023"));
        assert_eq!(
            event.error_description.as_deref(),
            Some("The program could not find the malware definition it needs")
        );
    }

    #[test]
    fn scan_type_falls_back_to_index_when_text_unknown() {
        let mut event = expect_event(QUICK_START_SCHEDULED);
        event.scan_parameters = Some("Unknown".to_string());
        event.scan_parameters_index = Some(2);
        assert_eq!(event.scan_type(), ScanType::Full);
        event.scan_parameters_index = Some(3);
        assert_eq!(event.scan_type(), ScanType::Custom);
        event.scan_parameters_index = None;
        assert_eq!(event.scan_type(), ScanType::Unknown);
    }

    #[test]
    fn scan_time_defaults_missing_parts_to_zero_and_none_when_all_missing() {
        let mut event = expect_event(FULL_FINISHED);
        event.scan_time_hours = None;
        event.scan_time_minutes = None;
        assert_eq!(event.scan_time_total_seconds(), Some(5));
        event.scan_time_seconds = None;
        assert_eq!(event.scan_time_total_seconds(), None);
    }

    #[test]
    fn ready_and_heartbeat_lines_are_distinct_from_events() {
        assert_eq!(parse_monitor_line(r#"{"ready":true}"#), MonitorLine::Ready);
        assert_eq!(
            parse_monitor_line(r#"{"heartbeat":true}"#),
            MonitorLine::Heartbeat
        );
        assert_eq!(
            parse_monitor_line(r#"{"ready":false}"#),
            MonitorLine::Ignored("missing recordId".to_string())
        );
    }

    #[test]
    fn script_errors_are_reported_separately() {
        match parse_monitor_line(r#"{"error":"The RPC server is unavailable"}"#) {
            MonitorLine::ScriptError(message) => {
                assert_eq!(message, "The RPC server is unavailable")
            }
            other => panic!("expected script error, got {other:?}"),
        }
    }

    #[test]
    fn malformed_or_unsupported_lines_are_ignored() {
        assert!(matches!(
            parse_monitor_line("{not json"),
            MonitorLine::Ignored(_)
        ));
        assert!(matches!(parse_monitor_line(""), MonitorLine::Ignored(_)));
        assert!(matches!(
            parse_monitor_line(r#"{"recordId":1,"eventId":1116,"timeUnixMs":1}"#),
            MonitorLine::Ignored(_)
        ));
        assert!(matches!(
            parse_monitor_line(r#"{"eventId":1000,"timeUnixMs":1}"#),
            MonitorLine::Ignored(_)
        ));
        assert!(matches!(
            parse_monitor_line(r#"{"recordId":1,"eventId":1000}"#),
            MonitorLine::Ignored(_)
        ));
    }

    #[test]
    fn initiator_handles_missing_domain() {
        let mut event = expect_event(FULL_START);
        event.domain = None;
        assert_eq!(event.initiator().as_deref(), Some("MohamadSM"));
        event.user = Some("  ".to_string());
        assert_eq!(event.initiator(), None);
    }
}
