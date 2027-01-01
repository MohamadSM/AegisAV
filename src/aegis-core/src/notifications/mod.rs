use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::error::{sanitize_message, CoreError};
use crate::recovery::normalize_resource_path;
use crate::storage::ScanHistoryStore;
use crate::system::now_unix_ms;

pub const DEFAULT_FEED_LIMIT: usize = 50;
pub const MAX_FEED_LIMIT: usize = 100;
pub const MAX_FEED_OFFSET: i64 = 1_000_000;
const FEED_SCAN_CAP: usize = 200;
const FEED_DETECTION_CAP: usize = 200;
const FEED_ACTION_CAP: usize = 100;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NotificationItem {
    pub id: String,
    /// `detection` | `scan` | `action`
    pub kind: String,
    /// `critical` | `warning` | `info`
    pub severity: String,
    pub title: String,
    pub detail: String,
    pub timestamp_unix_ms: i64,
    #[serde(default)]
    pub threat_id: Option<i64>,
    #[serde(default)]
    pub file_verification: Option<String>,
    #[serde(default)]
    pub verification_detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NotificationFeed {
    pub generated_at_unix_ms: u64,
    pub items: Vec<NotificationItem>,
    pub total: i64,
    pub offset: i64,
    pub limit: i64,
    pub has_more: bool,
    pub notes: Vec<String>,
}

fn action_label(action_type: &str) -> &'static str {
    match action_type {
        "scan.start" => "Scan start",
        "scan.cancel" => "Scan cancel",
        "update.signatures" => "Signature update",
        "startup.disable" => "Startup entry disabled",
        "startup.restore" => "Startup entry restored",
        "app.repair" => "Application repair",
        _ => "Action",
    }
}

fn status_label(status: &str) -> &'static str {
    match status {
        "completed" => "completed",
        "stopped" => "stopped before completion",
        "failed" => "failed",
        "startFailed" => "failed to start",
        "interrupted" => "interrupted",
        _ => "finished",
    }
}

fn scan_type_label(scan_type: &str) -> &'static str {
    match scan_type {
        "quick" => "Quick scan",
        "full" => "Full scan",
        "custom" => "Custom scan",
        _ => "Scan",
    }
}

fn verify_file(resource: &str) -> Option<(String, String)> {
    let path = normalize_resource_path(resource)?;
    let present = std::path::Path::new(&path).is_file();
    if present {
        Some((
            "present".to_string(),
            format!("Current-file check: still present on disk: {path}"),
        ))
    } else {
        Some((
            "missing".to_string(),
            format!("Current-file check: no longer present on disk: {path}"),
        ))
    }
}

/// Correlates detections, scans, and actions into one reverse-chronological in-app feed with
/// current-file verification. Read-only; deduplicated by item id.
pub fn build_feed(
    store: &Arc<ScanHistoryStore>,
    limit: Option<usize>,
    offset: Option<i64>,
) -> Result<NotificationFeed, CoreError> {
    let limit = limit.unwrap_or(DEFAULT_FEED_LIMIT);
    if !(1..=MAX_FEED_LIMIT).contains(&limit) {
        return Err(CoreError::invalid_params(format!(
            "'limit' must be between 1 and {MAX_FEED_LIMIT}."
        )));
    }
    let offset = offset.unwrap_or(0);
    if !(0..=MAX_FEED_OFFSET).contains(&offset) {
        return Err(CoreError::invalid_params(format!(
            "'offset' must be between 0 and {MAX_FEED_OFFSET}."
        )));
    }

    let mut items: Vec<NotificationItem> = Vec::new();

    let (detections, _) = store
        .list_threat_detections(FEED_DETECTION_CAP, 0, None)
        .map_err(|err| CoreError::storage_unavailable(sanitize_message(&err.to_string(), 180)))?;
    for detection in detections {
        let name = detection
            .threat_name
            .clone()
            .unwrap_or_else(|| format!("Unknown threat (ID {})", detection.threat_id));
        let timestamp = detection
            .initial_detection_unix_ms
            .or(detection.last_status_change_unix_ms)
            .unwrap_or(0);
        let mut detail = format!(
            "Defender action ID {} · status ID {} · action success: {}",
            detection.cleaning_action_id, detection.threat_status_id, detection.action_success
        );
        if let Some(first) = detection.resources.first() {
            detail.push_str(&format!(" · resource: {first}"));
        }
        items.push(NotificationItem {
            id: format!("detection:{}", detection.detection_id),
            kind: "detection".to_string(),
            severity: if detection.action_success {
                "info"
            } else {
                "warning"
            }
            .to_string(),
            title: format!("Defender detection: {name}"),
            detail,
            timestamp_unix_ms: timestamp,
            threat_id: Some(detection.threat_id),
            file_verification: None,
            verification_detail: None,
        });
    }

    let (scans, _) = store
        .list_history(FEED_SCAN_CAP, None)
        .map_err(|err| CoreError::storage_unavailable(sanitize_message(&err.to_string(), 180)))?;
    for scan in scans {
        let timestamp = scan
            .ended_at_unix_ms
            .or(scan.started_at_unix_ms)
            .unwrap_or(0);
        let mut detail = format!("Source: {}", scan.source.as_str());
        if let Some(initiator) = &scan.initiator {
            detail.push_str(&format!(" · {initiator}"));
        }
        if let Some(stop) = &scan.stop_reason {
            detail.push_str(&format!(" · {stop}"));
        }
        if let Some(error) = scan.error_message.as_ref().or(scan.error_code.as_ref()) {
            detail.push_str(&format!(" · {error}"));
        }
        let status = scan.status.as_str();
        items.push(NotificationItem {
            id: format!(
                "scan:{}",
                scan.scan_id
                    .clone()
                    .unwrap_or_else(|| format!("row-{}", scan.id))
            ),
            kind: "scan".to_string(),
            severity: if status == "failed" || status == "startFailed" {
                "warning"
            } else {
                "info"
            }
            .to_string(),
            title: format!(
                "{} {}",
                scan_type_label(scan.scan_type.as_str()),
                status_label(status)
            ),
            detail,
            timestamp_unix_ms: timestamp,
            threat_id: None,
            file_verification: None,
            verification_detail: None,
        });
    }

    let (actions, _) = store
        .list_actions(FEED_ACTION_CAP, 0, None)
        .map_err(|err| CoreError::storage_unavailable(sanitize_message(&err.to_string(), 180)))?;
    for action in actions {
        let timestamp = action
            .completed_at_unix_ms
            .unwrap_or(action.requested_at_unix_ms);
        let target = action
            .target
            .as_deref()
            .map(|t| format!(" · {t}"))
            .unwrap_or_default();
        let mut detail = action.outcome.clone().unwrap_or_default();
        if detail.is_empty() {
            detail = format!("Status: {}", action.status.as_str());
        }
        if let Some(code) = &action.error_code {
            detail.push_str(&format!(" (error: {code})"));
        }
        let status = action.status.as_str();
        items.push(NotificationItem {
            id: format!("action:{}", action.id),
            kind: "action".to_string(),
            severity: match status {
                "failed" => "warning",
                _ => "info",
            }
            .to_string(),
            title: format!("{}{}", action_label(&action.action_type), target),
            detail,
            timestamp_unix_ms: timestamp,
            threat_id: None,
            file_verification: None,
            verification_detail: None,
        });
    }

    // Deduplicate by id, newest first, with a deterministic tie-breaker.
    items.sort_by(|a, b| {
        b.timestamp_unix_ms
            .cmp(&a.timestamp_unix_ms)
            .then_with(|| b.id.cmp(&a.id))
    });
    let mut seen = std::collections::HashSet::new();
    items.retain(|item| seen.insert(item.id.clone()));

    let total = items.len();
    let start = (offset as usize).min(total);
    let end = (start + limit).min(total);
    let mut page: Vec<NotificationItem> = items[start..end].to_vec();

    // Current-file verification runs only for the returned page (bounded work).
    for item in &mut page {
        if item.kind == "detection" {
            if let Some(prefix) = item.detail.split(" · resource: ").nth(1) {
                let resource = prefix.split(" · ").next().unwrap_or(prefix);
                if let Some((status, detail)) = verify_file(resource) {
                    item.file_verification = Some(status);
                    item.verification_detail = Some(detail);
                }
            }
        }
    }

    Ok(NotificationFeed {
        generated_at_unix_ms: now_unix_ms(),
        has_more: end < total,
        items: page,
        total: total as i64,
        offset,
        limit: limit as i64,
        notes: vec![
            "History correlates the most recent Defender detections, AegisAV scan history, and recorded actions into one local feed; no desktop notification or cloud service is used."
                .to_string(),
            "Current-file verification checks whether the referenced local path exists right now; it does not scan or modify the file."
                .to_string(),
        ],
    })
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
