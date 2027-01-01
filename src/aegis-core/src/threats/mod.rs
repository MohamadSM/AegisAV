pub mod types;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use serde::Deserialize;

use crate::defender::powershell::{run_fixed_script_with_limits, PsRunError};
use crate::error::{sanitize_message, CoreError};
use crate::log;
use crate::storage::{ScanHistoryStore, StorageError};
use types::*;

/// Defender's WMI provider can be very slow (minutes) and highly variable on systems with a
/// large detection history; the query runs in the background and its result is cached.
pub const THREATS_QUERY_TIMEOUT: Duration = Duration::from_secs(900);
pub const THREATS_STDOUT_CAP_BYTES: usize = 64 * 1024 * 1024;
const THREATS_STDERR_CAP_BYTES: usize = 16 * 1024;
pub const DEFAULT_THREATS_PAGE_LIMIT: usize = 50;
pub const MAX_THREATS_PAGE_LIMIT: usize = 200;
pub const MAX_THREATS_PAGE_OFFSET: i64 = 1_000_000;

/// Fixed, allowlisted, read-only threat snapshot script.
/// Compile-time constant: no user input is ever interpolated.
/// Defender's threat provider can take minutes on systems with large detection history.
pub const THREATS_SNAPSHOT_SCRIPT: &str = r#"
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
function Convert-ToUnixMs($value) {
  if ($null -eq $value) { return $null }
  try {
    if ($value -is [datetime]) { return [DateTimeOffset]::new($value.ToUniversalTime()).ToUnixTimeMilliseconds() }
    $parsed = [DateTimeOffset]::MinValue
    if ([DateTimeOffset]::TryParse([string]$value, [ref]$parsed)) { return $parsed.ToUnixTimeMilliseconds() }
  } catch { }
  return $null
}
$ns = 'root/Microsoft/Windows/Defender'
$threats = @(Get-CimInstance -Namespace $ns -ClassName MSFT_MpThreat -ErrorAction Stop)
$detections = @(Get-CimInstance -Namespace $ns -ClassName MSFT_MpThreatDetection -ErrorAction Stop)
$threatItems = foreach ($t in $threats) {
  [pscustomobject]@{
    threatId = [long]$t.ThreatID
    threatName = [string]$t.ThreatName
    severityId = [int]$t.SeverityID
    categoryId = [int]$t.CategoryID
    isActive = [bool]$t.IsActive
    didThreatExecute = [bool]$t.DidThreatExecute
    rollupStatus = [long]$t.RollupStatus
    typeId = [int]$t.TypeID
    resources = @($t.Resources | Where-Object { $null -ne $_ -and ([string]$_).Trim().Length -gt 0 } | ForEach-Object { [string]$_ })
  }
}
$detectionItems = foreach ($d in $detections) {
  [pscustomobject]@{
    detectionId = [string]$d.DetectionID
    threatId = [long]$d.ThreatID
    initialDetectionTimeUnixMs = (Convert-ToUnixMs $d.InitialDetectionTime)
    lastThreatStatusChangeUnixMs = (Convert-ToUnixMs $d.LastThreatStatusChangeTime)
    remediationTimeUnixMs = (Convert-ToUnixMs $d.RemediationTime)
    threatStatusId = [int]$d.ThreatStatusID
    cleaningActionId = [int]$d.CleaningActionID
    actionSuccess = [bool]$d.ActionSuccess
    detectionSourceTypeId = [int]$d.DetectionSourceTypeID
    currentExecutionStatusId = [int]$d.CurrentThreatExecutionStatusID
    additionalActionsBitmask = [long]$d.AdditionalActionsBitMask
    threatStatusErrorCode = [int]$d.ThreatStatusErrorCode
    amProductVersion = [string]$d.AMProductVersion
    processName = [string]$d.ProcessName
    domainUser = [string]$d.DomainUser
    resources = @($d.Resources | Where-Object { $null -ne $_ -and ([string]$_).Trim().Length -gt 0 } | ForEach-Object { [string]$_ })
  }
}
[pscustomobject]@{
  threats = @($threatItems)
  detections = @($detectionItems)
} | ConvertTo-Json -Compress -Depth 5
"#;

#[derive(Debug, Clone, Default)]
pub struct ThreatSnapshotData {
    pub threats: Vec<ThreatRecord>,
    pub detections: Vec<ThreatDetectionRecord>,
}

/// Source of threat data. Production uses the fixed Defender CIM script; tests inject fakes.
pub trait ThreatFetcher: Send + Sync {
    fn fetch(&self, shutdown: &AtomicBool) -> Result<ThreatSnapshotData, CoreError>;
}

pub struct CimThreatFetcher;

impl ThreatFetcher for CimThreatFetcher {
    fn fetch(&self, shutdown: &AtomicBool) -> Result<ThreatSnapshotData, CoreError> {
        if shutdown.load(Ordering::SeqCst) {
            return Err(CoreError::shutting_down());
        }
        let output = run_fixed_script_with_limits(
            THREATS_SNAPSHOT_SCRIPT,
            THREATS_QUERY_TIMEOUT,
            THREATS_STDOUT_CAP_BYTES,
            THREATS_STDERR_CAP_BYTES,
            shutdown,
        )
        .map_err(map_ps_error)?;
        if !output.success {
            let detail = sanitize_message(output.stderr.trim(), 300);
            let detail = if detail.is_empty() {
                "PowerShell exited with an error.".to_string()
            } else {
                detail
            };
            log::warn("threats_query_failed", "source=MSFT_MpThreat");
            return Err(CoreError::defender_unavailable(format!(
                "Windows Defender threat query failed: {detail}"
            )));
        }
        parse_snapshot_json(output.stdout.trim()).map_err(CoreError::defender_unavailable)
    }
}

fn map_ps_error(err: PsRunError) -> CoreError {
    match err {
        PsRunError::Timeout => CoreError::timeout(format!(
            "Defender threat query timed out after {} seconds.",
            THREATS_QUERY_TIMEOUT.as_secs()
        )),
        PsRunError::Cancelled => CoreError::shutting_down(),
        PsRunError::Spawn(msg) => CoreError::defender_unavailable(format!(
            "Could not start PowerShell: {}",
            sanitize_message(&msg, 200)
        )),
        PsRunError::Io(msg) => CoreError::defender_unavailable(format!(
            "PowerShell process error: {}",
            sanitize_message(&msg, 200)
        )),
    }
}

fn de_vec_or_single<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany<T> {
        Many(Vec<T>),
        One(T),
    }
    let value = Option::<OneOrMany<T>>::deserialize(deserializer)?;
    Ok(match value {
        None => Vec::new(),
        Some(OneOrMany::Many(items)) => items,
        Some(OneOrMany::One(item)) => vec![item],
    })
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawSnapshot {
    #[serde(default, deserialize_with = "de_vec_or_single")]
    threats: Vec<RawThreat>,
    #[serde(default, deserialize_with = "de_vec_or_single")]
    detections: Vec<RawDetection>,
}

/// Accepts a string, an array of strings, nested arrays, or null and flattens them.
fn de_resources<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    fn collect(value: &serde_json::Value, out: &mut Vec<String>) {
        match value {
            serde_json::Value::String(text) => {
                let trimmed = text.trim();
                if !trimmed.is_empty() {
                    out.push(trimmed.to_string());
                }
            }
            serde_json::Value::Array(items) => {
                for item in items {
                    collect(item, out);
                }
            }
            _ => {}
        }
    }
    let value = Option::<serde_json::Value>::deserialize(deserializer)?;
    let mut out = Vec::new();
    if let Some(value) = value {
        collect(&value, &mut out);
    }
    Ok(out)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawThreat {
    #[serde(default)]
    threat_id: Option<i64>,
    #[serde(default)]
    threat_name: Option<String>,
    #[serde(default)]
    severity_id: Option<i64>,
    #[serde(default)]
    category_id: Option<i64>,
    #[serde(default)]
    is_active: Option<bool>,
    #[serde(default)]
    did_threat_execute: Option<bool>,
    #[serde(default)]
    rollup_status: Option<i64>,
    #[serde(default)]
    type_id: Option<i64>,
    #[serde(default, deserialize_with = "de_resources")]
    resources: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawDetection {
    #[serde(default)]
    detection_id: Option<String>,
    #[serde(default)]
    threat_id: Option<i64>,
    #[serde(default)]
    initial_detection_time_unix_ms: Option<i64>,
    #[serde(default)]
    last_threat_status_change_unix_ms: Option<i64>,
    #[serde(default)]
    remediation_time_unix_ms: Option<i64>,
    #[serde(default)]
    threat_status_id: Option<i64>,
    #[serde(default)]
    cleaning_action_id: Option<i64>,
    #[serde(default)]
    action_success: Option<bool>,
    #[serde(default)]
    detection_source_type_id: Option<i64>,
    #[serde(default)]
    current_execution_status_id: Option<i64>,
    #[serde(default)]
    additional_actions_bitmask: Option<i64>,
    #[serde(default)]
    threat_status_error_code: Option<i64>,
    #[serde(default)]
    am_product_version: Option<String>,
    #[serde(default)]
    process_name: Option<String>,
    #[serde(default)]
    domain_user: Option<String>,
    #[serde(default, deserialize_with = "de_resources")]
    resources: Vec<String>,
}

fn clean(value: Option<String>) -> Option<String> {
    let trimmed = value?;
    let trimmed = trimmed.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn normalize_resources(resources: Vec<String>) -> Vec<String> {
    resources
        .into_iter()
        .map(|r| r.trim().to_string())
        .filter(|r| !r.is_empty())
        .collect()
}

pub fn parse_snapshot_json(text: &str) -> Result<ThreatSnapshotData, String> {
    let raw: RawSnapshot = serde_json::from_str(text)
        .map_err(|_| "Windows Defender returned an unexpected threat response.".to_string())?;
    // Defender's provider can return duplicate rows for the same ThreatID/DetectionID on systems
    // with large histories; keep the latest row and merge file resources.
    let mut threats: std::collections::HashMap<i64, ThreatRecord> =
        std::collections::HashMap::new();
    for item in raw.threats {
        let Some(threat_id) = item.threat_id else {
            continue;
        };
        let severity_id = item.severity_id.unwrap_or(0);
        let new_resources = normalize_resources(item.resources);
        let new_name = clean(item.threat_name).unwrap_or_default();
        match threats.get_mut(&threat_id) {
            Some(existing) => {
                if !new_name.is_empty() {
                    existing.threat_name = new_name;
                }
                existing.severity = ThreatSeverity::from_id(severity_id);
                existing.severity_id = severity_id;
                existing.category_id = item.category_id.unwrap_or(0);
                existing.is_active = item.is_active.unwrap_or(false);
                existing.did_threat_execute = item.did_threat_execute.unwrap_or(false);
                existing.rollup_status = item.rollup_status.unwrap_or(0);
                existing.type_id = item.type_id.unwrap_or(0);
                for resource in new_resources {
                    if !existing.resources.contains(&resource) {
                        existing.resources.push(resource);
                    }
                }
            }
            None => {
                threats.insert(
                    threat_id,
                    ThreatRecord {
                        threat_id,
                        threat_name: new_name,
                        severity: ThreatSeverity::from_id(severity_id),
                        severity_id,
                        category_id: item.category_id.unwrap_or(0),
                        is_active: item.is_active.unwrap_or(false),
                        did_threat_execute: item.did_threat_execute.unwrap_or(false),
                        rollup_status: item.rollup_status.unwrap_or(0),
                        type_id: item.type_id.unwrap_or(0),
                        resources: new_resources,
                        detection_count: 0,
                    },
                );
            }
        }
    }
    let mut detections: std::collections::HashMap<String, ThreatDetectionRecord> =
        std::collections::HashMap::new();
    for item in raw.detections {
        let Some(detection_id) = clean(item.detection_id) else {
            continue;
        };
        let Some(threat_id) = item.threat_id else {
            continue;
        };
        let key = detection_id.to_ascii_uppercase();
        detections.insert(
            key,
            ThreatDetectionRecord {
                detection_id,
                threat_id,
                threat_name: None,
                initial_detection_unix_ms: item.initial_detection_time_unix_ms,
                last_status_change_unix_ms: item.last_threat_status_change_unix_ms,
                remediation_unix_ms: item.remediation_time_unix_ms,
                threat_status_id: item.threat_status_id.unwrap_or(0),
                cleaning_action_id: item.cleaning_action_id.unwrap_or(0),
                action_success: item.action_success.unwrap_or(false),
                detection_source_type_id: item.detection_source_type_id.unwrap_or(0),
                current_execution_status_id: item.current_execution_status_id.unwrap_or(0),
                additional_actions_bitmask: item.additional_actions_bitmask.unwrap_or(0),
                threat_status_error_code: item.threat_status_error_code.unwrap_or(0),
                am_product_version: clean(item.am_product_version),
                process_name: clean(item.process_name),
                domain_user: clean(item.domain_user),
                resources: normalize_resources(item.resources),
            },
        );
    }
    Ok(ThreatSnapshotData {
        threats: threats.into_values().collect(),
        detections: detections.into_values().collect(),
    })
}

struct State {
    refresh_state: ThreatRefreshState,
    refresh_started_at_unix_ms: Option<i64>,
    last_error: Option<String>,
    loaded: bool,
    captured_at_unix_ms: Option<i64>,
    refresh_duration_ms: Option<i64>,
    summary: ThreatSummary,
}

fn status_locked(state: &State) -> ThreatsStatus {
    ThreatsStatus {
        loaded: state.loaded,
        captured_at_unix_ms: state.captured_at_unix_ms,
        refresh_state: state.refresh_state,
        refresh_started_at_unix_ms: state.refresh_started_at_unix_ms,
        last_error: state.last_error.clone(),
        refresh_duration_ms: state.refresh_duration_ms,
        summary: state.summary.clone(),
    }
}

/// Cached Defender threat snapshot with slow background refresh.
pub struct ThreatService {
    store: Option<Arc<ScanHistoryStore>>,
    fetcher: Arc<dyn ThreatFetcher>,
    shutdown: Arc<AtomicBool>,
    on_status: Arc<dyn Fn(ThreatsStatus) + Send + Sync>,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    state: Mutex<State>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl ThreatService {
    pub fn new(
        store: Option<Arc<ScanHistoryStore>>,
        fetcher: Arc<dyn ThreatFetcher>,
        shutdown: Arc<AtomicBool>,
        on_status: Arc<dyn Fn(ThreatsStatus) + Send + Sync>,
        clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    ) -> Arc<Self> {
        let (loaded, captured, duration, summary) = match &store {
            Some(store) => match store.threat_snapshot_meta() {
                Ok(Some(meta)) => (
                    true,
                    Some(meta.captured_at_unix_ms),
                    Some(meta.duration_ms),
                    meta.summary,
                ),
                Ok(None) => (false, None, None, ThreatSummary::default()),
                Err(err) => {
                    log::warn(
                        "threat_meta_read_failed",
                        &sanitize_message(&err.to_string(), 200),
                    );
                    (false, None, None, ThreatSummary::default())
                }
            },
            None => (false, None, None, ThreatSummary::default()),
        };
        Arc::new(Self {
            store,
            fetcher,
            shutdown,
            on_status,
            clock,
            state: Mutex::new(State {
                refresh_state: ThreatRefreshState::Idle,
                refresh_started_at_unix_ms: None,
                last_error: None,
                loaded,
                captured_at_unix_ms: captured,
                refresh_duration_ms: duration,
                summary,
            }),
            worker: Mutex::new(None),
        })
    }

    fn lock_state(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn overview(&self) -> ThreatOverview {
        let status = {
            let state = self.lock_state();
            status_locked(&state)
        };
        ThreatOverview {
            loaded: status.loaded,
            captured_at_unix_ms: status.captured_at_unix_ms,
            refresh_state: status.refresh_state,
            refresh_started_at_unix_ms: status.refresh_started_at_unix_ms,
            last_error: status.last_error,
            refresh_duration_ms: status.refresh_duration_ms,
            summary: status.summary,
            refresh_timeout_seconds: THREATS_QUERY_TIMEOUT.as_secs(),
        }
    }

    #[cfg(test)]
    pub fn status(&self) -> ThreatsStatus {
        let state = self.lock_state();
        status_locked(&state)
    }

    /// Starts a background snapshot refresh. Rejects with `busy` while one is running.
    pub fn request_refresh(self: &Arc<Self>) -> Result<ThreatsStatus, CoreError> {
        if self.shutdown.load(Ordering::SeqCst) {
            return Err(CoreError::shutting_down());
        }
        let Some(store) = self.store.clone() else {
            return Err(CoreError::storage_unavailable(
                "Threat data storage is not available.",
            ));
        };
        let started = (self.clock)();
        let mut state = self.lock_state();
        if state.refresh_state == ThreatRefreshState::Running {
            return Err(CoreError::busy("A threat data refresh is already running."));
        }
        state.refresh_state = ThreatRefreshState::Running;
        state.refresh_started_at_unix_ms = Some(started as i64);
        state.last_error = None;
        let status = status_locked(&state);
        let service = Arc::clone(self);
        let handle = thread::spawn(move || service.run_refresh(store, started));
        {
            let mut worker = self
                .worker
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(previous) = worker.take() {
                let _ = previous.join();
            }
            *worker = Some(handle);
        }
        drop(state);
        (self.on_status)(status.clone());
        Ok(status)
    }

    fn run_refresh(self: Arc<Self>, store: Arc<ScanHistoryStore>, started_ms: u64) {
        let result = if self.shutdown.load(Ordering::SeqCst) {
            Err(CoreError::shutting_down())
        } else {
            self.fetcher.fetch(&self.shutdown)
        };
        let finished_ms = (self.clock)();
        let duration_ms = finished_ms.saturating_sub(started_ms) as i64;
        let status = {
            let mut state = self.lock_state();
            state.refresh_duration_ms = Some(duration_ms);
            match result {
                Ok(data) => {
                    match store.replace_threat_snapshot(
                        &data.threats,
                        &data.detections,
                        finished_ms as i64,
                        duration_ms,
                    ) {
                        Ok(summary) => {
                            state.refresh_state = ThreatRefreshState::Idle;
                            state.loaded = true;
                            state.captured_at_unix_ms = Some(finished_ms as i64);
                            state.last_error = None;
                            state.summary = summary;
                        }
                        Err(err) => {
                            state.refresh_state = ThreatRefreshState::Failed;
                            state.last_error = Some(format!(
                                "Could not save threat data: {}",
                                sanitize_message(&err.to_string(), 200)
                            ));
                        }
                    }
                }
                Err(err) => {
                    state.refresh_state = ThreatRefreshState::Failed;
                    state.last_error = if self.shutdown.load(Ordering::SeqCst) {
                        Some("Threat data refresh was cancelled by shutdown.".to_string())
                    } else {
                        Some(sanitize_message(&err.message, 300))
                    };
                }
            }
            status_locked(&state)
        };
        if !self.shutdown.load(Ordering::SeqCst) {
            (self.on_status)(status);
        }
    }

    pub fn list_threats(
        &self,
        limit: Option<usize>,
        offset: Option<i64>,
        only_active: bool,
    ) -> Result<ThreatPage, CoreError> {
        let limit = limit.unwrap_or(DEFAULT_THREATS_PAGE_LIMIT);
        if !(1..=MAX_THREATS_PAGE_LIMIT).contains(&limit) {
            return Err(CoreError::invalid_params(format!(
                "'limit' must be between 1 and {MAX_THREATS_PAGE_LIMIT}."
            )));
        }
        let offset = offset.unwrap_or(0);
        if !(0..=MAX_THREATS_PAGE_OFFSET).contains(&offset) {
            return Err(CoreError::invalid_params(format!(
                "'offset' must be between 0 and {MAX_THREATS_PAGE_OFFSET}."
            )));
        }
        let store = self.store.as_ref().ok_or_else(storage_unavailable)?;
        let (items, total) = store
            .list_threats(limit, offset, only_active)
            .map_err(storage_error)?;
        let has_more = offset + (items.len() as i64) < total;
        let loaded = self.lock_state().loaded;
        Ok(ThreatPage {
            items,
            total,
            offset,
            limit: limit as i64,
            has_more,
            loaded,
        })
    }

    pub fn list_detections(
        &self,
        limit: Option<usize>,
        offset: Option<i64>,
        threat_id: Option<i64>,
    ) -> Result<ThreatDetectionPage, CoreError> {
        let limit = limit.unwrap_or(DEFAULT_THREATS_PAGE_LIMIT);
        if !(1..=MAX_THREATS_PAGE_LIMIT).contains(&limit) {
            return Err(CoreError::invalid_params(format!(
                "'limit' must be between 1 and {MAX_THREATS_PAGE_LIMIT}."
            )));
        }
        let offset = offset.unwrap_or(0);
        if !(0..=MAX_THREATS_PAGE_OFFSET).contains(&offset) {
            return Err(CoreError::invalid_params(format!(
                "'offset' must be between 0 and {MAX_THREATS_PAGE_OFFSET}."
            )));
        }
        if let Some(id) = threat_id {
            if id <= 0 {
                return Err(CoreError::invalid_params(
                    "'threatId' must be a positive integer.",
                ));
            }
        }
        let store = self.store.as_ref().ok_or_else(storage_unavailable)?;
        let (items, total) = store
            .list_threat_detections(limit, offset, threat_id)
            .map_err(storage_error)?;
        let has_more = offset + (items.len() as i64) < total;
        let loaded = self.lock_state().loaded;
        Ok(ThreatDetectionPage {
            items,
            total,
            offset,
            limit: limit as i64,
            has_more,
            loaded,
        })
    }

    /// Stops any running refresh worker (call after the shutdown flag is set).
    pub fn shutdown(&self) {
        let handle = {
            let mut worker = self
                .worker
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            worker.take()
        };
        if let Some(handle) = handle {
            let _ = handle.join();
        }
    }
}

fn storage_unavailable() -> CoreError {
    CoreError::storage_unavailable("Threat data storage is not available.")
}

fn storage_error(err: StorageError) -> CoreError {
    CoreError::storage_unavailable(format!(
        "Threat data is unavailable: {}",
        sanitize_message(&err.to_string(), 200)
    ))
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
