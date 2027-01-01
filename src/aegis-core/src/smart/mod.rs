pub mod types;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, Weak};
use std::thread;

use crate::actions::types::{ActionStatus, ACTION_UPDATE_SIGNATURES};
use crate::actions::ActionLog;
use crate::defender::provider::{DefenderOverview, DefenderStatus};
use crate::error::{sanitize_message, CoreError};
use crate::log;
use crate::scan::elevation::{
    exit_code_message, ElevatedLauncher, HelperAction, LauncherCallback, LauncherEvent,
};
use crate::storage::ScanHistoryStore;
use crate::threats::ThreatService;
use types::*;

pub type OverviewProvider = Arc<dyn Fn(bool) -> Result<DefenderOverview, CoreError> + Send + Sync>;

pub struct SmartServiceConfig {
    pub store: Option<Arc<ScanHistoryStore>>,
    pub threats: Arc<ThreatService>,
    pub launcher: Arc<dyn ElevatedLauncher>,
    pub action_log: Arc<ActionLog>,
    pub overview_provider: OverviewProvider,
    pub shutdown: Arc<AtomicBool>,
    pub clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    pub on_update_status: Arc<dyn Fn(SignatureUpdateStatus) + Send + Sync>,
}

struct UpdateState {
    status: SignatureUpdateStatus,
    action_id: Option<i64>,
}

/// Transparent health assessment + consented signature-update orchestration with verification.
pub struct SmartService {
    config: SmartServiceConfig,
    update: Mutex<UpdateState>,
    self_ref: OnceLock<Weak<SmartService>>,
}

impl SmartService {
    pub fn new(config: SmartServiceConfig) -> Arc<Self> {
        let service = Arc::new(Self {
            config,
            update: Mutex::new(UpdateState {
                status: SignatureUpdateStatus::default(),
                action_id: None,
            }),
            self_ref: OnceLock::new(),
        });
        let _ = service.self_ref.set(Arc::downgrade(&service));
        service
    }

    fn lock_update(&self) -> MutexGuard<'_, UpdateState> {
        self.update
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn get_update_status(&self) -> SignatureUpdateStatus {
        self.lock_update().status.clone()
    }

    // ----- Health assessment -----

    pub fn get_health(&self) -> SmartHealth {
        let now = (self.config.clock)();
        let overview_result = (self.config.overview_provider)(false);
        let (overview_available, overview_error, overview) = match overview_result {
            Ok(overview) => (true, None, Some(overview)),
            Err(err) => {
                let message = sanitize_message(&err.message, 200);
                (false, Some(message), None)
            }
        };
        let threat_status = self.config.threats.overview();
        let threats_loaded = threat_status.loaded;
        let summary = threat_status.summary.clone();
        let (unresolved_threats, unresolved_total) = if threats_loaded {
            match &self.config.store {
                Some(store) => match store.list_unresolved_threats(10) {
                    Ok((items, total)) => (items, total),
                    Err(err) => {
                        log::warn(
                            "unresolved_threats_query_failed",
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

        let factors = vec![
            evaluate_realtime(overview.as_ref().map(|o| &o.status), &overview_error),
            evaluate_active_threats(threats_loaded, &summary),
            evaluate_signatures(overview.as_ref().map(|o| &o.status), &overview_error),
            evaluate_tamper(overview.as_ref().map(|o| &o.status), &overview_error),
            evaluate_running_mode(overview.as_ref().map(|o| &o.status), &overview_error),
            evaluate_quick_scan(overview.as_ref().map(|o| &o.status), &overview_error),
            evaluate_full_scan(overview.as_ref().map(|o| &o.status), &overview_error),
        ];

        let score: i64 = factors.iter().map(|f| f.earned).sum::<i64>().clamp(0, 100);
        let critical_fail = factors.iter().any(|f| {
            f.status == HealthFactorStatus::Fail
                && matches!(
                    f.id.as_str(),
                    "realtime_protection" | "signatures" | "active_threats"
                )
        });
        let any_issue = factors.iter().any(|f| {
            matches!(
                f.status,
                HealthFactorStatus::Warn | HealthFactorStatus::Fail
            )
        });
        let band = if critical_fail || score < 60 {
            "at_risk"
        } else if score >= 85 && !any_issue {
            "healthy"
        } else {
            "attention"
        };

        let recommendations = build_recommendations(
            &factors,
            overview.as_ref().map(|o| &o.status),
            overview_available,
            threats_loaded,
            &summary,
        );

        SmartHealth {
            generated_at_unix_ms: now,
            score,
            band: band.to_string(),
            overview_available,
            overview_error,
            threats_snapshot_loaded: threats_loaded,
            factors,
            recommendations,
            unresolved_threats,
            unresolved_threats_total: unresolved_total,
        }
    }

    // ----- Signature update orchestration -----

    pub fn request_update(self: &Arc<Self>) -> Result<SignatureUpdateStatus, CoreError> {
        if self.config.shutdown.load(Ordering::SeqCst) {
            return Err(CoreError::shutting_down());
        }
        let now = (self.config.clock)();
        let status = {
            let mut state = self.lock_update();
            if state.status.phase != SignatureUpdatePhase::Idle {
                return Err(CoreError::busy(
                    "A signature update is already in progress.",
                ));
            }
            let action_id = self.config.action_log.begin(
                ACTION_UPDATE_SIGNATURES,
                Some("signatures"),
                false,
                None,
            );
            state.action_id = action_id;
            state.status = SignatureUpdateStatus {
                phase: SignatureUpdatePhase::RequestingApproval,
                started_at_unix_ms: Some(now),
                finished_at_unix_ms: None,
                before: None,
                after: None,
                verified: None,
                message: "Preparing the signature update and requesting Windows approval…"
                    .to_string(),
                last_error: None,
            };
            state.status.clone()
        };
        (self.config.on_update_status)(status.clone());
        let service = Arc::clone(self);
        thread::spawn(move || service.prepare_and_launch());
        Ok(status)
    }

    fn prepare_and_launch(self: Arc<Self>) {
        let before = (self.config.overview_provider)(false)
            .ok()
            .map(|overview| signature_info(&overview.status));
        let status = {
            let mut state = self.lock_update();
            if state.status.phase != SignatureUpdatePhase::RequestingApproval {
                return;
            }
            state.status.before = before;
            state.status.message = "Waiting for Windows approval (UAC)…".to_string();
            state.status.clone()
        };
        (self.config.on_update_status)(status);

        if self.config.shutdown.load(Ordering::SeqCst) {
            self.complete_declined(
                "Core is shutting down. Signatures were not updated.",
                "shutting_down",
            );
            return;
        }
        let weak = self
            .self_ref
            .get()
            .cloned()
            .unwrap_or_else(|| Arc::downgrade(&self));
        let callback: LauncherCallback = Arc::new(move |action, event| {
            if let Some(service) = weak.upgrade() {
                service.handle_launcher_event(action, event);
            }
        });
        self.config
            .launcher
            .launch(HelperAction::UpdateSignatures, callback);
    }

    pub(crate) fn handle_launcher_event(&self, action: HelperAction, event: LauncherEvent) {
        if action != HelperAction::UpdateSignatures {
            return;
        }
        let phase = self.lock_update().status.phase;
        match event {
            LauncherEvent::LaunchAccepted => {
                if phase == SignatureUpdatePhase::RequestingApproval {
                    let status = {
                        let mut state = self.lock_update();
                        state.status.phase = SignatureUpdatePhase::Updating;
                        state.status.message =
                            "Windows approved elevation; Windows Defender is updating signatures…"
                                .to_string();
                        state.status.clone()
                    };
                    (self.config.on_update_status)(status);
                }
            }
            LauncherEvent::LaunchCancelled => {
                if matches!(
                    phase,
                    SignatureUpdatePhase::RequestingApproval | SignatureUpdatePhase::Updating
                ) {
                    self.complete_declined(
                        "Windows elevation was cancelled. Signatures were not updated.",
                        "elevation_cancelled",
                    );
                }
            }
            LauncherEvent::LaunchFailed(message) => {
                if matches!(
                    phase,
                    SignatureUpdatePhase::RequestingApproval | SignatureUpdatePhase::Updating
                ) {
                    let detail = sanitize_message(&message, 240);
                    let status = {
                        let mut state = self.lock_update();
                        let now = (self.config.clock)();
                        state.status.phase = SignatureUpdatePhase::Idle;
                        state.status.finished_at_unix_ms = Some(now);
                        state.status.message =
                            "Windows elevation failed. Signatures were not updated.".to_string();
                        state.status.last_error = Some(detail);
                        state.status.verified = None;
                        let status = state.status.clone();
                        let action_id = state.action_id.take();
                        drop(state);
                        self.config.action_log.finish(
                            action_id,
                            ActionStatus::Failed,
                            Some(&status.message),
                            Some("elevation_failed"),
                        );
                        status
                    };
                    (self.config.on_update_status)(status);
                }
            }
            LauncherEvent::HelperExited(code) => {
                if !matches!(
                    phase,
                    SignatureUpdatePhase::RequestingApproval | SignatureUpdatePhase::Updating
                ) {
                    return;
                }
                if code != 0 {
                    let mapped = exit_code_message(HelperAction::UpdateSignatures, code);
                    let status = {
                        let mut state = self.lock_update();
                        let now = (self.config.clock)();
                        state.status.phase = SignatureUpdatePhase::Idle;
                        state.status.finished_at_unix_ms = Some(now);
                        state.status.message = format!("Signature update failed: {mapped}");
                        state.status.last_error = Some(mapped);
                        state.status.verified = None;
                        let status = state.status.clone();
                        let action_id = state.action_id.take();
                        drop(state);
                        self.config.action_log.finish(
                            action_id,
                            ActionStatus::Failed,
                            Some(&status.message),
                            Some(&format!("helper_exit_{code}")),
                        );
                        status
                    };
                    (self.config.on_update_status)(status);
                    return;
                }
                let (before, status) = {
                    let mut state = self.lock_update();
                    state.status.phase = SignatureUpdatePhase::Verifying;
                    state.status.message =
                        "Update command completed; verifying signature state with Defender…"
                            .to_string();
                    (state.status.before.clone(), state.status.clone())
                };
                (self.config.on_update_status)(status);
                match self.self_ref.get().and_then(Weak::upgrade) {
                    Some(service) => {
                        thread::spawn(move || service.verify_after_update(before));
                    }
                    None => {
                        self.complete_verification_failed(
                            None,
                            "Core is shutting down before verification.".to_string(),
                        );
                    }
                }
            }
        }
    }

    fn complete_declined(&self, message: &str, error_code: &str) {
        let now = (self.config.clock)();
        let status = {
            let mut state = self.lock_update();
            state.status.phase = SignatureUpdatePhase::Idle;
            state.status.finished_at_unix_ms = Some(now);
            state.status.message = message.to_string();
            state.status.verified = None;
            let status = state.status.clone();
            let action_id = state.action_id.take();
            drop(state);
            self.config.action_log.finish(
                action_id,
                ActionStatus::Declined,
                Some(message),
                Some(error_code),
            );
            status
        };
        (self.config.on_update_status)(status);
    }

    fn complete_verification_failed(&self, verified: Option<bool>, message: String) {
        let now = (self.config.clock)();
        let status = {
            let mut state = self.lock_update();
            state.status.phase = SignatureUpdatePhase::Idle;
            state.status.finished_at_unix_ms = Some(now);
            state.status.verified = verified;
            state.status.last_error = Some(message.clone());
            state.status.message = message.clone();
            let status = state.status.clone();
            let action_id = state.action_id.take();
            drop(state);
            self.config
                .action_log
                .finish(action_id, ActionStatus::Succeeded, Some(&message), None);
            status
        };
        (self.config.on_update_status)(status);
    }

    fn verify_after_update(&self, before: Option<SignatureInfo>) {
        let result = (self.config.overview_provider)(true);
        let after = result.as_ref().ok().map(|o| signature_info(&o.status));
        let verified = verification_result(&before, &after);
        let now = (self.config.clock)();
        let (message, last_error, action_status) = match &result {
            Ok(_) => {
                let after_info = after.as_ref();
                let after_version = after_info
                    .and_then(|a| a.version.clone())
                    .unwrap_or_else(|| "unknown".to_string());
                let after_age = after_info
                    .and_then(|a| a.age_days)
                    .map(|d| format!("{d} day(s)"))
                    .unwrap_or_else(|| "unknown age".to_string());
                match (&before, verified) {
                    (Some(b), Some(true)) => (
                        format!(
                            "Signatures updated and verified: {} → {} (age {}).",
                            b.version.clone().unwrap_or_else(|| "unknown".to_string()),
                            after_version,
                            after_age
                        ),
                        None,
                        ActionStatus::Succeeded,
                    ),
                    (Some(b), Some(false)) => (
                        format!(
                            "Update command completed, but Defender still reports {} (age {}). Signatures may already have been current.",
                            b.version.clone().unwrap_or_else(|| "unknown".to_string()),
                            after_age
                        ),
                        None,
                        ActionStatus::Succeeded,
                    ),
                    (None, _) => (
                        format!(
                            "Update command completed. Defender reports {} (age {}); no before-state was captured to compare.",
                            after_version, after_age
                        ),
                        None,
                        ActionStatus::Succeeded,
                    ),
                    (Some(_), None) => (
                        "Update command completed and Defender reports a signature state.".to_string(),
                        None,
                        ActionStatus::Succeeded,
                    ),
                }
            }
            Err(err) => {
                let detail = sanitize_message(&err.message, 220);
                (
                    format!(
                        "Update command completed, but verification with Defender failed: {detail}"
                    ),
                    Some(detail),
                    ActionStatus::Succeeded,
                )
            }
        };
        let status = {
            let mut state = self.lock_update();
            state.status.phase = SignatureUpdatePhase::Idle;
            state.status.finished_at_unix_ms = Some(now);
            state.status.after = after.clone();
            state.status.verified = verified;
            state.status.message = message.clone();
            state.status.last_error = last_error.clone();
            let status = state.status.clone();
            let action_id = state.action_id.take();
            drop(state);
            self.config
                .action_log
                .finish(action_id, action_status, Some(&message), None);
            status
        };
        (self.config.on_update_status)(status);
    }
}

fn signature_info(status: &DefenderStatus) -> SignatureInfo {
    let version = status.antivirus_signature_version.trim();
    SignatureInfo {
        version: if version.is_empty() {
            None
        } else {
            Some(version.to_string())
        },
        last_updated_iso: status.antivirus_signature_last_updated.clone(),
        age_days: Some(status.antivirus_signature_age),
        out_of_date: Some(status.defender_signatures_out_of_date),
    }
}

fn verification_result(
    before: &Option<SignatureInfo>,
    after: &Option<SignatureInfo>,
) -> Option<bool> {
    let (Some(b), Some(a)) = (before, after) else {
        return None;
    };
    if b.version.is_none() && b.last_updated_iso.is_none() {
        return None;
    }
    Some(b.version != a.version || b.last_updated_iso != a.last_updated_iso)
}

fn factor(
    id: &str,
    title: &str,
    weight: i64,
    status: HealthFactorStatus,
    detail: String,
) -> HealthFactor {
    let earned = match status {
        HealthFactorStatus::Pass => weight,
        HealthFactorStatus::Warn => weight / 2,
        HealthFactorStatus::Fail | HealthFactorStatus::Unknown => 0,
    };
    HealthFactor {
        id: id.to_string(),
        title: title.to_string(),
        status,
        weight,
        earned,
        detail,
    }
}

fn overview_unavailable_detail(overview_error: &Option<String>) -> String {
    match overview_error {
        Some(err) => format!("Defender status could not be read: {err}"),
        None => "Defender status could not be read.".to_string(),
    }
}

fn evaluate_realtime(status: Option<&DefenderStatus>, error: &Option<String>) -> HealthFactor {
    let Some(status) = status else {
        return factor(
            "realtime_protection",
            "Real-time protection",
            25,
            HealthFactorStatus::Unknown,
            overview_unavailable_detail(error),
        );
    };
    if status.am_service_enabled && status.antivirus_enabled && status.real_time_protection_enabled
    {
        factor(
            "realtime_protection",
            "Real-time protection",
            25,
            HealthFactorStatus::Pass,
            "Defender service, antivirus engine, and real-time protection are enabled.".to_string(),
        )
    } else {
        factor(
            "realtime_protection",
            "Real-time protection",
            25,
            HealthFactorStatus::Fail,
            format!(
                "Defender reports: service running={}, antivirus enabled={}, real-time protection={}.",
                status.am_service_enabled, status.antivirus_enabled, status.real_time_protection_enabled
            ),
        )
    }
}

fn evaluate_active_threats(
    loaded: bool,
    summary: &crate::threats::types::ThreatSummary,
) -> HealthFactor {
    if !loaded {
        return factor(
            "active_threats",
            "Threats and remediation",
            20,
            HealthFactorStatus::Unknown,
            "The Defender threat snapshot has not been loaded yet. Load threat data in Threat Center to assess active threats.".to_string(),
        );
    }
    if summary.active_threats > 0 {
        return factor(
            "active_threats",
            "Threats and remediation",
            20,
            HealthFactorStatus::Fail,
            format!(
                "{} active threat(s) reported in the saved Defender snapshot. Open Windows Security to review remediation.",
                summary.active_threats
            ),
        );
    }
    if summary.failed_actions > 0 {
        return factor(
            "active_threats",
            "Threats and remediation",
            20,
            HealthFactorStatus::Warn,
            format!(
                "No active threats reported, but {} detection(s) report an action that did not succeed. Review them in Threat Center.",
                summary.failed_actions
            ),
        );
    }
    factor(
        "active_threats",
        "Threats and remediation",
        20,
        HealthFactorStatus::Pass,
        format!(
            "Saved snapshot reports no active threats and no failed actions ({} threats, {} detections).",
            summary.threats_total, summary.detections_total
        ),
    )
}

fn evaluate_signatures(status: Option<&DefenderStatus>, error: &Option<String>) -> HealthFactor {
    let Some(status) = status else {
        return factor(
            "signatures",
            "Security intelligence",
            20,
            HealthFactorStatus::Unknown,
            overview_unavailable_detail(error),
        );
    };
    let version = if status.antivirus_signature_version.trim().is_empty() {
        "unknown".to_string()
    } else {
        status.antivirus_signature_version.clone()
    };
    let age = status.antivirus_signature_age;
    if status.defender_signatures_out_of_date {
        return factor(
            "signatures",
            "Security intelligence",
            20,
            HealthFactorStatus::Fail,
            format!("Defender reports security intelligence is out of date (version {version}, age {age} day(s))."),
        );
    }
    if age > 7 {
        return factor(
            "signatures",
            "Security intelligence",
            20,
            HealthFactorStatus::Fail,
            format!("Security intelligence {version} is {age} day(s) old."),
        );
    }
    if age > 2 {
        return factor(
            "signatures",
            "Security intelligence",
            20,
            HealthFactorStatus::Warn,
            format!("Security intelligence {version} is {age} day(s) old; consider updating."),
        );
    }
    factor(
        "signatures",
        "Security intelligence",
        20,
        HealthFactorStatus::Pass,
        format!("Security intelligence {version} is current (age {age} day(s))."),
    )
}

fn evaluate_tamper(status: Option<&DefenderStatus>, error: &Option<String>) -> HealthFactor {
    let Some(status) = status else {
        return factor(
            "tamper",
            "Tamper protection",
            10,
            HealthFactorStatus::Unknown,
            overview_unavailable_detail(error),
        );
    };
    match status.is_tamper_protected {
        Some(true) => factor(
            "tamper",
            "Tamper protection",
            10,
            HealthFactorStatus::Pass,
            format!(
                "Tamper protection is on{}.",
                status
                    .tamper_protection_source
                    .as_deref()
                    .map(|source| format!(" (source: {source})"))
                    .unwrap_or_default()
            ),
        ),
        Some(false) => factor(
            "tamper",
            "Tamper protection",
            10,
            HealthFactorStatus::Fail,
            "Defender reports tamper protection is off.".to_string(),
        ),
        None => factor(
            "tamper",
            "Tamper protection",
            10,
            HealthFactorStatus::Unknown,
            "This Defender version did not report tamper protection state.".to_string(),
        ),
    }
}

fn evaluate_running_mode(status: Option<&DefenderStatus>, error: &Option<String>) -> HealthFactor {
    let Some(status) = status else {
        return factor(
            "running_mode",
            "Defender running mode",
            5,
            HealthFactorStatus::Unknown,
            overview_unavailable_detail(error),
        );
    };
    match status.running_mode.as_deref() {
        Some(mode) if mode.eq_ignore_ascii_case("normal") => factor(
            "running_mode",
            "Defender running mode",
            5,
            HealthFactorStatus::Pass,
            "Defender is in Normal running mode.".to_string(),
        ),
        Some(mode) => factor(
            "running_mode",
            "Defender running mode",
            5,
            HealthFactorStatus::Warn,
            format!("Defender reports running mode: {mode}."),
        ),
        None => factor(
            "running_mode",
            "Defender running mode",
            5,
            HealthFactorStatus::Unknown,
            "This Defender version did not report a running mode.".to_string(),
        ),
    }
}

fn evaluate_quick_scan(status: Option<&DefenderStatus>, error: &Option<String>) -> HealthFactor {
    let Some(status) = status else {
        return factor(
            "quick_scan",
            "Quick scan recency",
            10,
            HealthFactorStatus::Unknown,
            overview_unavailable_detail(error),
        );
    };
    if status.quick_scan_overdue == Some(true) {
        return factor(
            "quick_scan",
            "Quick scan recency",
            10,
            HealthFactorStatus::Fail,
            "Defender reports the quick scan is overdue.".to_string(),
        );
    }
    match status.quick_scan_age {
        Some(age) if age <= 7 => factor(
            "quick_scan",
            "Quick scan recency",
            10,
            HealthFactorStatus::Pass,
            format!("Last quick scan was {age} day(s) ago."),
        ),
        Some(age) => factor(
            "quick_scan",
            "Quick scan recency",
            10,
            HealthFactorStatus::Fail,
            format!("Last quick scan was {age} day(s) ago."),
        ),
        None => {
            if status.quick_scan_end_time.is_some() || status.quick_scan_start_time.is_some() {
                factor(
                    "quick_scan",
                    "Quick scan recency",
                    10,
                    HealthFactorStatus::Pass,
                    "Defender reports a quick scan time; its age value is unavailable.".to_string(),
                )
            } else {
                factor(
                    "quick_scan",
                    "Quick scan recency",
                    10,
                    HealthFactorStatus::Warn,
                    "No quick scan has been reported by Defender.".to_string(),
                )
            }
        }
    }
}

fn evaluate_full_scan(status: Option<&DefenderStatus>, error: &Option<String>) -> HealthFactor {
    let Some(status) = status else {
        return factor(
            "full_scan",
            "Full scan recency",
            10,
            HealthFactorStatus::Unknown,
            overview_unavailable_detail(error),
        );
    };
    if status.full_scan_required {
        return factor(
            "full_scan",
            "Full scan recency",
            10,
            HealthFactorStatus::Warn,
            "Defender reports a full scan is required.".to_string(),
        );
    }
    if status.full_scan_overdue == Some(true) {
        return factor(
            "full_scan",
            "Full scan recency",
            10,
            HealthFactorStatus::Warn,
            "Defender reports the full scan is overdue.".to_string(),
        );
    }
    match status.full_scan_age {
        Some(age) if age <= 30 => factor(
            "full_scan",
            "Full scan recency",
            10,
            HealthFactorStatus::Pass,
            format!("Last full scan was {age} day(s) ago."),
        ),
        Some(age) => factor(
            "full_scan",
            "Full scan recency",
            10,
            HealthFactorStatus::Warn,
            format!("Last full scan was {age} day(s) ago."),
        ),
        None => {
            if status.full_scan_end_time.is_some() || status.full_scan_start_time.is_some() {
                factor(
                    "full_scan",
                    "Full scan recency",
                    10,
                    HealthFactorStatus::Pass,
                    "Defender reports a full scan time; its age value is unavailable.".to_string(),
                )
            } else {
                factor(
                    "full_scan",
                    "Full scan recency",
                    10,
                    HealthFactorStatus::Warn,
                    "No full scan has been reported by Defender.".to_string(),
                )
            }
        }
    }
}

fn build_recommendations(
    factors: &[HealthFactor],
    status: Option<&DefenderStatus>,
    overview_available: bool,
    threats_loaded: bool,
    summary: &crate::threats::types::ThreatSummary,
) -> Vec<SmartRecommendation> {
    let mut recs = Vec::new();
    let status_of = |id: &str| {
        factors
            .iter()
            .find(|f| f.id == id)
            .map(|f| f.status)
            .unwrap_or(HealthFactorStatus::Unknown)
    };
    if !overview_available {
        recs.push(SmartRecommendation {
            id: "status_unavailable".to_string(),
            title: "Defender status is unavailable".to_string(),
            detail: "AegisAV could not read Defender protection status. Open Windows Security to review it directly.".to_string(),
            kind: "open_windows_security".to_string(),
        });
    } else {
        if status_of("realtime_protection") == HealthFactorStatus::Fail {
            recs.push(SmartRecommendation {
                id: "protection_off".to_string(),
                title: "Real-time protection is not fully active".to_string(),
                detail: "Defender reports that protection is not fully enabled. Open Windows Security to review; AegisAV never changes Defender settings automatically.".to_string(),
                kind: "open_windows_security".to_string(),
            });
        }
        if summary.active_threats > 0 {
            recs.push(SmartRecommendation {
                id: "active_threats".to_string(),
                title: "Review active threats".to_string(),
                detail: format!(
                    "{} active threat(s) are reported in the saved Defender snapshot. Open Windows Security to review remediation, or inspect details in Threat Center.",
                    summary.active_threats
                ),
                kind: "open_windows_security".to_string(),
            });
        } else if threats_loaded && summary.failed_actions > 0 {
            recs.push(SmartRecommendation {
                id: "failed_actions".to_string(),
                title: "Review detections whose action did not succeed".to_string(),
                detail: format!(
                    "{} detection(s) report an unsuccessful remediation action. Review them in Threat Center; Windows Security performs any further remediation.",
                    summary.failed_actions
                ),
                kind: "open_windows_security".to_string(),
            });
        }
        if matches!(
            status_of("signatures"),
            HealthFactorStatus::Fail | HealthFactorStatus::Warn
        ) {
            let detail = match status {
                Some(s) => format!(
                    "Defender reports security intelligence {} (age {} day(s), out of date={}). You can update signatures from here; Windows will ask for approval.",
                    s.antivirus_signature_version, s.antivirus_signature_age, s.defender_signatures_out_of_date
                ),
                None => "Security intelligence needs attention; update signatures from here (Windows will ask for approval).".to_string(),
            };
            recs.push(SmartRecommendation {
                id: "update_signatures".to_string(),
                title: "Update security intelligence".to_string(),
                detail,
                kind: "update_signatures".to_string(),
            });
        }
        if matches!(
            status_of("quick_scan"),
            HealthFactorStatus::Fail | HealthFactorStatus::Warn
        ) {
            recs.push(SmartRecommendation {
                id: "quick_scan".to_string(),
                title: "Run a Quick Scan".to_string(),
                detail: "A quick scan checks common locations where malware commonly starts. Start it from the Scan page (asks for Windows approval).".to_string(),
                kind: "start_quick_scan".to_string(),
            });
        }
        if matches!(
            status_of("full_scan"),
            HealthFactorStatus::Warn | HealthFactorStatus::Fail
        ) {
            recs.push(SmartRecommendation {
                id: "full_scan".to_string(),
                title: "Run a Full Scan when convenient".to_string(),
                detail: "Defender indicates a full scan is overdue or required. A full scan can take hours; start it from the Scan page when convenient.".to_string(),
                kind: "start_full_scan".to_string(),
            });
        }
    }
    if !threats_loaded {
        recs.push(SmartRecommendation {
            id: "load_threat_data".to_string(),
            title: "Load Defender threat data".to_string(),
            detail: "The threat snapshot has not been loaded yet, so active-threat status is unknown. Open Threat Center and load threat data (read-only; can take several minutes).".to_string(),
            kind: "load_threat_data".to_string(),
        });
    }
    if recs.is_empty() {
        recs.push(SmartRecommendation {
            id: "none".to_string(),
            title: "No action needed".to_string(),
            detail: "All checked protection signals look healthy in Defender's current report."
                .to_string(),
            kind: "none".to_string(),
        });
    }
    recs
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
