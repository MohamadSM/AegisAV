use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, Weak};
use std::thread;
use std::time::{Duration, Instant};

use crate::actions::types::{ActionStatus, ACTION_SCAN_CANCEL, ACTION_SCAN_START};
use crate::actions::ActionLog;
use crate::error::{sanitize_message, CoreError};
use crate::log;
use crate::scan::elevation::{
    exit_code_message, ElevatedLauncher, HelperAction, LauncherCallback, LauncherEvent,
};
use crate::scan::event::{
    MonitorLine, ScanEvent, EVENT_SCAN_ERROR, EVENT_SCAN_FINISHED, EVENT_SCAN_PAUSED,
    EVENT_SCAN_RESUMED, EVENT_SCAN_STARTED, EVENT_SCAN_STOPPED,
};
use crate::scan::monitor::{MonitorDriver, MonitorHandle, MonitorSink};
use crate::scan::types::{
    ActiveScan, ActiveScanPhase, NoticeSeverity, PendingAction, RecordStatus, ScanAccepted,
    ScanHistoryPage, ScanNotice, ScanRecord, ScanSource, ScanStatus, ScanType,
};
use crate::storage::{
    ScanHistoryStore, ScanRecordDraft, StorageError, DEFAULT_HISTORY_LIMIT, MAX_HISTORY_LIMIT,
};

pub const START_WARNING_DELAY_MS: u64 = 90_000;
pub const HELPER_EXIT_GRACE_MS: u64 = 15_000;
pub const CANCEL_TIMEOUT_MS: u64 = 60_000;
pub const MONITOR_IDLE_STOP_MS: u64 = 120_000;
pub const MONITOR_SILENCE_LIMIT_MS: u64 = 15_000;
pub const EMIT_DEBOUNCE_MS: u64 = 120;
pub const MAX_MONITOR_RESTARTS: u32 = 3;
pub const DEFAULT_READY_TIMEOUT_MS: u64 = 8_000;
const TICKER_INTERVAL_MS: u64 = 200;

pub const INTERRUPTED_MESSAGE: &str =
    "System restarted before Defender reported the scan finished.";

pub struct ScanManagerConfig {
    pub launcher: Arc<dyn ElevatedLauncher>,
    pub monitor_driver: Arc<dyn MonitorDriver>,
    pub history: Option<Arc<ScanHistoryStore>>,
    pub action_log: Option<Arc<ActionLog>>,
    pub clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    pub boot_time_unix_ms: Arc<dyn Fn() -> i64 + Send + Sync>,
    pub on_status: Arc<dyn Fn(ScanStatus) + Send + Sync>,
    pub on_terminal: Arc<dyn Fn() + Send + Sync>,
    pub shutdown: Arc<AtomicBool>,
    pub ready_timeout: Duration,
}

#[derive(Default)]
struct MonitorRuntime {
    handle: Option<Box<dyn MonitorHandle>>,
    starting: bool,
    ready: bool,
    exited: bool,
    last_line_ms: Option<u64>,
    failures: u32,
    restart_at_ms: Option<u64>,
    stop_requested: bool,
}

struct HelperRuntime {
    action: HelperAction,
    exit_code: Option<i32>,
    exited_at_ms: Option<u64>,
}

struct Inner {
    active: Option<ActiveScan>,
    pending_action: Option<PendingAction>,
    notice: Option<ScanNotice>,
    last_scan: Option<ScanRecord>,
    last_record_id: u64,
    boot_time_unix_ms: i64,
    helper: Option<HelperRuntime>,
    monitor: MonitorRuntime,
    dirty: bool,
    emit_due_ms: Option<u64>,
    last_emitted: Option<ScanStatus>,
    last_request_ms: Option<u64>,
    start_launch_ms: Option<u64>,
    start_warned: bool,
    cancel_requested_ms: Option<u64>,
    cancel_timeout_notified: bool,
    start_action_id: Option<i64>,
    cancel_action_id: Option<i64>,
    shutting_down: bool,
}

pub struct ScanManager {
    config: ScanManagerConfig,
    inner: Mutex<Inner>,
    self_ref: OnceLock<Weak<ScanManager>>,
}

struct ManagerSink {
    manager: Weak<ScanManager>,
}

impl MonitorSink for ManagerSink {
    fn on_monitor_line(&self, line: MonitorLine) {
        if let Some(manager) = self.manager.upgrade() {
            manager.handle_monitor_line(line);
        }
    }

    fn on_monitor_exit(&self) {
        if let Some(manager) = self.manager.upgrade() {
            manager.handle_monitor_exit();
        }
    }
}

impl ScanManager {
    pub fn new(config: ScanManagerConfig) -> Arc<Self> {
        let boot_time = (config.boot_time_unix_ms)();
        let last_scan = match &config.history {
            Some(store) => {
                if let Err(err) = store.mark_orphaned_running(boot_time, INTERRUPTED_MESSAGE) {
                    log::warn("scan_history_boot_cleanup_failed", &err.to_string());
                }
                store.latest_terminal().ok().flatten()
            }
            None => None,
        };
        let manager = Arc::new(Self {
            config,
            inner: Mutex::new(Inner {
                active: None,
                pending_action: None,
                notice: None,
                last_scan,
                last_record_id: 0,
                boot_time_unix_ms: boot_time,
                helper: None,
                monitor: MonitorRuntime::default(),
                dirty: false,
                emit_due_ms: None,
                last_emitted: None,
                last_request_ms: None,
                start_launch_ms: None,
                start_warned: false,
                cancel_requested_ms: None,
                cancel_timeout_notified: false,
                start_action_id: None,
                cancel_action_id: None,
                shutting_down: false,
            }),
            self_ref: OnceLock::new(),
        });
        let _ = manager.self_ref.set(Arc::downgrade(&manager));

        let weak = Arc::downgrade(&manager);
        let shutdown = Arc::clone(&manager.config.shutdown);
        thread::spawn(move || loop {
            if shutdown.load(Ordering::SeqCst) {
                break;
            }
            thread::sleep(Duration::from_millis(TICKER_INTERVAL_MS));
            if shutdown.load(Ordering::SeqCst) {
                break;
            }
            match weak.upgrade() {
                Some(manager) => manager.tick(),
                None => break,
            }
        });
        manager
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn launcher_callback(self: &Arc<Self>) -> LauncherCallback {
        let weak = self
            .self_ref
            .get()
            .cloned()
            .unwrap_or_else(|| Arc::downgrade(self));
        Arc::new(move |action, event| {
            if let Some(manager) = weak.upgrade() {
                manager.handle_launcher_event(action, event);
            }
        })
    }

    fn touch(&self) -> u64 {
        let now = (self.config.clock)();
        let mut inner = self.lock();
        if !inner.shutting_down {
            inner.last_request_ms = Some(now);
        }
        now
    }

    pub fn get_status(self: &Arc<Self>) -> ScanStatus {
        self.touch();
        let _ = self.ensure_monitor_started();
        let inner = self.lock();
        build_status(&inner)
    }

    /// Pure state read that never touches or restarts the monitor (used by tests).
    #[cfg(test)]
    pub fn snapshot_status(&self) -> ScanStatus {
        let inner = self.lock();
        build_status(&inner)
    }

    pub fn request_start(self: &Arc<Self>, scan_type: ScanType) -> Result<ScanAccepted, CoreError> {
        let action = HelperAction::from_scan_type(scan_type).ok_or_else(|| {
            CoreError::invalid_params("Only 'quick' and 'full' scans can be started.")
        })?;
        self.touch();
        if self.config.shutdown.load(Ordering::SeqCst) {
            return Err(CoreError::shutting_down());
        }
        if !self.ensure_monitor_started() {
            return Err(CoreError::monitoring_unavailable(
                "The Defender event-log monitor could not be started.",
            ));
        }
        if !self.wait_ready() {
            return Err(CoreError::monitoring_unavailable(
                "The Defender event-log monitor is not ready; scan state cannot be verified.",
            ));
        }

        let now = (self.config.clock)();
        {
            let mut inner = self.lock();
            if inner.shutting_down || self.config.shutdown.load(Ordering::SeqCst) {
                return Err(CoreError::shutting_down());
            }
            if inner.pending_action.is_some() {
                return Err(CoreError::busy(
                    "Another scan operation is already in progress.",
                ));
            }
            if let Some(active) = &inner.active {
                return Err(CoreError::scan_in_progress(describe_active(active)));
            }
            if !monitoring_ok(&inner) {
                return Err(CoreError::monitoring_unavailable(
                    "The Defender event-log monitor is not healthy.",
                ));
            }
            inner.pending_action = Some(
                pending_for(action)
                    .ok_or_else(|| CoreError::invalid_params("Unsupported scan action."))?,
            );
            inner.active = Some(ActiveScan {
                scan_id: None,
                scan_type,
                phase: ActiveScanPhase::ElevationPending,
                source: ScanSource::Aegisav,
                started_at_unix_ms: None,
                initiator: None,
                trigger: None,
                cancel_requested: false,
            });
            inner.notice = None;
            inner.helper = None;
            inner.start_launch_ms = None;
            inner.start_warned = false;
            inner.cancel_requested_ms = None;
            inner.cancel_timeout_notified = false;
            inner.cancel_action_id = None;
            inner.start_action_id = self.config.action_log.as_ref().and_then(|log| {
                log.begin(ACTION_SCAN_START, Some(scan_type.as_str()), false, None)
            });
            mark_dirty(&mut inner, now);
        }

        self.config
            .launcher
            .launch(action, self.launcher_callback());
        Ok(ScanAccepted { accepted: true })
    }

    pub fn request_cancel(self: &Arc<Self>) -> Result<ScanAccepted, CoreError> {
        self.touch();
        if self.config.shutdown.load(Ordering::SeqCst) {
            return Err(CoreError::shutting_down());
        }
        if !self.ensure_monitor_started() {
            return Err(CoreError::monitoring_unavailable(
                "The Defender event-log monitor could not be started.",
            ));
        }
        if !self.wait_ready() {
            return Err(CoreError::monitoring_unavailable(
                "The Defender event-log monitor is not ready; scan state cannot be verified.",
            ));
        }

        let now = (self.config.clock)();
        {
            let mut inner = self.lock();
            if inner.shutting_down || self.config.shutdown.load(Ordering::SeqCst) {
                return Err(CoreError::shutting_down());
            }
            if inner.pending_action.is_some() {
                return Err(CoreError::busy(
                    "Another scan operation is already in progress.",
                ));
            }
            if !monitoring_ok(&inner) {
                return Err(CoreError::monitoring_unavailable(
                    "The Defender event-log monitor is not healthy.",
                ));
            }
            let Some(active) = inner.active.as_ref() else {
                return Err(CoreError::no_active_scan());
            };
            if !matches!(active.scan_type, ScanType::Quick | ScanType::Full) {
                return Err(CoreError::scan_not_cancellable(
                    "Only Quick and Full scans can be cancelled; this scan type is not supported.",
                ));
            }
            if active.cancel_requested {
                return Err(CoreError::scan_not_cancellable(
                    "Cancellation was already requested for this scan.",
                ));
            }
            if !matches!(
                active.phase,
                ActiveScanPhase::Running | ActiveScanPhase::Paused
            ) {
                return Err(CoreError::scan_not_cancellable(
                    "The scan is still starting and cannot be cancelled yet.",
                ));
            }
            let target = active.scan_type.as_str();
            inner.pending_action = Some(PendingAction::Cancel);
            inner.notice = None;
            inner.cancel_action_id = self
                .config
                .action_log
                .as_ref()
                .and_then(|log| log.begin(ACTION_SCAN_CANCEL, Some(target), false, None));
            mark_dirty(&mut inner, now);
        }

        self.config
            .launcher
            .launch(HelperAction::Cancel, self.launcher_callback());
        Ok(ScanAccepted { accepted: true })
    }

    pub fn get_history(
        &self,
        limit: Option<usize>,
        before_id: Option<i64>,
    ) -> Result<ScanHistoryPage, CoreError> {
        self.touch();
        let limit = limit.unwrap_or(DEFAULT_HISTORY_LIMIT);
        if limit == 0 || limit > MAX_HISTORY_LIMIT {
            return Err(CoreError::invalid_params(format!(
                "'limit' must be between 1 and {MAX_HISTORY_LIMIT}."
            )));
        }
        if let Some(before) = before_id {
            if before <= 0 {
                return Err(CoreError::invalid_params(
                    "'beforeId' must be a positive integer.",
                ));
            }
        }
        let Some(store) = &self.config.history else {
            return Err(CoreError::storage_unavailable(
                "Scan history storage is not available.",
            ));
        };
        let (items, has_more) = store
            .list_history(limit, before_id)
            .map_err(storage_to_core_error)?;
        Ok(ScanHistoryPage { items, has_more })
    }

    /// Stops background resources (monitor + ticker) on Core shutdown.
    pub fn shutdown(&self) {
        let handle = {
            let mut inner = self.lock();
            inner.shutting_down = true;
            inner.dirty = false;
            inner.monitor.stop_requested = true;
            inner.monitor.restart_at_ms = None;
            inner.monitor.handle.take()
        };
        if let Some(handle) = handle {
            handle.stop();
            drop(handle);
        }
    }

    // ----- Monitor lifecycle -----

    fn ensure_monitor_started(self: &Arc<Self>) -> bool {
        let should_start = {
            let mut inner = self.lock();
            if inner.shutting_down {
                return false;
            }
            if inner.monitor.handle.is_some() && !inner.monitor.exited {
                return true;
            }
            if inner.monitor.starting {
                return true;
            }
            if inner.monitor.exited {
                return false;
            }
            inner.monitor.starting = true;
            true
        };
        if should_start {
            self.start_monitor_attempt()
        } else {
            false
        }
    }

    fn start_monitor_attempt(self: &Arc<Self>) -> bool {
        let now = (self.config.clock)();
        let weak = self
            .self_ref
            .get()
            .cloned()
            .unwrap_or_else(|| Arc::downgrade(self));
        let sink: Arc<dyn MonitorSink> = Arc::new(ManagerSink { manager: weak });
        {
            let mut inner = self.lock();
            inner.monitor.ready = false;
            inner.monitor.exited = false;
            inner.monitor.last_line_ms = Some(now);
            inner.monitor.stop_requested = false;
        }
        let result = self.config.monitor_driver.start(sink);
        let mut inner = self.lock();
        inner.monitor.starting = false;
        match result {
            Ok(handle) => {
                inner.monitor.handle = Some(handle);
                inner.monitor.restart_at_ms = None;
                true
            }
            Err(message) => {
                log::warn(
                    "scan_monitor_start_failed",
                    &sanitize_message(&message, 200),
                );
                inner.monitor.failures = inner.monitor.failures.saturating_add(1);
                schedule_restart(&mut inner, now);
                let text = format!(
                    "The Defender event-log monitor could not start: {}",
                    sanitize_message(&message, 200)
                );
                set_notice(&mut inner, "monitorError", NoticeSeverity::Error, text, now);
                mark_dirty(&mut inner, now);
                false
            }
        }
    }

    fn wait_ready(&self) -> bool {
        let deadline = Instant::now() + self.config.ready_timeout;
        loop {
            {
                let inner = self.lock();
                if monitoring_ok(&inner) {
                    return true;
                }
                if inner.shutting_down || self.config.shutdown.load(Ordering::SeqCst) {
                    return false;
                }
            }
            if Instant::now() >= deadline {
                return false;
            }
            thread::sleep(Duration::from_millis(25));
        }
    }

    fn handle_monitor_line(&self, line: MonitorLine) {
        let now = (self.config.clock)();
        let mut terminal = false;
        {
            let mut inner = self.lock();
            if inner.shutting_down {
                return;
            }
            inner.monitor.last_line_ms = Some(now);
            match line {
                MonitorLine::Ready => {
                    let had_error = inner
                        .notice
                        .as_ref()
                        .map(|n| n.code == "monitorError")
                        .unwrap_or(false);
                    inner.monitor.ready = true;
                    inner.monitor.failures = 0;
                    inner.monitor.restart_at_ms = None;
                    if had_error {
                        set_notice(
                            &mut inner,
                            "monitorRecovered",
                            NoticeSeverity::Info,
                            "Event-log monitoring has recovered.",
                            now,
                        );
                    }
                    mark_dirty(&mut inner, now);
                }
                MonitorLine::Heartbeat => {}
                MonitorLine::Ignored(reason) => {
                    log::warn("scan_monitor_line_ignored", &sanitize_message(&reason, 160));
                }
                MonitorLine::ScriptError(message) => {
                    log::warn(
                        "scan_monitor_script_error",
                        &sanitize_message(&message, 200),
                    );
                    if !inner.monitor.ready {
                        let text = format!(
                            "Event-log query failed: {}",
                            sanitize_message(&message, 200)
                        );
                        set_notice(&mut inner, "monitorError", NoticeSeverity::Error, text, now);
                        mark_dirty(&mut inner, now);
                    }
                }
                MonitorLine::Event(event) => {
                    terminal = self.handle_scan_event_locked(&mut inner, &event, now);
                }
            }
        }
        if terminal {
            (self.config.on_terminal)();
        }
    }

    fn handle_monitor_exit(&self) {
        let mut inner = self.lock();
        if inner.shutting_down || inner.monitor.stop_requested {
            return;
        }
        if inner.monitor.handle.is_some() {
            inner.monitor.exited = true;
        }
    }

    /// Periodic tick: timeouts, monitor health/restart/idle-stop, debounced status emission.
    pub fn tick(self: &Arc<Self>) {
        let now = (self.config.clock)();
        let mut to_stop: Vec<Box<dyn MonitorHandle>> = Vec::new();
        let mut start_monitor = false;
        let mut emit_snapshot: Option<ScanStatus> = None;
        {
            let mut inner = self.lock();
            if inner.shutting_down {
                return;
            }
            self.tick_timeouts(&mut inner, now);

            if inner.monitor.exited && inner.monitor.handle.is_some() {
                if let Some(handle) = inner.monitor.handle.take() {
                    to_stop.push(handle);
                }
                inner.monitor.ready = false;
                inner.monitor.exited = false;
                inner.monitor.failures = inner.monitor.failures.saturating_add(1);
                schedule_restart(&mut inner, now);
                set_notice(
                    &mut inner,
                    "monitorError",
                    NoticeSeverity::Error,
                    "The Defender event-log monitor stopped unexpectedly. Restarting...",
                    now,
                );
                mark_dirty(&mut inner, now);
            }

            if inner.monitor.handle.is_some() && inner.monitor.ready {
                if let Some(last) = inner.monitor.last_line_ms {
                    if now.saturating_sub(last) > MONITOR_SILENCE_LIMIT_MS {
                        if let Some(handle) = inner.monitor.handle.take() {
                            to_stop.push(handle);
                        }
                        inner.monitor.ready = false;
                        inner.monitor.failures = inner.monitor.failures.saturating_add(1);
                        schedule_restart(&mut inner, now);
                        set_notice(
                            &mut inner,
                            "monitorError",
                            NoticeSeverity::Error,
                            "The Defender event-log monitor stopped responding. Restarting...",
                            now,
                        );
                        mark_dirty(&mut inner, now);
                    }
                }
            }

            if inner.monitor.handle.is_none()
                && !inner.monitor.starting
                && !inner.monitor.stop_requested
                && !self.config.shutdown.load(Ordering::SeqCst)
            {
                if let Some(at) = inner.monitor.restart_at_ms {
                    if now >= at && inner.monitor.failures <= MAX_MONITOR_RESTARTS {
                        inner.monitor.starting = true;
                        start_monitor = true;
                    }
                }
            }

            if inner.monitor.handle.is_some()
                && inner.monitor.ready
                && !inner.monitor.stop_requested
                && inner.active.is_none()
                && inner.pending_action.is_none()
                && inner.helper.is_none()
            {
                if let Some(last_request) = inner.last_request_ms {
                    if now.saturating_sub(last_request) >= MONITOR_IDLE_STOP_MS {
                        if let Some(handle) = inner.monitor.handle.take() {
                            to_stop.push(handle);
                        }
                        inner.monitor.stop_requested = true;
                        inner.monitor.ready = false;
                        inner.monitor.restart_at_ms = None;
                        inner.monitor.failures = 0;
                        mark_dirty(&mut inner, now);
                    }
                }
            }

            if inner.dirty {
                if let Some(due) = inner.emit_due_ms {
                    if now >= due {
                        let snapshot = build_status(&inner);
                        inner.dirty = false;
                        inner.emit_due_ms = None;
                        if inner.last_emitted.as_ref() != Some(&snapshot) {
                            inner.last_emitted = Some(snapshot.clone());
                            emit_snapshot = Some(snapshot);
                        }
                    }
                }
            }
        }

        for handle in to_stop {
            handle.stop();
            drop(handle);
        }
        if start_monitor {
            let _ = self.start_monitor_attempt();
        }
        if let Some(snapshot) = emit_snapshot {
            (self.config.on_status)(snapshot);
        }
    }

    fn tick_timeouts(&self, inner: &mut Inner, now: u64) {
        let starting = inner
            .active
            .as_ref()
            .map(|a| a.phase == ActiveScanPhase::Starting && a.scan_id.is_none())
            .unwrap_or(false);
        if starting && !inner.start_warned {
            if let Some(launched) = inner.start_launch_ms {
                if now.saturating_sub(launched) >= START_WARNING_DELAY_MS {
                    inner.start_warned = true;
                    set_notice(
                        inner,
                        "startTimeoutWarning",
                        NoticeSeverity::Warning,
                        "Defender has not reported the scan as started yet. Still waiting for Defender events.",
                        now,
                    );
                    mark_dirty(inner, now);
                }
            }
        }

        let helper_grace = match (&inner.active, &inner.helper) {
            (Some(active), Some(helper))
                if active.scan_id.is_none() && active.phase == ActiveScanPhase::Starting =>
            {
                match (helper.exit_code, helper.exited_at_ms) {
                    (Some(code), Some(exited_at))
                        if now.saturating_sub(exited_at) >= HELPER_EXIT_GRACE_MS =>
                    {
                        Some((code, helper.action))
                    }
                    _ => None,
                }
            }
            _ => None,
        };
        if let Some((code, action)) = helper_grace {
            let scan_type = inner
                .active
                .as_ref()
                .map(|a| a.scan_type)
                .unwrap_or(ScanType::Unknown);
            inner.active = None;
            inner.pending_action = None;
            inner.helper = None;
            inner.start_launch_ms = None;
            inner.start_warned = false;
            inner.cancel_requested_ms = None;
            inner.cancel_timeout_notified = false;
            if code == 0 {
                let message =
                    "Defender did not report a started scan. No scan appears to be running.";
                set_notice(
                    inner,
                    "startUnconfirmed",
                    NoticeSeverity::Warning,
                    message,
                    now,
                );
                finish_start_action(
                    inner,
                    self.config.action_log.as_deref(),
                    ActionStatus::Failed,
                    message,
                    Some("start_unconfirmed"),
                );
            } else {
                let message = exit_code_message(action, code);
                let mut draft =
                    ScanRecordDraft::new(scan_type, ScanSource::Aegisav, RecordStatus::StartFailed);
                draft.error_code = Some(format!("helper_exit_{code}"));
                draft.error_message = Some(message.clone());
                if let Some(record) = self.persist_record(&draft) {
                    inner.last_scan = Some(record);
                }
                set_notice(
                    inner,
                    "startFailed",
                    NoticeSeverity::Error,
                    message.clone(),
                    now,
                );
                finish_start_action(
                    inner,
                    self.config.action_log.as_deref(),
                    ActionStatus::Failed,
                    &message,
                    Some(&format!("helper_exit_{code}")),
                );
            }
            mark_dirty(inner, now);
        }

        let cancel_waiting = inner
            .active
            .as_ref()
            .map(|a| a.cancel_requested && !inner.cancel_timeout_notified)
            .unwrap_or(false);
        if cancel_waiting {
            if let Some(requested) = inner.cancel_requested_ms {
                if now.saturating_sub(requested) >= CANCEL_TIMEOUT_MS {
                    inner.cancel_timeout_notified = true;
                    set_notice(
                        inner,
                        "cancelTimeout",
                        NoticeSeverity::Warning,
                        "Cancel was requested, but Defender has not reported the scan as stopped. The scan may still be finishing.",
                        now,
                    );
                    mark_dirty(inner, now);
                }
            }
        }
    }

    // ----- Launcher events -----

    pub(crate) fn handle_launcher_event(&self, action: HelperAction, event: LauncherEvent) {
        let now = (self.config.clock)();
        let mut inner = self.lock();
        if inner.shutting_down {
            return;
        }
        let action_log = self.config.action_log.as_deref();
        match action {
            HelperAction::Cancel => {
                handle_cancel_launcher_event(&mut inner, action_log, event, now)
            }
            HelperAction::StartQuick | HelperAction::StartFull => {
                handle_start_launcher_event(&mut inner, action_log, action, event, now)
            }
            // Signature updates are orchestrated by the smart-protection service, not the scan manager.
            HelperAction::UpdateSignatures => {}
        }
    }

    // ----- Defender event-log events -----

    fn handle_scan_event_locked(&self, inner: &mut Inner, event: &ScanEvent, now: u64) -> bool {
        if event.record_id <= inner.last_record_id {
            return false;
        }
        inner.last_record_id = event.record_id;
        let Some(scan_id) = event.scan_id.clone() else {
            log::warn(
                "scan_event_missing_scan_id",
                &format!("event_id={}", event.event_id),
            );
            return false;
        };
        match event.event_id {
            EVENT_SCAN_STARTED => {
                self.on_scan_started(inner, event, &scan_id, now);
                false
            }
            EVENT_SCAN_FINISHED => {
                self.on_terminal_event(inner, event, &scan_id, RecordStatus::Completed, now)
            }
            EVENT_SCAN_STOPPED => {
                self.on_terminal_event(inner, event, &scan_id, RecordStatus::Stopped, now)
            }
            EVENT_SCAN_PAUSED => {
                self.on_scan_phase_event(inner, event, &scan_id, true, now);
                false
            }
            EVENT_SCAN_RESUMED => {
                self.on_scan_phase_event(inner, event, &scan_id, false, now);
                false
            }
            EVENT_SCAN_ERROR => {
                self.on_terminal_event(inner, event, &scan_id, RecordStatus::Failed, now)
            }
            _ => false,
        }
    }

    fn on_scan_started(&self, inner: &mut Inner, event: &ScanEvent, scan_id: &str, now: u64) {
        if event.time_unix_ms < inner.boot_time_unix_ms {
            let already_terminal = self
                .config
                .history
                .as_ref()
                .and_then(|h| h.find_by_scan_id(scan_id).ok().flatten())
                .map(|r| r.status != RecordStatus::Running)
                .unwrap_or(false);
            if !already_terminal {
                let mut draft = ScanRecordDraft::new(
                    event.scan_type(),
                    ScanSource::External,
                    RecordStatus::Interrupted,
                )
                .with_scan_id(scan_id);
                draft.started_at_unix_ms = Some(event.time_unix_ms);
                draft.initiator = event.initiator();
                draft.trigger = event.trigger.clone();
                draft.resources = event.resources.clone();
                draft.error_message = Some(INTERRUPTED_MESSAGE.to_string());
                self.persist_record(&draft);
                mark_dirty(inner, now);
            }
            return;
        }

        let event_type = event.scan_type();
        let started = event.time_unix_ms.max(0) as u64;
        enum StartAction {
            ExternalNew,
            AdoptOwn,
            ExternalReplace,
            OrphanRunning,
            Duplicate,
        }
        let action = match inner.active.as_ref() {
            None => StartAction::ExternalNew,
            Some(active) => {
                if active.scan_id.as_deref() == Some(scan_id) {
                    StartAction::Duplicate
                } else if active.scan_id.is_none()
                    && active.phase == ActiveScanPhase::Starting
                    && (event_type == active.scan_type || event_type == ScanType::Unknown)
                {
                    StartAction::AdoptOwn
                } else if active.scan_id.is_none()
                    && matches!(
                        active.phase,
                        ActiveScanPhase::ElevationPending | ActiveScanPhase::Starting
                    )
                {
                    StartAction::ExternalReplace
                } else {
                    StartAction::OrphanRunning
                }
            }
        };

        match action {
            StartAction::Duplicate => {}
            StartAction::ExternalNew => {
                inner.active = Some(ActiveScan {
                    scan_id: Some(scan_id.to_string()),
                    scan_type: event_type,
                    phase: ActiveScanPhase::Running,
                    source: ScanSource::External,
                    started_at_unix_ms: Some(started),
                    initiator: event.initiator(),
                    trigger: event.trigger.clone(),
                    cancel_requested: false,
                });
                self.persist_running(event, scan_id, event_type, ScanSource::External);
                mark_dirty(inner, now);
            }
            StartAction::AdoptOwn => {
                if let Some(active) = inner.active.as_mut() {
                    active.scan_id = Some(scan_id.to_string());
                    active.phase = ActiveScanPhase::Running;
                    if event_type != ScanType::Unknown {
                        active.scan_type = event_type;
                    }
                    active.started_at_unix_ms = Some(started);
                    active.initiator = event.initiator();
                    active.trigger = event.trigger.clone();
                    active.cancel_requested = false;
                }
                if matches!(
                    inner.pending_action,
                    Some(PendingAction::StartQuick) | Some(PendingAction::StartFull)
                ) {
                    inner.pending_action = None;
                }
                self.persist_running(event, scan_id, event_type, ScanSource::Aegisav);
                let outcome = format!(
                    "{} scan started (Scan ID {scan_id}).",
                    scan_type_label(event_type)
                );
                finish_start_action(
                    inner,
                    self.config.action_log.as_deref(),
                    ActionStatus::Succeeded,
                    &outcome,
                    None,
                );
                mark_dirty(inner, now);
            }
            StartAction::ExternalReplace => {
                inner.active = Some(ActiveScan {
                    scan_id: Some(scan_id.to_string()),
                    scan_type: event_type,
                    phase: ActiveScanPhase::Running,
                    source: ScanSource::External,
                    started_at_unix_ms: Some(started),
                    initiator: event.initiator(),
                    trigger: event.trigger.clone(),
                    cancel_requested: false,
                });
                set_notice(
                    inner,
                    "scanAlreadyRunning",
                    NoticeSeverity::Info,
                    "A scan was already running. It is shown as started outside AegisAV.",
                    now,
                );
                self.persist_running(event, scan_id, event_type, ScanSource::External);
                mark_dirty(inner, now);
            }
            StartAction::OrphanRunning => {
                self.persist_running(event, scan_id, event_type, ScanSource::External);
            }
        }
    }

    fn on_scan_phase_event(
        &self,
        inner: &mut Inner,
        event: &ScanEvent,
        scan_id: &str,
        paused: bool,
        now: u64,
    ) {
        let _ = event;
        let mut changed = false;
        if let Some(active) = inner.active.as_mut() {
            if active.scan_id.as_deref() == Some(scan_id) {
                if paused && active.phase == ActiveScanPhase::Running {
                    active.phase = ActiveScanPhase::Paused;
                    changed = true;
                } else if !paused && active.phase == ActiveScanPhase::Paused {
                    active.phase = ActiveScanPhase::Running;
                    changed = true;
                }
            }
        }
        if changed {
            mark_dirty(inner, now);
        }
    }

    fn on_terminal_event(
        &self,
        inner: &mut Inner,
        event: &ScanEvent,
        scan_id: &str,
        status: RecordStatus,
        now: u64,
    ) -> bool {
        let active_matches = inner
            .active
            .as_ref()
            .map(|a| a.scan_id.as_deref() == Some(scan_id))
            .unwrap_or(false);

        if active_matches {
            let active = inner.active.take();
            let active = active.expect("active_matches implies active");
            let scan_type = if event.scan_type() != ScanType::Unknown {
                event.scan_type()
            } else {
                active.scan_type
            };
            let mut draft =
                ScanRecordDraft::new(scan_type, active.source, status).with_scan_id(scan_id);
            draft.started_at_unix_ms = active.started_at_unix_ms.map(|v| v as i64);
            draft.ended_at_unix_ms = Some(event.time_unix_ms);
            draft.scan_time_seconds = if status == RecordStatus::Completed {
                event.scan_time_total_seconds()
            } else {
                None
            };
            draft.initiator = event.initiator().or(active.initiator.clone());
            draft.trigger = active.trigger.clone();
            draft.resources = event.resources.clone();
            draft.stop_reason = if status == RecordStatus::Stopped {
                event.stop_reason.clone()
            } else {
                None
            };
            draft.error_code = if status == RecordStatus::Failed {
                event.error_code.clone()
            } else {
                None
            };
            draft.error_message = if status == RecordStatus::Failed {
                event.error_description.clone()
            } else {
                None
            };
            inner.pending_action = None;
            inner.helper = None;
            inner.start_launch_ms = None;
            inner.start_warned = false;
            inner.cancel_requested_ms = None;
            inner.cancel_timeout_notified = false;
            inner.notice = None;
            finish_cancel_action(
                inner,
                self.config.action_log.as_deref(),
                ActionStatus::Failed,
                "The scan ended before the cancel operation completed.",
                Some("scan_ended_first"),
            );
            inner.start_action_id = None;
            if let Some(record) = self.persist_record(&draft) {
                inner.last_scan = Some(record);
            }
            mark_dirty(inner, now);
            return true;
        }

        // Terminal event for a scan not tracked as active (e.g., rotated start event or replay).
        let existing = self
            .config
            .history
            .as_ref()
            .and_then(|h| h.find_by_scan_id(scan_id).ok().flatten());
        let source = existing
            .as_ref()
            .map(|r| r.source)
            .unwrap_or(ScanSource::External);
        let mut draft =
            ScanRecordDraft::new(event.scan_type(), source, status).with_scan_id(scan_id);
        draft.started_at_unix_ms = existing.as_ref().and_then(|r| r.started_at_unix_ms);
        draft.ended_at_unix_ms = Some(event.time_unix_ms);
        draft.scan_time_seconds = if status == RecordStatus::Completed {
            event.scan_time_total_seconds()
        } else {
            None
        };
        draft.initiator = event.initiator();
        draft.resources = event.resources.clone();
        draft.stop_reason = if status == RecordStatus::Stopped {
            event.stop_reason.clone()
        } else {
            None
        };
        draft.error_code = if status == RecordStatus::Failed {
            event.error_code.clone()
        } else {
            None
        };
        draft.error_message = if status == RecordStatus::Failed {
            event.error_description.clone()
        } else {
            None
        };
        if let Some(record) = self.persist_record(&draft) {
            let should_update = match &inner.last_scan {
                None => true,
                Some(current) => {
                    let new_key = record
                        .ended_at_unix_ms
                        .or(record.started_at_unix_ms)
                        .unwrap_or(i64::MIN);
                    let cur_key = current
                        .ended_at_unix_ms
                        .or(current.started_at_unix_ms)
                        .unwrap_or(i64::MIN);
                    new_key >= cur_key
                }
            };
            if should_update {
                inner.last_scan = Some(record);
            }
        }
        mark_dirty(inner, now);
        true
    }

    fn persist_running(
        &self,
        event: &ScanEvent,
        scan_id: &str,
        scan_type: ScanType,
        source: ScanSource,
    ) {
        let Some(store) = &self.config.history else {
            return;
        };
        let mut draft =
            ScanRecordDraft::new(scan_type, source, RecordStatus::Running).with_scan_id(scan_id);
        draft.started_at_unix_ms = Some(event.time_unix_ms);
        draft.initiator = event.initiator();
        draft.trigger = event.trigger.clone();
        draft.resources = event.resources.clone();
        if let Err(err) = store.upsert(&draft) {
            log::warn(
                "scan_history_write_failed",
                &sanitize_message(&err.to_string(), 200),
            );
        }
    }

    fn persist_record(&self, draft: &ScanRecordDraft) -> Option<ScanRecord> {
        match &self.config.history {
            Some(store) => match store.upsert(draft) {
                Ok(id) => match store.find_by_id(id) {
                    Ok(Some(record)) => Some(record),
                    Ok(None) => Some(draft_to_record(draft, id)),
                    Err(err) => {
                        log::warn(
                            "scan_history_read_failed",
                            &sanitize_message(&err.to_string(), 200),
                        );
                        Some(draft_to_record(draft, id))
                    }
                },
                Err(err) => {
                    log::warn(
                        "scan_history_write_failed",
                        &sanitize_message(&err.to_string(), 200),
                    );
                    Some(draft_to_record(draft, 0))
                }
            },
            None => Some(draft_to_record(draft, 0)),
        }
    }
}

fn finish_start_action(
    inner: &mut Inner,
    log: Option<&ActionLog>,
    status: ActionStatus,
    outcome: &str,
    error_code: Option<&str>,
) {
    if let Some(id) = inner.start_action_id.take() {
        if let Some(log) = log {
            log.finish(Some(id), status, Some(outcome), error_code);
        }
    }
}

fn finish_cancel_action(
    inner: &mut Inner,
    log: Option<&ActionLog>,
    status: ActionStatus,
    outcome: &str,
    error_code: Option<&str>,
) {
    if let Some(id) = inner.cancel_action_id.take() {
        if let Some(log) = log {
            log.finish(Some(id), status, Some(outcome), error_code);
        }
    }
}

fn handle_start_launcher_event(
    inner: &mut Inner,
    action_log: Option<&ActionLog>,
    action: HelperAction,
    event: LauncherEvent,
    now: u64,
) {
    let Some(expected) = pending_for(action) else {
        return;
    };
    match event {
        LauncherEvent::LaunchAccepted => {
            if inner.pending_action == Some(expected) {
                inner.pending_action = None;
                inner.helper = Some(HelperRuntime {
                    action,
                    exit_code: None,
                    exited_at_ms: None,
                });
                let transition_to_starting = inner
                    .active
                    .as_ref()
                    .map(|a| a.phase == ActiveScanPhase::ElevationPending)
                    .unwrap_or(false);
                if transition_to_starting {
                    if let Some(active) = inner.active.as_mut() {
                        active.phase = ActiveScanPhase::Starting;
                    }
                    inner.start_launch_ms = Some(now);
                    inner.start_warned = false;
                    mark_dirty(inner, now);
                }
            }
        }
        LauncherEvent::LaunchCancelled => {
            if inner.pending_action == Some(expected) {
                inner.pending_action = None;
                let pending_own = inner
                    .active
                    .as_ref()
                    .map(|a| {
                        a.phase == ActiveScanPhase::ElevationPending
                            && a.source == ScanSource::Aegisav
                            && a.scan_id.is_none()
                    })
                    .unwrap_or(false);
                if pending_own {
                    inner.active = None;
                }
                inner.helper = None;
                inner.start_launch_ms = None;
                let message = if pending_own {
                    "Windows elevation was cancelled. No scan was started."
                } else {
                    "Windows elevation was cancelled. No scan was started by AegisAV."
                };
                set_notice(
                    inner,
                    "elevationCancelled",
                    NoticeSeverity::Info,
                    message,
                    now,
                );
                finish_start_action(
                    inner,
                    action_log,
                    ActionStatus::Declined,
                    message,
                    Some("elevation_cancelled"),
                );
                mark_dirty(inner, now);
            }
        }
        LauncherEvent::LaunchFailed(message) => {
            if inner.pending_action == Some(expected) {
                inner.pending_action = None;
                let pending_own = inner
                    .active
                    .as_ref()
                    .map(|a| {
                        a.phase == ActiveScanPhase::ElevationPending
                            && a.source == ScanSource::Aegisav
                            && a.scan_id.is_none()
                    })
                    .unwrap_or(false);
                if pending_own {
                    inner.active = None;
                }
                inner.helper = None;
                inner.start_launch_ms = None;
                let detail = sanitize_message(&message, 240);
                let text = if pending_own {
                    format!("Windows elevation failed. No scan was started. {detail}")
                } else {
                    format!("Windows elevation failed. {detail}")
                };
                set_notice(
                    inner,
                    "elevationFailed",
                    NoticeSeverity::Error,
                    text.clone(),
                    now,
                );
                finish_start_action(
                    inner,
                    action_log,
                    ActionStatus::Failed,
                    &text,
                    Some("elevation_failed"),
                );
                mark_dirty(inner, now);
            }
        }
        LauncherEvent::HelperExited(code) => {
            let helper_matches = inner
                .helper
                .as_ref()
                .map(|h| h.action == action && h.exit_code.is_none())
                .unwrap_or(false);
            if !helper_matches {
                // Exit observed without a recorded launch event while still pending.
                if inner.pending_action == Some(expected) {
                    inner.pending_action = None;
                    inner.helper = Some(HelperRuntime {
                        action,
                        exit_code: Some(code),
                        exited_at_ms: Some(now),
                    });
                    if let Some(active) = inner.active.as_mut() {
                        if active.phase == ActiveScanPhase::ElevationPending {
                            active.phase = ActiveScanPhase::Starting;
                            inner.start_launch_ms = Some(now);
                        }
                    }
                    mark_dirty(inner, now);
                }
                return;
            }
            if let Some(helper) = inner.helper.as_mut() {
                helper.exit_code = Some(code);
                helper.exited_at_ms = Some(now);
            }
            let expects_helper = inner
                .active
                .as_ref()
                .map(|a| a.scan_id.is_none() && a.phase == ActiveScanPhase::Starting)
                .unwrap_or(false);
            let scan_observed = inner
                .active
                .as_ref()
                .map(|a| a.scan_id.is_some())
                .unwrap_or(false);
            if !expects_helper && !scan_observed {
                inner.helper = None;
            }
            let external_scan_active = inner
                .active
                .as_ref()
                .map(|a| a.scan_id.is_some() && a.source == ScanSource::External)
                .unwrap_or(false);
            if external_scan_active && inner.start_action_id.is_some() {
                finish_start_action(
                    inner,
                    action_log,
                    ActionStatus::Failed,
                    "A scan was already running; AegisAV did not start this scan.",
                    Some("scan_already_running"),
                );
            }
            // When the scan was observed, Defender events stay authoritative.
            // When still starting without event 1000, tick() applies the 15 s grace.
        }
    }
}

fn handle_cancel_launcher_event(
    inner: &mut Inner,
    action_log: Option<&ActionLog>,
    event: LauncherEvent,
    now: u64,
) {
    let pending = inner.pending_action == Some(PendingAction::Cancel);
    match event {
        LauncherEvent::LaunchAccepted => {
            if pending {
                inner.helper = Some(HelperRuntime {
                    action: HelperAction::Cancel,
                    exit_code: None,
                    exited_at_ms: None,
                });
            }
        }
        LauncherEvent::LaunchCancelled => {
            if pending {
                inner.pending_action = None;
                inner.helper = None;
                let message = if inner.active.is_some() {
                    "Windows elevation was cancelled. The scan was not cancelled."
                } else {
                    "Windows elevation was cancelled."
                };
                set_notice(
                    inner,
                    "elevationCancelled",
                    NoticeSeverity::Info,
                    message,
                    now,
                );
                finish_cancel_action(
                    inner,
                    action_log,
                    ActionStatus::Declined,
                    message,
                    Some("elevation_cancelled"),
                );
                mark_dirty(inner, now);
            }
        }
        LauncherEvent::LaunchFailed(message) => {
            if pending {
                inner.pending_action = None;
                inner.helper = None;
                let detail = sanitize_message(&message, 240);
                let text =
                    format!("Windows elevation failed. The scan was not cancelled. {detail}");
                set_notice(
                    inner,
                    "elevationFailed",
                    NoticeSeverity::Error,
                    text.clone(),
                    now,
                );
                finish_cancel_action(
                    inner,
                    action_log,
                    ActionStatus::Failed,
                    &text,
                    Some("elevation_failed"),
                );
                mark_dirty(inner, now);
            }
        }
        LauncherEvent::HelperExited(code) => {
            let had_helper = inner
                .helper
                .as_ref()
                .map(|h| h.action == HelperAction::Cancel)
                .unwrap_or(false);
            if had_helper {
                inner.helper = None;
            }
            if !pending {
                return;
            }
            inner.pending_action = None;
            if code == 0 {
                if let Some(active) = inner.active.as_mut() {
                    active.cancel_requested = true;
                    inner.cancel_requested_ms = Some(now);
                    inner.cancel_timeout_notified = false;
                }
                set_notice(
                    inner,
                    "cancelRequested",
                    NoticeSeverity::Info,
                    "Cancel requested; waiting for Defender to stop the scan.",
                    now,
                );
                finish_cancel_action(
                    inner,
                    action_log,
                    ActionStatus::Succeeded,
                    "Cancel requested; waiting for Defender to stop the scan.",
                    None,
                );
            } else {
                let message = format!(
                    "Cancel failed: {}",
                    exit_code_message(HelperAction::Cancel, code)
                );
                set_notice(
                    inner,
                    "cancelFailed",
                    NoticeSeverity::Error,
                    message.clone(),
                    now,
                );
                finish_cancel_action(
                    inner,
                    action_log,
                    ActionStatus::Failed,
                    &message,
                    Some(&format!("cancel_helper_exit_{code}")),
                );
            }
            mark_dirty(inner, now);
        }
    }
}

fn pending_for(action: HelperAction) -> Option<PendingAction> {
    match action {
        HelperAction::StartQuick => Some(PendingAction::StartQuick),
        HelperAction::StartFull => Some(PendingAction::StartFull),
        HelperAction::Cancel => Some(PendingAction::Cancel),
        HelperAction::UpdateSignatures => None,
    }
}

fn scan_type_label(scan_type: ScanType) -> &'static str {
    match scan_type {
        ScanType::Quick => "Quick",
        ScanType::Full => "Full",
        ScanType::Custom => "Custom",
        ScanType::Unknown => "Unknown",
    }
}

fn describe_active(active: &ActiveScan) -> String {
    let scan = match active.scan_type {
        ScanType::Quick => "A quick scan",
        ScanType::Full => "A full scan",
        ScanType::Custom => "A custom scan",
        ScanType::Unknown => "A scan",
    };
    match active.phase {
        ActiveScanPhase::ElevationPending | ActiveScanPhase::Starting => {
            format!("{scan} is already starting.")
        }
        ActiveScanPhase::Running => format!("{scan} is already running."),
        ActiveScanPhase::Paused => format!("{scan} is already paused."),
    }
}

fn monitoring_ok(inner: &Inner) -> bool {
    !inner.shutting_down
        && inner.monitor.handle.is_some()
        && inner.monitor.ready
        && !inner.monitor.exited
        && inner.monitor.failures == 0
        && !inner.monitor.stop_requested
}

fn build_status(inner: &Inner) -> ScanStatus {
    let monitoring_ok = monitoring_ok(inner);
    let can_cancel = match &inner.active {
        Some(active) => {
            monitoring_ok
                && inner.pending_action.is_none()
                && matches!(active.scan_type, ScanType::Quick | ScanType::Full)
                && matches!(
                    active.phase,
                    ActiveScanPhase::Running | ActiveScanPhase::Paused
                )
                && !active.cancel_requested
        }
        None => false,
    };
    let can_start = monitoring_ok
        && inner.active.is_none()
        && inner.pending_action.is_none()
        && !inner.shutting_down;
    ScanStatus {
        active: inner.active.clone(),
        pending_action: inner.pending_action,
        notice: inner.notice.clone(),
        last_scan: inner.last_scan.clone(),
        monitoring_ok,
        can_start_quick: can_start,
        can_start_full: can_start,
        can_cancel,
    }
}

fn set_notice(
    inner: &mut Inner,
    code: &str,
    severity: NoticeSeverity,
    message: impl Into<String>,
    now: u64,
) {
    inner.notice = Some(ScanNotice {
        code: code.to_string(),
        severity,
        message: message.into(),
        at_unix_ms: now,
    });
}

fn mark_dirty(inner: &mut Inner, now: u64) {
    if !inner.dirty {
        inner.dirty = true;
        inner.emit_due_ms = Some(now + EMIT_DEBOUNCE_MS);
    }
}

fn schedule_restart(inner: &mut Inner, now: u64) {
    if inner.monitor.failures > MAX_MONITOR_RESTARTS {
        inner.monitor.restart_at_ms = None;
        let message =
            "Event-log monitoring is unavailable. Scan control is disabled until it recovers.";
        set_notice(inner, "monitorError", NoticeSeverity::Error, message, now);
    } else {
        let exponent = inner.monitor.failures.saturating_sub(1).min(4);
        let delay = 1000u64 << exponent;
        inner.monitor.restart_at_ms = Some(now + delay);
    }
}

fn draft_to_record(draft: &ScanRecordDraft, id: i64) -> ScanRecord {
    ScanRecord {
        id,
        scan_id: draft.scan_id.clone(),
        scan_type: draft.scan_type,
        source: draft.source,
        status: draft.status,
        started_at_unix_ms: draft.started_at_unix_ms,
        ended_at_unix_ms: draft.ended_at_unix_ms,
        scan_time_seconds: draft.scan_time_seconds,
        initiator: draft.initiator.clone(),
        trigger: draft.trigger.clone(),
        resources: draft.resources.clone(),
        stop_reason: draft.stop_reason.clone(),
        error_code: draft.error_code.clone(),
        error_message: draft.error_message.clone(),
    }
}

fn storage_to_core_error(err: StorageError) -> CoreError {
    CoreError::storage_unavailable(format!(
        "Scan history is unavailable: {}",
        sanitize_message(&err.to_string(), 200)
    ))
}

#[cfg(test)]
#[path = "manager_tests.rs"]
mod tests;
