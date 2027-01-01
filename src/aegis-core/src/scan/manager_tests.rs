use super::*;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::actions::types::ActionRecord;
use crate::actions::ActionLog;
use crate::error::ErrorCode;
use crate::scan::elevation::helper_exit;
use crate::scan::event::MonitorLine;
use crate::storage::ScanHistoryStore;

struct FakeLauncher {
    launches: Mutex<Vec<(HelperAction, LauncherCallback)>>,
}

impl FakeLauncher {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            launches: Mutex::new(Vec::new()),
        })
    }

    fn take(&self, action: HelperAction) -> LauncherCallback {
        let guard = self.launches.lock().unwrap();
        let (_, callback) = guard
            .iter()
            .rev()
            .find(|(recorded, _)| *recorded == action)
            .expect("launch recorded");
        Arc::clone(callback)
    }

    fn actions(&self) -> Vec<HelperAction> {
        self.launches
            .lock()
            .unwrap()
            .iter()
            .map(|(a, _)| *a)
            .collect()
    }

    fn count(&self) -> usize {
        self.launches.lock().unwrap().len()
    }
}

impl ElevatedLauncher for FakeLauncher {
    fn launch(&self, action: HelperAction, callback: LauncherCallback) {
        self.launches.lock().unwrap().push((action, callback));
    }
}

struct FakeMonitorHandle {
    stops: Arc<AtomicUsize>,
}

impl MonitorHandle for FakeMonitorHandle {
    fn stop(&self) {
        self.stops.fetch_add(1, Ordering::SeqCst);
    }
}

struct FakeMonitorDriver {
    auto_ready: AtomicBool,
    fail_starts: AtomicUsize,
    starts: Arc<AtomicUsize>,
    stops: Arc<AtomicUsize>,
    sink: Mutex<Option<Arc<dyn MonitorSink>>>,
}

impl FakeMonitorDriver {
    fn new(auto_ready: bool) -> Arc<Self> {
        Arc::new(Self {
            auto_ready: AtomicBool::new(auto_ready),
            fail_starts: AtomicUsize::new(0),
            starts: Arc::new(AtomicUsize::new(0)),
            stops: Arc::new(AtomicUsize::new(0)),
            sink: Mutex::new(None),
        })
    }

    fn sink(&self) -> Arc<dyn MonitorSink> {
        self.sink
            .lock()
            .unwrap()
            .clone()
            .expect("monitor was not started")
    }
}

impl MonitorDriver for FakeMonitorDriver {
    fn start(&self, sink: Arc<dyn MonitorSink>) -> Result<Box<dyn MonitorHandle>, String> {
        self.starts.fetch_add(1, Ordering::SeqCst);
        if self.fail_starts.load(Ordering::SeqCst) > 0 {
            self.fail_starts.fetch_sub(1, Ordering::SeqCst);
            return Err("simulated monitor start failure".to_string());
        }
        *self.sink.lock().unwrap() = Some(Arc::clone(&sink));
        if self.auto_ready.load(Ordering::SeqCst) {
            sink.on_monitor_line(MonitorLine::Ready);
        }
        Ok(Box::new(FakeMonitorHandle {
            stops: Arc::clone(&self.stops),
        }))
    }
}

struct Harness {
    manager: Option<Arc<ScanManager>>,
    launcher: Arc<FakeLauncher>,
    driver: Arc<FakeMonitorDriver>,
    clock: Arc<AtomicU64>,
    shutdown: Arc<AtomicBool>,
    emissions: Arc<Mutex<Vec<ScanStatus>>>,
    terminals: Arc<AtomicUsize>,
    history: Arc<ScanHistoryStore>,
    dir: PathBuf,
}

impl Harness {
    fn new() -> Self {
        Self::with_options(true, 0)
    }

    fn with_options(auto_ready: bool, boot_time_unix_ms: i64) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "aegis-scan-manager-test-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        let history = Arc::new(ScanHistoryStore::open_in_dir(&dir).expect("history store"));
        let launcher = FakeLauncher::new();
        let driver = FakeMonitorDriver::new(auto_ready);
        let clock = Arc::new(AtomicU64::new(1_000_000));
        let shutdown = Arc::new(AtomicBool::new(false));
        let emissions = Arc::new(Mutex::new(Vec::new()));
        let terminals = Arc::new(AtomicUsize::new(0));

        let clock_c = Arc::clone(&clock);
        let clock_actions = Arc::clone(&clock);
        let action_log = ActionLog::new(
            Some(Arc::clone(&history)),
            Arc::new(move || clock_actions.load(Ordering::SeqCst)),
        );
        let emissions_c = Arc::clone(&emissions);
        let terminals_c = Arc::clone(&terminals);
        let config = ScanManagerConfig {
            launcher: Arc::clone(&launcher) as Arc<dyn ElevatedLauncher>,
            monitor_driver: Arc::clone(&driver) as Arc<dyn MonitorDriver>,
            history: Some(Arc::clone(&history)),
            action_log: Some(action_log),
            clock: Arc::new(move || clock_c.load(Ordering::SeqCst)),
            boot_time_unix_ms: Arc::new(move || boot_time_unix_ms),
            on_status: Arc::new(move |status| emissions_c.lock().unwrap().push(status)),
            on_terminal: Arc::new(move || {
                terminals_c.fetch_add(1, Ordering::SeqCst);
            }),
            shutdown: Arc::clone(&shutdown),
            ready_timeout: Duration::from_millis(150),
        };
        let manager = ScanManager::new(config);
        Self {
            manager: Some(manager),
            launcher,
            driver,
            clock,
            shutdown,
            emissions,
            terminals,
            history,
            dir,
        }
    }

    fn m(&self) -> Arc<ScanManager> {
        Arc::clone(self.manager.as_ref().unwrap())
    }

    fn now(&self) -> u64 {
        self.clock.load(Ordering::SeqCst)
    }

    fn status(&self) -> ScanStatus {
        self.m().get_status()
    }

    fn snapshot_status(&self) -> ScanStatus {
        self.m().snapshot_status()
    }

    fn ready(&self) -> ScanStatus {
        let status = self.m().get_status();
        assert!(status.monitoring_ok, "monitor should be ready: {status:?}");
        status
    }

    fn advance_clock(&self, ms: u64) {
        self.clock.fetch_add(ms, Ordering::SeqCst);
    }

    fn tick(&self) {
        self.m().tick();
    }

    fn heartbeat_if_running(&self) {
        let sink = self.driver.sink.lock().unwrap().clone();
        if let Some(sink) = sink {
            sink.on_monitor_line(MonitorLine::Heartbeat);
        }
    }

    fn advance(&self, ms: u64) {
        self.advance_clock(ms);
        self.heartbeat_if_running();
        self.tick();
    }

    fn flush(&self) {
        self.advance(EMIT_DEBOUNCE_MS + 20);
    }

    fn send(&self, line: MonitorLine) {
        self.driver.sink().on_monitor_line(line);
    }

    fn send_event(&self, event: &ScanEvent) {
        self.send(MonitorLine::Event(Box::new(event.clone())));
    }

    fn monitor_exit(&self) {
        self.driver.sink().on_monitor_exit();
    }

    fn launch_event(&self, action: HelperAction, event: LauncherEvent) {
        let callback = self.launcher.take(action);
        callback(action, event);
    }

    fn take_emissions(&self) -> Vec<ScanStatus> {
        std::mem::take(&mut *self.emissions.lock().unwrap())
    }

    fn history_items(&self) -> Vec<ScanRecord> {
        self.history.list_history(100, None).unwrap().0
    }

    fn actions(&self) -> Vec<ActionRecord> {
        self.history.list_actions(50, 0, None).unwrap().0
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(manager) = self.manager.take() {
            manager.shutdown();
            drop(manager);
        }
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn base_event(record_id: u64, event_id: u32, scan_id: &str, time_unix_ms: i64) -> ScanEvent {
    ScanEvent {
        record_id,
        event_id,
        time_unix_ms,
        scan_id: Some(scan_id.to_string()),
        scan_parameters: Some("Quick Scan".to_string()),
        scan_parameters_index: Some(1),
        domain: Some("DEVBOX".to_string()),
        user: Some("MohamadSM".to_string()),
        trigger: (event_id == EVENT_SCAN_STARTED).then(|| "Not specified".to_string()),
        trigger_index: (event_id == EVENT_SCAN_STARTED).then_some(0),
        resources: None,
        stop_reason: None,
        stop_reason_index: None,
        scan_time_hours: None,
        scan_time_minutes: None,
        scan_time_seconds: None,
        error_code: None,
        error_description: None,
    }
}

fn start_event(record_id: u64, scan_id: &str, time_ms: i64, scan_type: ScanType) -> ScanEvent {
    let mut event = base_event(record_id, EVENT_SCAN_STARTED, scan_id, time_ms);
    match scan_type {
        ScanType::Quick => {
            event.scan_parameters = Some("Quick Scan".to_string());
            event.scan_parameters_index = Some(1);
        }
        ScanType::Full => {
            event.scan_parameters = Some("Full Scan".to_string());
            event.scan_parameters_index = Some(2);
        }
        ScanType::Custom => {
            event.scan_parameters = Some("Custom Scan".to_string());
            event.scan_parameters_index = Some(3);
        }
        ScanType::Unknown => {
            event.scan_parameters = None;
            event.scan_parameters_index = None;
        }
    }
    event
}

fn finish_event(record_id: u64, scan_id: &str, time_ms: i64, seconds: i64) -> ScanEvent {
    let mut event = base_event(record_id, EVENT_SCAN_FINISHED, scan_id, time_ms);
    event.scan_time_seconds = Some(seconds);
    event
}

fn stop_event(record_id: u64, scan_id: &str, time_ms: i64, reason: Option<&str>) -> ScanEvent {
    let mut event = base_event(record_id, EVENT_SCAN_STOPPED, scan_id, time_ms);
    event.stop_reason = reason.map(str::to_string);
    event
}

fn error_event(
    record_id: u64,
    scan_id: &str,
    time_ms: i64,
    code: &str,
    description: &str,
) -> ScanEvent {
    let mut event = base_event(record_id, EVENT_SCAN_ERROR, scan_id, time_ms);
    event.error_code = Some(code.to_string());
    event.error_description = Some(description.to_string());
    event
}

fn assert_err(result: Result<ScanAccepted, CoreError>, code: ErrorCode) {
    let err = match result {
        Ok(_) => panic!("expected error {code:?}, got acceptance"),
        Err(err) => err,
    };
    assert_eq!(err.code, code, "unexpected error: {err:?}");
}

#[test]
fn external_scan_start_and_finish_updates_state_history_and_terminal_hook() {
    let h = Harness::new();
    let _ = h.ready();
    h.take_emissions();
    let t = h.now() as i64;
    h.send_event(&start_event(10, "{EXT-1}", t, ScanType::Quick));

    let status = h.status();
    let active = status.active.as_ref().expect("active scan");
    assert_eq!(active.scan_id.as_deref(), Some("{EXT-1}"));
    assert_eq!(active.phase, ActiveScanPhase::Running);
    assert_eq!(active.source, ScanSource::External);
    assert_eq!(active.started_at_unix_ms, Some(t as u64));
    assert_eq!(active.initiator.as_deref(), Some("DEVBOX\\MohamadSM"));
    assert_eq!(active.trigger.as_deref(), Some("Not specified"));
    assert!(!active.cancel_requested);
    assert!(status.can_cancel);
    assert!(!status.can_start_quick);
    assert!(
        h.history_items().is_empty(),
        "running rows stay out of history"
    );

    h.send_event(&finish_event(11, "{EXT-1}", t + 60_000, 60));
    let status = h.status();
    assert!(status.active.is_none());
    assert!(status.can_start_quick);
    let last = status.last_scan.expect("last scan");
    assert_eq!(last.status, RecordStatus::Completed);
    assert_eq!(last.scan_type, ScanType::Quick);
    assert_eq!(last.source, ScanSource::External);
    assert_eq!(last.started_at_unix_ms, Some(t));
    assert_eq!(last.ended_at_unix_ms, Some(t + 60_000));
    assert_eq!(last.scan_time_seconds, Some(60));
    assert_eq!(last.initiator.as_deref(), Some("DEVBOX\\MohamadSM"));
    assert_eq!(h.terminals.load(Ordering::SeqCst), 1);
    assert_eq!(h.history_items().len(), 1);

    h.flush();
    let emitted = h.take_emissions();
    assert!(emitted.iter().any(|s| s.active.is_none()
        && s.last_scan.as_ref().map(|r| r.status) == Some(RecordStatus::Completed)));
}

#[test]
fn own_start_flow_adopts_matching_event_and_completes() {
    let h = Harness::new();
    let _ = h.ready();
    let m = h.m();
    assert!(m.request_start(ScanType::Quick).unwrap().accepted);
    assert_eq!(h.launcher.actions(), vec![HelperAction::StartQuick]);

    let status = h.status();
    let active = status.active.as_ref().expect("pending active");
    assert_eq!(active.phase, ActiveScanPhase::ElevationPending);
    assert_eq!(active.source, ScanSource::Aegisav);
    assert!(active.scan_id.is_none());
    assert_eq!(status.pending_action, Some(PendingAction::StartQuick));
    assert!(!status.can_start_quick);

    h.launch_event(HelperAction::StartQuick, LauncherEvent::LaunchAccepted);
    let status = h.status();
    assert_eq!(
        status.active.as_ref().unwrap().phase,
        ActiveScanPhase::Starting
    );
    assert_eq!(status.pending_action, None);

    let t = h.now() as i64;
    h.send_event(&start_event(20, "{OWN-1}", t, ScanType::Quick));
    let status = h.status();
    let active = status.active.as_ref().expect("running");
    assert_eq!(active.phase, ActiveScanPhase::Running);
    assert_eq!(active.source, ScanSource::Aegisav);
    assert_eq!(active.scan_id.as_deref(), Some("{OWN-1}"));
    let row = h
        .history
        .find_by_scan_id("{OWN-1}")
        .unwrap()
        .expect("running row");
    assert_eq!(row.source, ScanSource::Aegisav);
    assert_eq!(row.status, RecordStatus::Running);

    h.send_event(&finish_event(21, "{OWN-1}", t + 30_000, 30));
    let status = h.status();
    assert!(status.active.is_none());
    let last = status.last_scan.expect("last");
    assert_eq!(last.status, RecordStatus::Completed);
    assert_eq!(last.source, ScanSource::Aegisav);
    assert_eq!(last.scan_time_seconds, Some(30));
    assert_eq!(h.terminals.load(Ordering::SeqCst), 1);
}

#[test]
fn uac_cancelled_returns_to_idle_with_notice_and_no_history() {
    let h = Harness::new();
    let _ = h.ready();
    let m = h.m();
    assert!(m.request_start(ScanType::Full).unwrap().accepted);
    l_launch(&h, HelperAction::StartFull, LauncherEvent::LaunchCancelled);

    let status = h.status();
    assert!(status.active.is_none());
    assert_eq!(status.pending_action, None);
    let notice = status.notice.expect("notice");
    assert_eq!(notice.code, "elevationCancelled");
    assert_eq!(notice.severity, NoticeSeverity::Info);
    assert!(notice.message.contains("No scan was started"));
    assert!(status.can_start_full);
    assert!(h.history_items().is_empty());
    assert_eq!(h.terminals.load(Ordering::SeqCst), 0);
}

fn l_launch(h: &Harness, action: HelperAction, event: LauncherEvent) {
    h.launch_event(action, event);
}

#[test]
fn elevation_failed_sets_error_notice() {
    let h = Harness::new();
    let _ = h.ready();
    assert!(h.m().request_start(ScanType::Quick).unwrap().accepted);
    h.launch_event(
        HelperAction::StartQuick,
        LauncherEvent::LaunchFailed("Access is denied.".to_string()),
    );
    let status = h.status();
    assert!(status.active.is_none());
    let notice = status.notice.expect("notice");
    assert_eq!(notice.code, "elevationFailed");
    assert_eq!(notice.severity, NoticeSeverity::Error);
    assert!(notice.message.contains("Access is denied."));
}

#[test]
fn helper_failure_before_start_creates_start_failed_record_after_grace() {
    let h = Harness::new();
    let _ = h.ready();
    assert!(h.m().request_start(ScanType::Quick).unwrap().accepted);
    h.launch_event(HelperAction::StartQuick, LauncherEvent::LaunchAccepted);
    h.launch_event(
        HelperAction::StartQuick,
        LauncherEvent::HelperExited(helper_exit::ACCESS_DENIED),
    );

    h.advance(1_000);
    let status = h.status();
    assert_eq!(
        status.active.as_ref().unwrap().phase,
        ActiveScanPhase::Starting
    );

    h.advance(HELPER_EXIT_GRACE_MS);
    let status = h.status();
    assert!(status.active.is_none());
    assert_eq!(status.pending_action, None);
    let notice = status.notice.expect("notice");
    assert_eq!(notice.code, "startFailed");
    assert_eq!(notice.severity, NoticeSeverity::Error);
    assert!(notice.message.contains("access denied"));
    let last = status.last_scan.expect("last scan");
    assert_eq!(last.status, RecordStatus::StartFailed);
    assert_eq!(last.source, ScanSource::Aegisav);
    assert_eq!(last.scan_type, ScanType::Quick);
    assert_eq!(last.error_code.as_deref(), Some("helper_exit_10"));
    assert!(last
        .error_message
        .as_deref()
        .unwrap()
        .contains("access denied"));
    assert_eq!(h.history_items().len(), 1);
    assert_eq!(h.terminals.load(Ordering::SeqCst), 0);
}

#[test]
fn helper_zero_exit_without_event_is_unconfirmed_after_grace() {
    let h = Harness::new();
    let _ = h.ready();
    assert!(h.m().request_start(ScanType::Quick).unwrap().accepted);
    h.launch_event(HelperAction::StartQuick, LauncherEvent::LaunchAccepted);
    h.launch_event(HelperAction::StartQuick, LauncherEvent::HelperExited(0));
    h.advance(HELPER_EXIT_GRACE_MS);
    let status = h.status();
    assert!(status.active.is_none());
    let notice = status.notice.expect("notice");
    assert_eq!(notice.code, "startUnconfirmed");
    assert_eq!(notice.severity, NoticeSeverity::Warning);
    assert!(h.history_items().is_empty());
    assert!(status.last_scan.is_none());
}

#[test]
fn late_start_event_within_grace_is_adopted_and_error_event_fails_scan() {
    let h = Harness::new();
    let _ = h.ready();
    assert!(h.m().request_start(ScanType::Quick).unwrap().accepted);
    h.launch_event(HelperAction::StartQuick, LauncherEvent::LaunchAccepted);
    h.launch_event(HelperAction::StartQuick, LauncherEvent::HelperExited(11));
    h.advance(5_000);
    let t = h.now() as i64;
    h.send_event(&start_event(30, "{LATE}", t, ScanType::Quick));
    assert_eq!(
        h.status().active.as_ref().unwrap().phase,
        ActiveScanPhase::Running
    );
    h.advance(HELPER_EXIT_GRACE_MS + 5_000);
    let status = h.status();
    assert_eq!(
        status.active.as_ref().unwrap().scan_id.as_deref(),
        Some("{LATE}")
    );

    h.send_event(&error_event(
        31,
        "{LATE}",
        t + 1_000,
        "0x80508023",
        "The program could not find the malware definition it needs",
    ));
    let status = h.status();
    assert!(status.active.is_none());
    let last = status.last_scan.expect("last");
    assert_eq!(last.status, RecordStatus::Failed);
    assert_eq!(last.error_code.as_deref(), Some("0x80508023"));
    assert!(last
        .error_message
        .as_deref()
        .unwrap()
        .contains("malware definition"));
}

#[test]
fn start_timeout_warning_after_90_seconds() {
    let h = Harness::new();
    let _ = h.ready();
    assert!(h.m().request_start(ScanType::Quick).unwrap().accepted);
    h.launch_event(HelperAction::StartQuick, LauncherEvent::LaunchAccepted);
    h.advance(START_WARNING_DELAY_MS - 1_000);
    assert!(h.status().notice.is_none());
    h.advance(2_000);
    let notice = h.status().notice.expect("warning");
    assert_eq!(notice.code, "startTimeoutWarning");
    assert_eq!(notice.severity, NoticeSeverity::Warning);
    assert_eq!(
        h.status().active.as_ref().unwrap().phase,
        ActiveScanPhase::Starting
    );
}

#[test]
fn scheduled_skip_same_batch_does_not_emit_running() {
    let h = Harness::new();
    let _ = h.ready();
    h.take_emissions();
    let t = h.now() as i64;
    h.send_event(&start_event(40, "{SKIP}", t, ScanType::Quick));
    h.send_event(&stop_event(
        41,
        "{SKIP}",
        t + 2,
        Some("Scheduled scan was skipped because the last successful scan was within the last 7 days"),
    ));
    h.flush();
    let emitted = h.take_emissions();
    assert_eq!(emitted.len(), 1, "expected one coalesced status emission");
    assert!(emitted.iter().all(|s| s.active.is_none()));
    let status = h.status();
    assert!(status.active.is_none());
    let last = status.last_scan.expect("last");
    assert_eq!(last.status, RecordStatus::Stopped);
    assert!(last
        .stop_reason
        .as_deref()
        .unwrap()
        .contains("Scheduled scan was skipped"));
    assert_eq!(last.started_at_unix_ms, Some(t));
    assert_eq!(last.ended_at_unix_ms, Some(t + 2));
}

#[test]
fn pause_and_resume_events_update_phase() {
    let h = Harness::new();
    let _ = h.ready();
    let t = h.now() as i64;
    h.send_event(&start_event(50, "{PAUSE}", t, ScanType::Full));
    h.send_event(&base_event(51, EVENT_SCAN_PAUSED, "{PAUSE}", t + 1_000));
    let status = h.status();
    assert_eq!(
        status.active.as_ref().unwrap().phase,
        ActiveScanPhase::Paused
    );
    assert!(status.can_cancel);
    h.send_event(&base_event(52, EVENT_SCAN_RESUMED, "{PAUSE}", t + 2_000));
    assert_eq!(
        h.status().active.as_ref().unwrap().phase,
        ActiveScanPhase::Running
    );
}

#[test]
fn cancel_success_flow_waiting_for_stopped_event() {
    let h = Harness::new();
    let _ = h.ready();
    let t = h.now() as i64;
    h.send_event(&start_event(60, "{CANCEL}", t, ScanType::Quick));
    assert!(h.m().request_cancel().unwrap().accepted);
    let status = h.status();
    assert_eq!(status.pending_action, Some(PendingAction::Cancel));
    assert!(!status.can_cancel);
    assert_eq!(h.launcher.actions(), vec![HelperAction::Cancel]);

    h.launch_event(HelperAction::Cancel, LauncherEvent::LaunchAccepted);
    assert_eq!(h.status().pending_action, Some(PendingAction::Cancel));
    h.launch_event(HelperAction::Cancel, LauncherEvent::HelperExited(0));
    let status = h.status();
    assert_eq!(status.pending_action, None);
    let active = status.active.as_ref().unwrap();
    assert!(active.cancel_requested);
    assert!(!status.can_cancel);
    let notice = status.notice.expect("notice");
    assert_eq!(notice.code, "cancelRequested");
    assert_eq!(notice.severity, NoticeSeverity::Info);

    h.send_event(&stop_event(61, "{CANCEL}", t + 5_000, Some("Unknown")));
    let status = h.status();
    assert!(status.active.is_none());
    assert!(
        status.notice.is_none(),
        "terminal event clears control notices"
    );
    let last = status.last_scan.expect("last");
    assert_eq!(last.status, RecordStatus::Stopped);
    assert_eq!(last.stop_reason.as_deref(), Some("Unknown"));
    assert_eq!(h.terminals.load(Ordering::SeqCst), 1);
}

#[test]
fn cancel_uac_declined_and_helper_error_leave_scan_running() {
    let h = Harness::new();
    let _ = h.ready();
    let t = h.now() as i64;
    h.send_event(&start_event(70, "{CANCEL2}", t, ScanType::Quick));

    assert!(h.m().request_cancel().unwrap().accepted);
    h.launch_event(HelperAction::Cancel, LauncherEvent::LaunchCancelled);
    let status = h.status();
    assert_eq!(status.pending_action, None);
    let active = status.active.as_ref().unwrap();
    assert!(!active.cancel_requested);
    assert_eq!(active.phase, ActiveScanPhase::Running);
    let notice = status.notice.expect("notice");
    assert_eq!(notice.code, "elevationCancelled");
    assert!(notice.message.contains("not cancelled"));
    assert!(status.can_cancel, "user may retry cancel manually");

    assert!(h.m().request_cancel().unwrap().accepted);
    h.launch_event(HelperAction::Cancel, LauncherEvent::LaunchAccepted);
    h.launch_event(
        HelperAction::Cancel,
        LauncherEvent::HelperExited(helper_exit::ACCESS_DENIED),
    );
    let status = h.status();
    assert_eq!(status.pending_action, None);
    assert!(!status.active.as_ref().unwrap().cancel_requested);
    let notice = status.notice.expect("notice");
    assert_eq!(notice.code, "cancelFailed");
    assert_eq!(notice.severity, NoticeSeverity::Error);
    assert!(notice.message.contains("access denied"));
    assert!(status.can_cancel);
}

#[test]
fn cancel_timeout_notice_after_60_seconds() {
    let h = Harness::new();
    let _ = h.ready();
    let t = h.now() as i64;
    h.send_event(&start_event(80, "{CANCEL3}", t, ScanType::Quick));
    assert!(h.m().request_cancel().unwrap().accepted);
    h.launch_event(HelperAction::Cancel, LauncherEvent::LaunchAccepted);
    h.launch_event(HelperAction::Cancel, LauncherEvent::HelperExited(0));
    h.advance(CANCEL_TIMEOUT_MS - 1_000);
    assert_eq!(h.status().notice.unwrap().code, "cancelRequested");
    h.advance(2_000);
    let status = h.status();
    let notice = status.notice.expect("notice");
    assert_eq!(notice.code, "cancelTimeout");
    assert_eq!(notice.severity, NoticeSeverity::Warning);
    let active = status.active.as_ref().expect("still active");
    assert!(active.cancel_requested);
}

#[test]
fn terminal_event_wins_over_pending_cancel() {
    let h = Harness::new();
    let _ = h.ready();
    let t = h.now() as i64;
    h.send_event(&start_event(90, "{RACE}", t, ScanType::Quick));
    assert!(h.m().request_cancel().unwrap().accepted);
    h.send_event(&finish_event(91, "{RACE}", t + 3_000, 3));
    let status = h.status();
    assert!(status.active.is_none());
    assert_eq!(status.pending_action, None);
    assert!(status.notice.is_none());
    assert_eq!(status.last_scan.unwrap().status, RecordStatus::Completed);

    // Stale launcher events from the abandoned cancel helper are ignored.
    h.launch_event(HelperAction::Cancel, LauncherEvent::LaunchCancelled);
    h.launch_event(HelperAction::Cancel, LauncherEvent::HelperExited(0));
    let status = h.status();
    assert!(status.active.is_none());
    assert!(status.notice.is_none());
}

#[test]
fn single_flight_start_rejected_while_active_or_pending() {
    let h = Harness::new();
    let _ = h.ready();
    let t = h.now() as i64;
    h.send_event(&start_event(100, "{BUSY}", t, ScanType::Quick));
    assert_err(
        h.m().request_start(ScanType::Full),
        ErrorCode::ScanInProgress,
    );
    h.send_event(&finish_event(101, "{BUSY}", t + 1_000, 1));

    assert!(h.m().request_start(ScanType::Quick).unwrap().accepted);
    assert_err(h.m().request_start(ScanType::Full), ErrorCode::Busy);
    assert_eq!(h.launcher.count(), 1, "no second elevation may be launched");
}

#[test]
fn cancel_validation_errors() {
    let h = Harness::new();
    let _ = h.ready();
    assert_err(h.m().request_cancel(), ErrorCode::NoActiveScan);

    let t = h.now() as i64;
    h.send_event(&start_event(110, "{CUSTOM}", t, ScanType::Custom));
    assert_err(h.m().request_cancel(), ErrorCode::ScanNotCancellable);
    h.send_event(&stop_event(111, "{CUSTOM}", t + 1_000, None));

    assert!(h.m().request_start(ScanType::Quick).unwrap().accepted);
    assert_err(h.m().request_cancel(), ErrorCode::Busy);
    h.launch_event(HelperAction::StartQuick, LauncherEvent::LaunchAccepted);
    assert_err(h.m().request_cancel(), ErrorCode::ScanNotCancellable);

    h.send_event(&start_event(
        112,
        "{OWN-CANCEL}",
        h.now() as i64,
        ScanType::Quick,
    ));
    assert!(h.m().request_cancel().unwrap().accepted);
    assert_err(h.m().request_cancel(), ErrorCode::Busy);
    h.launch_event(HelperAction::Cancel, LauncherEvent::LaunchAccepted);
    h.launch_event(HelperAction::Cancel, LauncherEvent::HelperExited(0));
    assert_err(h.m().request_cancel(), ErrorCode::ScanNotCancellable);
}

#[test]
fn request_start_requires_monitor_ready() {
    let h = Harness::with_options(false, 0);
    let status = h.m().get_status();
    assert!(!status.monitoring_ok);
    assert!(!status.can_start_quick);
    let err = h.m().request_start(ScanType::Quick).unwrap_err();
    assert_eq!(err.code, ErrorCode::MonitoringUnavailable);
    assert!(err.retryable);
    assert_eq!(h.launcher.count(), 0);

    h.send(MonitorLine::Ready);
    assert!(h.status().monitoring_ok);
    assert!(h.m().request_start(ScanType::Quick).unwrap().accepted);
    assert_eq!(h.launcher.count(), 1);
}

#[test]
fn monitor_crash_restarts_with_backoff_and_recovers() {
    let h = Harness::new();
    let _ = h.ready();
    assert_eq!(h.driver.starts.load(Ordering::SeqCst), 1);

    h.monitor_exit();
    h.tick();
    let status = h.snapshot_status();
    assert!(!status.monitoring_ok);
    assert_eq!(status.notice.as_ref().unwrap().code, "monitorError");
    assert_eq!(h.driver.stops.load(Ordering::SeqCst), 1);
    assert_eq!(h.driver.starts.load(Ordering::SeqCst), 1);

    h.advance(999);
    assert_eq!(
        h.driver.starts.load(Ordering::SeqCst),
        1,
        "backoff not elapsed yet"
    );
    h.advance(2);
    assert_eq!(h.driver.starts.load(Ordering::SeqCst), 2);
    let status = h.snapshot_status();
    assert!(status.monitoring_ok, "restarted monitor recovers via ready");
    assert_eq!(status.notice.as_ref().unwrap().code, "monitorRecovered");
}

#[test]
fn monitor_silence_triggers_restart() {
    let h = Harness::new();
    let _ = h.ready();
    h.advance_clock(MONITOR_SILENCE_LIMIT_MS + 1);
    h.tick();
    let status = h.snapshot_status();
    assert!(!status.monitoring_ok);
    assert_eq!(status.notice.as_ref().unwrap().code, "monitorError");
    assert_eq!(h.driver.starts.load(Ordering::SeqCst), 1);
    h.advance(1_000);
    assert_eq!(h.driver.starts.load(Ordering::SeqCst), 2);
    assert!(h.snapshot_status().monitoring_ok);
}

#[test]
fn monitor_idle_stops_and_restarts_lazily_on_request() {
    let h = Harness::new();
    let _ = h.ready();
    assert_eq!(h.driver.starts.load(Ordering::SeqCst), 1);

    for _ in 0..11 {
        h.advance_clock(10_000);
        h.send(MonitorLine::Heartbeat);
        h.tick();
    }
    h.advance_clock(9_000);
    h.send(MonitorLine::Heartbeat);
    h.tick();
    assert_eq!(
        h.driver.stops.load(Ordering::SeqCst),
        0,
        "119 s is not idle yet"
    );

    h.advance_clock(2_000);
    h.send(MonitorLine::Heartbeat);
    h.tick();
    assert_eq!(
        h.driver.stops.load(Ordering::SeqCst),
        1,
        "idle monitor stops after 120 s"
    );
    assert!(!h.snapshot_status().monitoring_ok);
    assert_eq!(h.driver.starts.load(Ordering::SeqCst), 1);

    h.advance(5_000);
    assert_eq!(
        h.driver.starts.load(Ordering::SeqCst),
        1,
        "no auto restart after idle stop"
    );
    let emitted = h.take_emissions();
    assert!(
        emitted.iter().any(|s| !s.monitoring_ok),
        "idle stop must emit monitoringOk=false so listeners do not keep a stale ready state"
    );

    assert!(
        h.status().monitoring_ok,
        "next request restarts the monitor"
    );
    assert_eq!(h.driver.starts.load(Ordering::SeqCst), 2);
    h.flush();
    let emitted = h.take_emissions();
    assert!(
        emitted.iter().any(|s| s.monitoring_ok),
        "a restarted monitor becoming ready must emit monitoringOk=true even though it was ready before the idle stop"
    );
}

#[test]
fn pre_boot_unmatched_start_becomes_interrupted_not_active() {
    let h = Harness::with_options(true, 500_000);
    let _ = h.ready();

    h.send_event(&start_event(120, "{OLD}", 100_000, ScanType::Full));
    let status = h.status();
    assert!(
        status.active.is_none(),
        "pre-boot start must not show as running"
    );
    let row = h.history.find_by_scan_id("{OLD}").unwrap().expect("row");
    assert_eq!(row.status, RecordStatus::Interrupted);
    assert_eq!(row.error_message.as_deref(), Some(INTERRUPTED_MESSAGE));
    let items = h.history_items();
    assert_eq!(items.len(), 1, "interrupted start stays in history");
    assert_eq!(items[0].status, RecordStatus::Interrupted);

    h.send_event(&start_event(121, "{OLD-DONE}", 100_000, ScanType::Full));
    h.send_event(&finish_event(122, "{OLD-DONE}", 200_000, 100));
    let row = h
        .history
        .find_by_scan_id("{OLD-DONE}")
        .unwrap()
        .expect("row");
    assert_eq!(row.status, RecordStatus::Completed);
    assert_eq!(row.started_at_unix_ms, Some(100_000));
    assert_eq!(row.ended_at_unix_ms, Some(200_000));
    assert_eq!(
        row.error_message, None,
        "completed scan must not keep the interrupted message"
    );
}

#[test]
fn external_scan_during_own_starting_is_adopted_as_external() {
    let h = Harness::new();
    let _ = h.ready();
    assert!(h.m().request_start(ScanType::Quick).unwrap().accepted);
    h.launch_event(HelperAction::StartQuick, LauncherEvent::LaunchAccepted);
    let t = h.now() as i64;

    h.send_event(&start_event(130, "{EXT-DURING}", t, ScanType::Full));
    let status = h.status();
    let active = status.active.as_ref().expect("active");
    assert_eq!(active.scan_id.as_deref(), Some("{EXT-DURING}"));
    assert_eq!(active.source, ScanSource::External);
    assert_eq!(active.phase, ActiveScanPhase::Running);
    assert_eq!(status.pending_action, None);
    assert_eq!(status.notice.as_ref().unwrap().code, "scanAlreadyRunning");

    h.launch_event(HelperAction::StartQuick, LauncherEvent::HelperExited(11));
    h.advance(HELPER_EXIT_GRACE_MS + 1_000);
    let status = h.status();
    assert_eq!(
        status.active.as_ref().unwrap().scan_id.as_deref(),
        Some("{EXT-DURING}")
    );

    h.send_event(&finish_event(131, "{EXT-DURING}", t + 10_000, 10));
    let status = h.status();
    assert!(status.active.is_none());
    let last = status.last_scan.unwrap();
    assert_eq!(last.source, ScanSource::External);
    assert_eq!(last.status, RecordStatus::Completed);
}

#[test]
fn external_scan_during_elevation_pending_survives_uac_cancel() {
    let h = Harness::new();
    let _ = h.ready();
    assert!(h.m().request_start(ScanType::Quick).unwrap().accepted);
    let t = h.now() as i64;
    h.send_event(&start_event(140, "{EXT-DURING2}", t, ScanType::Quick));
    let status = h.status();
    assert_eq!(status.active.as_ref().unwrap().source, ScanSource::External);
    assert_eq!(status.pending_action, Some(PendingAction::StartQuick));

    h.launch_event(HelperAction::StartQuick, LauncherEvent::LaunchCancelled);
    let status = h.status();
    assert_eq!(status.pending_action, None);
    let active = status.active.as_ref().expect("external scan still running");
    assert_eq!(active.scan_id.as_deref(), Some("{EXT-DURING2}"));
    let notice = status.notice.expect("notice");
    assert_eq!(notice.code, "elevationCancelled");
    assert!(notice.message.contains("No scan was started by AegisAV"));
}

#[test]
fn stale_launcher_event_for_wrong_action_is_ignored() {
    let h = Harness::new();
    let _ = h.ready();
    assert!(h.m().request_start(ScanType::Quick).unwrap().accepted);
    let callback = h.launcher.take(HelperAction::StartQuick);
    callback(HelperAction::StartFull, LauncherEvent::LaunchAccepted);
    let status = h.status();
    assert_eq!(
        status.active.as_ref().unwrap().phase,
        ActiveScanPhase::ElevationPending
    );
    assert_eq!(status.pending_action, Some(PendingAction::StartQuick));
}

#[test]
fn duplicate_record_ids_are_ignored_and_orphan_terminal_is_recorded() {
    let h = Harness::new();
    let _ = h.ready();
    let t = h.now() as i64;
    h.send_event(&finish_event(150, "{ORPHAN}", t, 10));
    let status = h.status();
    assert!(status.active.is_none());
    let last = status.last_scan.expect("last");
    assert_eq!(last.status, RecordStatus::Completed);
    assert_eq!(last.source, ScanSource::External);
    assert_eq!(last.started_at_unix_ms, None);
    assert_eq!(last.scan_time_seconds, Some(10));
    assert_eq!(h.terminals.load(Ordering::SeqCst), 1);
    assert_eq!(h.history_items().len(), 1);

    // Same RecordId again: ignored entirely (no duplicate terminal hook, no extra row).
    h.send_event(&finish_event(150, "{ORPHAN}", t, 10));
    assert_eq!(h.terminals.load(Ordering::SeqCst), 1);
    assert_eq!(h.history_items().len(), 1);

    // New RecordId, same Scan ID: merged into the same row.
    h.send_event(&stop_event(
        151,
        "{ORPHAN}",
        t + 5_000,
        Some("Duplicate stop"),
    ));
    assert_eq!(h.history_items().len(), 1);
    assert_eq!(h.status().last_scan.unwrap().status, RecordStatus::Stopped);
}

#[test]
fn history_pagination_and_validation_through_manager() {
    let h = Harness::new();
    let _ = h.ready();
    let t = h.now() as i64;
    for index in 0..5 {
        h.send_event(&finish_event(
            160 + index,
            &format!("{{H{index}}}"),
            t + (index as i64) * 1_000,
            10 + index as i64,
        ));
    }
    let page = h.m().get_history(None, None).unwrap();
    assert_eq!(page.items.len(), 5);
    assert!(!page.has_more);
    assert_eq!(page.items[0].scan_id.as_deref(), Some("{H4}"));

    let page1 = h.m().get_history(Some(2), None).unwrap();
    assert!(page1.has_more);
    assert_eq!(page1.items.len(), 2);
    assert_eq!(page1.items[0].scan_id.as_deref(), Some("{H4}"));
    let page2 = h.m().get_history(Some(2), Some(page1.items[1].id)).unwrap();
    assert!(page2.has_more);
    assert_eq!(page2.items[0].scan_id.as_deref(), Some("{H2}"));
    let page3 = h.m().get_history(Some(2), Some(page2.items[1].id)).unwrap();
    assert!(!page3.has_more);
    assert_eq!(page3.items.len(), 1);

    assert_eq!(
        h.m().get_history(Some(0), None).unwrap_err().code,
        ErrorCode::InvalidParams
    );
    assert_eq!(
        h.m().get_history(Some(101), None).unwrap_err().code,
        ErrorCode::InvalidParams
    );
    assert_eq!(
        h.m().get_history(None, Some(0)).unwrap_err().code,
        ErrorCode::InvalidParams
    );
}

#[test]
fn unsupported_scan_types_and_shutdown_are_rejected() {
    let h = Harness::new();
    let _ = h.ready();
    let err = h.m().request_start(ScanType::Custom).unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidParams);
    let err = h.m().request_start(ScanType::Unknown).unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidParams);
    assert_eq!(h.launcher.count(), 0);

    h.shutdown.store(true, Ordering::SeqCst);
    assert_err(
        h.m().request_start(ScanType::Quick),
        ErrorCode::ShuttingDown,
    );
}

#[test]
fn monitor_start_failures_exhaust_retries_then_manual_request_recovers() {
    let h = Harness::new();
    h.driver.fail_starts.store(4, Ordering::SeqCst);

    let status = h.m().get_status();
    assert!(!status.monitoring_ok);
    assert_eq!(h.driver.starts.load(Ordering::SeqCst), 1);
    assert_eq!(status.notice.as_ref().unwrap().code, "monitorError");

    h.advance(1_000);
    assert_eq!(h.driver.starts.load(Ordering::SeqCst), 2);
    h.advance(2_000);
    assert_eq!(h.driver.starts.load(Ordering::SeqCst), 3);
    h.advance(4_000);
    assert_eq!(h.driver.starts.load(Ordering::SeqCst), 4);
    h.advance(10_000);
    assert_eq!(
        h.driver.starts.load(Ordering::SeqCst),
        4,
        "retries exhausted"
    );
    assert!(!h.snapshot_status().monitoring_ok);

    assert!(h.m().request_start(ScanType::Quick).unwrap().accepted);
    assert_eq!(
        h.driver.starts.load(Ordering::SeqCst),
        5,
        "manual request retries"
    );
    assert!(h.snapshot_status().monitoring_ok);
    assert_eq!(h.launcher.count(), 1);
}

#[test]
fn action_log_records_start_outcomes_and_cancel() {
    let h = Harness::new();
    let _ = h.ready();

    // Declined elevation.
    assert!(h.m().request_start(ScanType::Quick).unwrap().accepted);
    let actions = h.actions();
    assert_eq!(actions.len(), 1);
    assert_eq!(actions[0].action_type, "scan.start");
    assert_eq!(actions[0].target.as_deref(), Some("quick"));
    assert_eq!(
        actions[0].status,
        crate::actions::types::ActionStatus::Pending
    );
    h.launch_event(HelperAction::StartQuick, LauncherEvent::LaunchCancelled);
    let actions = h.actions();
    assert_eq!(
        actions[0].status,
        crate::actions::types::ActionStatus::Declined
    );
    assert_eq!(
        actions[0].error_code.as_deref(),
        Some("elevation_cancelled")
    );
    assert!(actions[0].completed_at_unix_ms.is_some());

    // Successful start adoption followed by a successful cancel request and stop event.
    assert!(h.m().request_start(ScanType::Quick).unwrap().accepted);
    h.launch_event(HelperAction::StartQuick, LauncherEvent::LaunchAccepted);
    let t = h.now() as i64;
    h.send_event(&start_event(200, "{ACT-1}", t, ScanType::Quick));
    let actions = h.actions();
    assert_eq!(actions.len(), 2);
    assert_eq!(
        actions[0].status,
        crate::actions::types::ActionStatus::Succeeded
    );
    assert!(actions[0]
        .outcome
        .as_deref()
        .unwrap()
        .contains("Quick scan started"));
    assert!(actions[0].outcome.as_deref().unwrap().contains("{ACT-1}"));

    assert!(h.m().request_cancel().unwrap().accepted);
    h.launch_event(HelperAction::Cancel, LauncherEvent::LaunchAccepted);
    h.launch_event(HelperAction::Cancel, LauncherEvent::HelperExited(0));
    let actions = h.actions();
    assert_eq!(actions.len(), 3);
    assert_eq!(actions[0].action_type, "scan.cancel");
    assert_eq!(
        actions[0].status,
        crate::actions::types::ActionStatus::Succeeded
    );
    h.send_event(&stop_event(201, "{ACT-1}", t + 5_000, Some("Unknown")));
    // Completed cancel action stays succeeded after the terminal stop event.
    let actions = h.actions();
    assert_eq!(
        actions[0].status,
        crate::actions::types::ActionStatus::Succeeded
    );
}

#[test]
fn action_log_records_failed_starts_and_cancel_helper_failures() {
    let h = Harness::new();
    let _ = h.ready();
    assert!(h.m().request_start(ScanType::Full).unwrap().accepted);
    h.launch_event(HelperAction::StartFull, LauncherEvent::LaunchAccepted);
    h.launch_event(
        HelperAction::StartFull,
        LauncherEvent::HelperExited(helper_exit::ACCESS_DENIED),
    );
    h.advance(HELPER_EXIT_GRACE_MS);
    let actions = h.actions();
    assert_eq!(actions[0].action_type, "scan.start");
    assert_eq!(actions[0].target.as_deref(), Some("full"));
    assert_eq!(
        actions[0].status,
        crate::actions::types::ActionStatus::Failed
    );
    assert_eq!(actions[0].error_code.as_deref(), Some("helper_exit_10"));

    let t = h.now() as i64;
    h.send_event(&start_event(210, "{ACT-2}", t, ScanType::Quick));
    assert!(h.m().request_cancel().unwrap().accepted);
    h.launch_event(HelperAction::Cancel, LauncherEvent::LaunchAccepted);
    h.launch_event(HelperAction::Cancel, LauncherEvent::HelperExited(10));
    let actions = h.actions();
    assert_eq!(actions[0].action_type, "scan.cancel");
    assert_eq!(
        actions[0].status,
        crate::actions::types::ActionStatus::Failed
    );
    assert_eq!(
        actions[0].error_code.as_deref(),
        Some("cancel_helper_exit_10")
    );
}

#[test]
fn action_log_records_uac_decline_when_external_scan_appeared() {
    let h = Harness::new();
    let _ = h.ready();
    assert!(h.m().request_start(ScanType::Quick).unwrap().accepted);
    let t = h.now() as i64;
    h.send_event(&start_event(220, "{EXT-ACT}", t, ScanType::Quick));
    h.launch_event(HelperAction::StartQuick, LauncherEvent::LaunchCancelled);
    let actions = h.actions();
    assert_eq!(actions.len(), 1, "external scan is not an AegisAV action");
    assert_eq!(actions[0].action_type, "scan.start");
    assert_eq!(
        actions[0].status,
        crate::actions::types::ActionStatus::Declined
    );
}

#[test]
fn debounced_status_emission_collapses_rapid_changes() {
    let h = Harness::new();
    let _ = h.ready();
    h.flush();
    h.take_emissions();
    let t = h.now() as i64;
    h.send_event(&start_event(180, "{EMIT}", t, ScanType::Quick));
    h.send_event(&base_event(181, EVENT_SCAN_PAUSED, "{EMIT}", t + 1));
    h.send_event(&base_event(182, EVENT_SCAN_RESUMED, "{EMIT}", t + 2));
    h.send_event(&finish_event(183, "{EMIT}", t + 3, 1));
    assert!(
        h.take_emissions().is_empty(),
        "nothing emitted before debounce window"
    );
    h.flush();
    let emitted = h.take_emissions();
    assert_eq!(emitted.len(), 1);
    assert!(emitted[0].active.is_none());
    assert_eq!(
        emitted[0].last_scan.as_ref().unwrap().status,
        RecordStatus::Completed
    );
}
