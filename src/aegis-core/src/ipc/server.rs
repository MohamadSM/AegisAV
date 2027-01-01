use serde::Serialize;
use serde_json::Value;
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::actions::ActionLog;
use crate::defender::{DefenderCoordinator, DefenderService};
use crate::diagnostics;
use crate::emergency::EmergencyService;
use crate::error::{CoreError, ErrorCode};
use crate::ipc::protocol::{self, Request, MAX_INBOUND_LINE_BYTES};
use crate::log;
use crate::notifications;
use crate::recovery::{RecoveryService, RegistryAppsProvider};
use crate::reports;
use crate::scan::elevation::ShellElevatedLauncher;
use crate::scan::manager::{ScanManager, ScanManagerConfig, DEFAULT_READY_TIMEOUT_MS};
use crate::scan::monitor::SystemMonitorDriver;
use crate::scan::types::ScanType;
use crate::settings::{SettingsStore, ThemePreference, UiSettings};
use crate::smart::SmartService;
use crate::startup::{self, StartupService, WindowsStartupBackend};
use crate::storage::ScanHistoryStore;
use crate::system::{self, PROTOCOL_VERSION};
use crate::threats::{
    CimThreatFetcher, ThreatService, MAX_THREATS_PAGE_LIMIT, MAX_THREATS_PAGE_OFFSET,
};

type SharedWriter = Arc<Mutex<BufWriter<io::Stdout>>>;

enum ReadOutcome {
    Eof,
    Line,
    TooLong,
}

pub fn run_stdio(shutdown: Arc<AtomicBool>) -> i32 {
    let started = Instant::now();
    let writer: SharedWriter = Arc::new(Mutex::new(BufWriter::new(io::stdout())));
    let settings = SettingsStore::new();
    let coordinator = Arc::new(DefenderCoordinator::new());
    let defender_service = Arc::new(DefenderService::new());
    let history = match ScanHistoryStore::open_default() {
        Ok(store) => Some(Arc::new(store)),
        Err(err) => {
            log::warn("scan_history_unavailable", &err.to_string());
            None
        }
    };
    let action_log = ActionLog::new(history.clone(), Arc::new(system::now_unix_ms));
    let scan_manager = ScanManager::new(ScanManagerConfig {
        launcher: Arc::new(ShellElevatedLauncher::new()),
        monitor_driver: Arc::new(SystemMonitorDriver),
        history: history.clone(),
        action_log: Some(Arc::clone(&action_log)),
        clock: Arc::new(system::now_unix_ms),
        boot_time_unix_ms: Arc::new(system::boot_time_unix_ms),
        on_status: {
            let writer = Arc::clone(&writer);
            Arc::new(move |status| {
                write_value(&writer, &protocol::event_message("scan.status", &status));
            })
        },
        on_terminal: {
            let defender = Arc::clone(&defender_service);
            Arc::new(move || defender.invalidate_cache())
        },
        shutdown: Arc::clone(&shutdown),
        ready_timeout: Duration::from_millis(DEFAULT_READY_TIMEOUT_MS),
    });
    let threat_service = ThreatService::new(
        history.clone(),
        Arc::new(CimThreatFetcher),
        Arc::clone(&shutdown),
        {
            let writer = Arc::clone(&writer);
            Arc::new(move |status| {
                write_value(&writer, &protocol::event_message("threats.status", &status));
            })
        },
        Arc::new(system::now_unix_ms),
    );
    let smart_service = SmartService::new(crate::smart::SmartServiceConfig {
        store: history.clone(),
        threats: Arc::clone(&threat_service),
        launcher: Arc::new(ShellElevatedLauncher::new()),
        action_log: Arc::clone(&action_log),
        overview_provider: {
            let defender = Arc::clone(&defender_service);
            let shutdown = Arc::clone(&shutdown);
            Arc::new(move |force| defender.get_overview(force, &shutdown))
        },
        shutdown: Arc::clone(&shutdown),
        clock: Arc::new(system::now_unix_ms),
        on_update_status: {
            let writer = Arc::clone(&writer);
            Arc::new(move |status| {
                write_value(
                    &writer,
                    &protocol::event_message("smart.update_status", &status),
                );
            })
        },
    });
    let emergency_service = EmergencyService::new(
        history.clone(),
        Arc::clone(&threat_service),
        {
            let defender = Arc::clone(&defender_service);
            let shutdown = Arc::clone(&shutdown);
            Arc::new(move |force| defender.get_overview(force, &shutdown))
        },
        Arc::clone(&shutdown),
        Arc::new(system::now_unix_ms),
    );
    let startup_service = StartupService::new(
        history.clone(),
        Arc::new(WindowsStartupBackend),
        Arc::clone(&action_log),
        startup::default_backup_dir(),
        Arc::new(system::now_unix_ms),
    );
    let recovery_service = RecoveryService::new(
        history.clone(),
        Arc::clone(&threat_service),
        Arc::new(RegistryAppsProvider),
        Arc::clone(&shutdown),
        Arc::new(system::now_unix_ms),
    );

    log::info(
        "started",
        &format!("protocol={PROTOCOL_VERSION} pid={}", std::process::id()),
    );
    let ready_payload = serde_json::json!({
        "protocolVersion": PROTOCOL_VERSION,
        "coreVersion": env!("CARGO_PKG_VERSION"),
    });
    write_value(
        &writer,
        &protocol::event_message("core.ready", &ready_payload),
    );

    let stdin = io::stdin();
    let mut reader = BufReader::new(stdin.lock());
    let mut workers: Vec<JoinHandle<()>> = Vec::new();
    let mut line: Vec<u8> = Vec::new();
    let mut exit_code = 0i32;

    loop {
        line.clear();
        match read_line_limited(&mut reader, &mut line, MAX_INBOUND_LINE_BYTES) {
            Ok(ReadOutcome::Eof) => {
                log::info("stdin_closed", "reason=eof");
                break;
            }
            Ok(ReadOutcome::TooLong) => {
                log::warn("message_rejected", "reason=too_large");
                let err = CoreError::new(
                    ErrorCode::MessageTooLarge,
                    format!("Message exceeds the {MAX_INBOUND_LINE_BYTES}-byte limit."),
                    false,
                );
                write_value(&writer, &protocol::error_response(None, &err));
            }
            Ok(ReadOutcome::Line) => {
                let trimmed = trim_ascii(&line);
                if trimmed.is_empty() {
                    let err = CoreError::invalid_request("Empty message.");
                    write_value(&writer, &protocol::error_response(None, &err));
                    continue;
                }
                match protocol::parse_request(trimmed) {
                    Err((id, err)) => {
                        write_value(&writer, &protocol::error_response(id, &err));
                    }
                    Ok(request) => {
                        let should_exit = handle_request(
                            request,
                            &writer,
                            &settings,
                            &coordinator,
                            &defender_service,
                            &scan_manager,
                            &threat_service,
                            &action_log,
                            &smart_service,
                            &emergency_service,
                            &startup_service,
                            &recovery_service,
                            &history,
                            &shutdown,
                            started,
                            &mut workers,
                        );
                        if should_exit {
                            break;
                        }
                    }
                }
            }
            Err(err) => {
                log::error("stdin_read_error", &format!("kind={:?}", err.kind()));
                exit_code = 1;
                break;
            }
        }
        workers.retain(|handle| !handle.is_finished());
    }

    shutdown.store(true, Ordering::SeqCst);
    scan_manager.shutdown();
    threat_service.shutdown();
    for worker in workers {
        let _ = worker.join();
    }
    log::info("stopped", &format!("exit_code={exit_code}"));
    exit_code
}

#[allow(clippy::too_many_arguments)]
fn handle_request(
    request: Request,
    writer: &SharedWriter,
    settings: &SettingsStore,
    coordinator: &Arc<DefenderCoordinator>,
    defender_service: &Arc<DefenderService>,
    scan_manager: &Arc<ScanManager>,
    threat_service: &Arc<ThreatService>,
    action_log: &Arc<ActionLog>,
    smart_service: &Arc<SmartService>,
    emergency_service: &Arc<EmergencyService>,
    startup_service: &Arc<StartupService>,
    recovery_service: &Arc<RecoveryService>,
    history: &Option<Arc<ScanHistoryStore>>,
    shutdown: &Arc<AtomicBool>,
    started: Instant,
    workers: &mut Vec<JoinHandle<()>>,
) -> bool {
    match request.method.as_str() {
        "system.health" => {
            let result = protocol::ensure_empty_params(&request.params)
                .map(|_| system::health(started.elapsed().as_millis() as u64));
            respond(writer, request.id, result);
            false
        }
        "system.shutdown" => match protocol::ensure_empty_params(&request.params) {
            Ok(()) => {
                let result = serde_json::json!({ "shuttingDown": true });
                write_value(writer, &protocol::ok_response(request.id, &result));
                true
            }
            Err(err) => {
                write_value(writer, &protocol::error_response(Some(request.id), &err));
                false
            }
        },
        "settings.get" => {
            let result = protocol::ensure_empty_params(&request.params).map(|_| settings.load());
            respond(writer, request.id, result);
            false
        }
        "settings.set_theme" => {
            let result = parse_theme(&request.params).and_then(|theme| {
                let updated = UiSettings { theme };
                settings.save(&updated).map_err(CoreError::internal)?;
                Ok(updated)
            });
            respond(writer, request.id, result);
            false
        }
        "defender.get_overview" => {
            let force_refresh = match parse_overview_params(&request.params) {
                Ok(value) => value,
                Err(err) => {
                    write_value(writer, &protocol::error_response(Some(request.id), &err));
                    return false;
                }
            };
            if !coordinator.try_acquire() {
                let err = CoreError::busy("Another Defender operation is already running.");
                write_value(writer, &protocol::error_response(Some(request.id), &err));
                return false;
            }
            let writer = Arc::clone(writer);
            let coordinator = Arc::clone(coordinator);
            let service = Arc::clone(defender_service);
            let shutdown = Arc::clone(shutdown);
            let id = request.id;
            let handle = thread::spawn(move || {
                let result = if shutdown.load(Ordering::SeqCst) {
                    Err(CoreError::shutting_down())
                } else {
                    service.get_overview(force_refresh, &shutdown)
                };
                coordinator.release();
                match result {
                    Ok(overview) => write_value(&writer, &protocol::ok_response(id, &overview)),
                    Err(err) => write_value(&writer, &protocol::error_response(Some(id), &err)),
                }
            });
            workers.push(handle);
            false
        }
        "scan.get_status" => {
            let result =
                protocol::ensure_empty_params(&request.params).map(|_| scan_manager.get_status());
            respond(writer, request.id, result);
            false
        }
        "scan.start" => {
            let result = parse_scan_start_params(&request.params)
                .and_then(|scan_type| scan_manager.request_start(scan_type));
            respond(writer, request.id, result);
            false
        }
        "scan.cancel" => {
            let result = parse_scan_cancel_params(&request.params)
                .and_then(|_| scan_manager.request_cancel());
            respond(writer, request.id, result);
            false
        }
        "scan.get_history" => {
            let result = parse_scan_history_params(&request.params)
                .and_then(|(limit, before_id)| scan_manager.get_history(limit, before_id));
            respond(writer, request.id, result);
            false
        }
        "threats.get_overview" => {
            let result =
                protocol::ensure_empty_params(&request.params).map(|_| threat_service.overview());
            respond(writer, request.id, result);
            false
        }
        "threats.refresh" => {
            let result = protocol::ensure_empty_params(&request.params)
                .and_then(|_| threat_service.request_refresh());
            respond(writer, request.id, result);
            false
        }
        "threats.list" => {
            let result = parse_threats_list_params(&request.params).and_then(
                |(limit, offset, only_active)| {
                    threat_service.list_threats(limit, offset, only_active)
                },
            );
            respond(writer, request.id, result);
            false
        }
        "threats.list_detections" => {
            let result = parse_threat_detections_params(&request.params).and_then(
                |(limit, offset, threat_id)| {
                    threat_service.list_detections(limit, offset, threat_id)
                },
            );
            respond(writer, request.id, result);
            false
        }
        "actions.list" => {
            let result = parse_actions_list_params(&request.params).and_then(
                |(limit, offset, action_type)| {
                    action_log.list(limit, offset, action_type.as_deref())
                },
            );
            respond(writer, request.id, result);
            false
        }
        "smart.get_health" => {
            if let Err(err) = protocol::ensure_empty_params(&request.params) {
                write_value(writer, &protocol::error_response(Some(request.id), &err));
                return false;
            }
            let service = Arc::clone(smart_service);
            let writer = Arc::clone(writer);
            let id = request.id;
            let handle = thread::spawn(move || {
                let health = service.get_health();
                write_value(&writer, &protocol::ok_response(id, &health));
            });
            workers.push(handle);
            false
        }
        "smart.get_update_status" => {
            let result = protocol::ensure_empty_params(&request.params)
                .map(|_| smart_service.get_update_status());
            respond(writer, request.id, result);
            false
        }
        "smart.update_signatures" => {
            let result = parse_scan_cancel_params(&request.params)
                .and_then(|_| smart_service.request_update());
            respond(writer, request.id, result);
            false
        }
        "emergency.get_status" => {
            if let Err(err) = protocol::ensure_empty_params(&request.params) {
                write_value(writer, &protocol::error_response(Some(request.id), &err));
                return false;
            }
            let service = Arc::clone(emergency_service);
            let writer = Arc::clone(writer);
            let id = request.id;
            let handle = thread::spawn(move || {
                let status = service.get_status();
                write_value(&writer, &protocol::ok_response(id, &status));
            });
            workers.push(handle);
            false
        }
        "startup.list" => {
            let result =
                protocol::ensure_empty_params(&request.params).and_then(|_| startup_service.list());
            respond(writer, request.id, result);
            false
        }
        "startup.disable" => {
            let result = parse_startup_mutation_params(&request.params)
                .and_then(|id| startup_service.disable(&id));
            respond(writer, request.id, result);
            false
        }
        "startup.restore" => {
            let result = parse_startup_mutation_params(&request.params)
                .and_then(|id| startup_service.restore(&id));
            respond(writer, request.id, result);
            false
        }
        "recovery.get_overview" => {
            if let Err(err) = protocol::ensure_empty_params(&request.params) {
                write_value(writer, &protocol::error_response(Some(request.id), &err));
                return false;
            }
            let service = Arc::clone(recovery_service);
            let writer = Arc::clone(writer);
            let id = request.id;
            let handle = thread::spawn(move || {
                let overview = service.get_overview();
                write_value(&writer, &protocol::ok_response(id, &overview));
            });
            workers.push(handle);
            false
        }
        "notifications.get_feed" => {
            let result =
                parse_feed_params(&request.params).and_then(|(limit, offset)| match history {
                    Some(store) => notifications::build_feed(store, limit, offset),
                    None => Err(CoreError::storage_unavailable(
                        "Notification history storage is not available.",
                    )),
                });
            respond(writer, request.id, result);
            false
        }
        "system.get_diagnostics" => {
            let result = protocol::ensure_empty_params(&request.params)
                .map(|_| diagnostics::collect(history.as_ref(), threat_service, started));
            respond(writer, request.id, result);
            false
        }
        "reports.generate" => {
            let format = match parse_report_params(&request.params) {
                Ok(format) => format,
                Err(err) => {
                    write_value(writer, &protocol::error_response(Some(request.id), &err));
                    return false;
                }
            };
            let smart = Arc::clone(smart_service);
            let threats = Arc::clone(threat_service);
            let store = history.clone();
            let writer = Arc::clone(writer);
            let id = request.id;
            let handle = thread::spawn(move || {
                let health = smart.get_health();
                let diag = diagnostics::collect(store.as_ref(), &threats, started);
                let scans = store
                    .as_ref()
                    .and_then(|s| s.list_history(10, None).ok())
                    .map(|(items, _)| items)
                    .unwrap_or_default();
                let actions = store
                    .as_ref()
                    .and_then(|s| s.list_actions(10, 0, None).ok())
                    .map(|(items, _)| items)
                    .unwrap_or_default();
                match reports::generate(&format, &health, &diag, &scans, &actions) {
                    Ok(document) => write_value(&writer, &protocol::ok_response(id, &document)),
                    Err(err) => write_value(&writer, &protocol::error_response(Some(id), &err)),
                }
            });
            workers.push(handle);
            false
        }
        other => {
            let err = CoreError::method_not_found(other);
            write_value(writer, &protocol::error_response(Some(request.id), &err));
            false
        }
    }
}

fn respond<T: Serialize>(writer: &SharedWriter, id: u64, result: Result<T, CoreError>) {
    match result {
        Ok(value) => write_value(writer, &protocol::ok_response(id, &value)),
        Err(err) => write_value(writer, &protocol::error_response(Some(id), &err)),
    }
}

fn parse_theme(params: &Value) -> Result<ThemePreference, CoreError> {
    let Some(obj) = params.as_object() else {
        return Err(CoreError::invalid_params(
            "Parameters must be an object with a 'theme' field.",
        ));
    };
    match obj.get("theme").and_then(Value::as_str) {
        Some("system") => Ok(ThemePreference::System),
        Some("light") => Ok(ThemePreference::Light),
        Some("dark") => Ok(ThemePreference::Dark),
        Some(_) => Err(CoreError::invalid_params(
            "Theme must be one of: system, light, dark.",
        )),
        None => Err(CoreError::invalid_params("Missing required field: theme.")),
    }
}

fn parse_overview_params(params: &Value) -> Result<bool, CoreError> {
    match params {
        Value::Null => Ok(false),
        Value::Object(map) => {
            for key in map.keys() {
                if key != "forceRefresh" {
                    return Err(CoreError::invalid_params(format!(
                        "Unknown parameter: {key}"
                    )));
                }
            }
            match map.get("forceRefresh") {
                None => Ok(false),
                Some(Value::Bool(value)) => Ok(*value),
                Some(_) => Err(CoreError::invalid_params(
                    "'forceRefresh' must be a boolean.",
                )),
            }
        }
        _ => Err(CoreError::invalid_params("Parameters must be an object.")),
    }
}

fn parse_scan_start_params(params: &Value) -> Result<ScanType, CoreError> {
    let Some(obj) = params.as_object() else {
        return Err(CoreError::invalid_params(
            "Parameters must be an object with 'scanType' and 'consent'.",
        ));
    };
    for key in obj.keys() {
        if key != "scanType" && key != "consent" {
            return Err(CoreError::invalid_params(format!(
                "Unknown parameter: {key}"
            )));
        }
    }
    let scan_type = match obj.get("scanType") {
        Some(Value::String(value)) if value == "quick" => ScanType::Quick,
        Some(Value::String(value)) if value == "full" => ScanType::Full,
        Some(Value::String(_)) => {
            return Err(CoreError::invalid_params(
                "'scanType' must be 'quick' or 'full'.",
            ));
        }
        Some(_) => {
            return Err(CoreError::invalid_params("'scanType' must be a string."));
        }
        None => {
            return Err(CoreError::invalid_params(
                "Missing required field: scanType.",
            ));
        }
    };
    match obj.get("consent") {
        Some(Value::Bool(true)) => {}
        Some(Value::Bool(false)) => {
            return Err(CoreError::invalid_params(
                "Explicit consent is required: 'consent' must be true.",
            ));
        }
        Some(_) => {
            return Err(CoreError::invalid_params(
                "'consent' must be the boolean true.",
            ));
        }
        None => {
            return Err(CoreError::invalid_params(
                "Missing required field: consent.",
            ));
        }
    }
    Ok(scan_type)
}

fn parse_scan_cancel_params(params: &Value) -> Result<(), CoreError> {
    let Some(obj) = params.as_object() else {
        return Err(CoreError::invalid_params(
            "Parameters must be an object with 'consent'.",
        ));
    };
    for key in obj.keys() {
        if key != "consent" {
            return Err(CoreError::invalid_params(format!(
                "Unknown parameter: {key}"
            )));
        }
    }
    match obj.get("consent") {
        Some(Value::Bool(true)) => Ok(()),
        Some(Value::Bool(false)) => Err(CoreError::invalid_params(
            "Explicit consent is required: 'consent' must be true.",
        )),
        Some(_) => Err(CoreError::invalid_params(
            "'consent' must be the boolean true.",
        )),
        None => Err(CoreError::invalid_params(
            "Missing required field: consent.",
        )),
    }
}

fn parse_scan_history_params(params: &Value) -> Result<(Option<usize>, Option<i64>), CoreError> {
    match params {
        Value::Null => Ok((None, None)),
        Value::Object(map) => {
            for key in map.keys() {
                if key != "limit" && key != "beforeId" {
                    return Err(CoreError::invalid_params(format!(
                        "Unknown parameter: {key}"
                    )));
                }
            }
            let limit = match map.get("limit") {
                None => None,
                Some(Value::Number(number)) => {
                    let Some(value) = number.as_u64() else {
                        return Err(CoreError::invalid_params(
                            "'limit' must be an integer between 1 and 100.",
                        ));
                    };
                    if !(1..=100).contains(&value) {
                        return Err(CoreError::invalid_params(
                            "'limit' must be an integer between 1 and 100.",
                        ));
                    }
                    Some(value as usize)
                }
                Some(_) => {
                    return Err(CoreError::invalid_params(
                        "'limit' must be an integer between 1 and 100.",
                    ));
                }
            };
            let before_id = match map.get("beforeId") {
                None => None,
                Some(Value::Number(number)) => {
                    let Some(value) = number.as_i64() else {
                        return Err(CoreError::invalid_params(
                            "'beforeId' must be a positive integer.",
                        ));
                    };
                    if value <= 0 {
                        return Err(CoreError::invalid_params(
                            "'beforeId' must be a positive integer.",
                        ));
                    }
                    Some(value)
                }
                Some(_) => {
                    return Err(CoreError::invalid_params(
                        "'beforeId' must be a positive integer.",
                    ));
                }
            };
            Ok((limit, before_id))
        }
        _ => Err(CoreError::invalid_params("Parameters must be an object.")),
    }
}

fn parse_page_limit(value: Option<&Value>) -> Result<Option<usize>, CoreError> {
    match value {
        None => Ok(None),
        Some(Value::Number(number)) => {
            let Some(parsed) = number.as_u64() else {
                return Err(CoreError::invalid_params(format!(
                    "'limit' must be an integer between 1 and {MAX_THREATS_PAGE_LIMIT}."
                )));
            };
            if parsed == 0 || parsed > MAX_THREATS_PAGE_LIMIT as u64 {
                return Err(CoreError::invalid_params(format!(
                    "'limit' must be an integer between 1 and {MAX_THREATS_PAGE_LIMIT}."
                )));
            }
            Ok(Some(parsed as usize))
        }
        Some(_) => Err(CoreError::invalid_params(format!(
            "'limit' must be an integer between 1 and {MAX_THREATS_PAGE_LIMIT}."
        ))),
    }
}

fn parse_page_offset(value: Option<&Value>) -> Result<Option<i64>, CoreError> {
    match value {
        None => Ok(None),
        Some(Value::Number(number)) => {
            let Some(parsed) = number.as_i64() else {
                return Err(CoreError::invalid_params(format!(
                    "'offset' must be an integer between 0 and {MAX_THREATS_PAGE_OFFSET}."
                )));
            };
            if !(0..=MAX_THREATS_PAGE_OFFSET).contains(&parsed) {
                return Err(CoreError::invalid_params(format!(
                    "'offset' must be an integer between 0 and {MAX_THREATS_PAGE_OFFSET}."
                )));
            }
            Ok(Some(parsed))
        }
        Some(_) => Err(CoreError::invalid_params(format!(
            "'offset' must be an integer between 0 and {MAX_THREATS_PAGE_OFFSET}."
        ))),
    }
}

fn parse_threats_list_params(
    params: &Value,
) -> Result<(Option<usize>, Option<i64>, bool), CoreError> {
    match params {
        Value::Null => Ok((None, None, false)),
        Value::Object(map) => {
            for key in map.keys() {
                if key != "limit" && key != "offset" && key != "onlyActive" {
                    return Err(CoreError::invalid_params(format!(
                        "Unknown parameter: {key}"
                    )));
                }
            }
            let limit = parse_page_limit(map.get("limit"))?;
            let offset = parse_page_offset(map.get("offset"))?;
            let only_active = match map.get("onlyActive") {
                None => false,
                Some(Value::Bool(value)) => *value,
                Some(_) => {
                    return Err(CoreError::invalid_params("'onlyActive' must be a boolean."));
                }
            };
            Ok((limit, offset, only_active))
        }
        _ => Err(CoreError::invalid_params("Parameters must be an object.")),
    }
}

type ThreatDetectionsParams = (Option<usize>, Option<i64>, Option<i64>);
type ActionsListParams = (Option<usize>, Option<i64>, Option<String>);

fn parse_threat_detections_params(params: &Value) -> Result<ThreatDetectionsParams, CoreError> {
    match params {
        Value::Null => Ok((None, None, None)),
        Value::Object(map) => {
            for key in map.keys() {
                if key != "limit" && key != "offset" && key != "threatId" {
                    return Err(CoreError::invalid_params(format!(
                        "Unknown parameter: {key}"
                    )));
                }
            }
            let limit = parse_page_limit(map.get("limit"))?;
            let offset = parse_page_offset(map.get("offset"))?;
            let threat_id = match map.get("threatId") {
                None => None,
                Some(Value::Number(number)) => {
                    let Some(id) = number.as_i64() else {
                        return Err(CoreError::invalid_params(
                            "'threatId' must be a positive integer.",
                        ));
                    };
                    if id <= 0 {
                        return Err(CoreError::invalid_params(
                            "'threatId' must be a positive integer.",
                        ));
                    }
                    Some(id)
                }
                Some(_) => {
                    return Err(CoreError::invalid_params(
                        "'threatId' must be a positive integer.",
                    ));
                }
            };
            Ok((limit, offset, threat_id))
        }
        _ => Err(CoreError::invalid_params("Parameters must be an object.")),
    }
}

fn parse_actions_list_params(params: &Value) -> Result<ActionsListParams, CoreError> {
    match params {
        Value::Null => Ok((None, None, None)),
        Value::Object(map) => {
            for key in map.keys() {
                if key != "limit" && key != "offset" && key != "type" {
                    return Err(CoreError::invalid_params(format!(
                        "Unknown parameter: {key}"
                    )));
                }
            }
            let limit = match map.get("limit") {
                None => None,
                Some(Value::Number(number)) => {
                    let Some(value) = number.as_u64() else {
                        return Err(CoreError::invalid_params(
                            "'limit' must be an integer between 1 and 100.",
                        ));
                    };
                    if !(1..=100).contains(&value) {
                        return Err(CoreError::invalid_params(
                            "'limit' must be an integer between 1 and 100.",
                        ));
                    }
                    Some(value as usize)
                }
                Some(_) => {
                    return Err(CoreError::invalid_params(
                        "'limit' must be an integer between 1 and 100.",
                    ));
                }
            };
            let offset = match map.get("offset") {
                None => None,
                Some(Value::Number(number)) => {
                    let Some(value) = number.as_i64() else {
                        return Err(CoreError::invalid_params(
                            "'offset' must be an integer between 0 and 1000000.",
                        ));
                    };
                    if !(0..=1_000_000).contains(&value) {
                        return Err(CoreError::invalid_params(
                            "'offset' must be an integer between 0 and 1000000.",
                        ));
                    }
                    Some(value)
                }
                Some(_) => {
                    return Err(CoreError::invalid_params(
                        "'offset' must be an integer between 0 and 1000000.",
                    ));
                }
            };
            let action_type = match map.get("type") {
                None => None,
                Some(Value::String(value)) => Some(value.clone()),
                Some(_) => {
                    return Err(CoreError::invalid_params("'type' must be a string."));
                }
            };
            Ok((limit, offset, action_type))
        }
        _ => Err(CoreError::invalid_params("Parameters must be an object.")),
    }
}

fn parse_startup_mutation_params(params: &Value) -> Result<String, CoreError> {
    let Some(obj) = params.as_object() else {
        return Err(CoreError::invalid_params(
            "Parameters must be an object with 'id' and 'consent'.",
        ));
    };
    for key in obj.keys() {
        if key != "id" && key != "consent" {
            return Err(CoreError::invalid_params(format!(
                "Unknown parameter: {key}"
            )));
        }
    }
    match obj.get("consent") {
        Some(Value::Bool(true)) => {}
        Some(Value::Bool(false)) => {
            return Err(CoreError::invalid_params(
                "Explicit consent is required: 'consent' must be true.",
            ));
        }
        Some(_) => {
            return Err(CoreError::invalid_params(
                "'consent' must be the boolean true.",
            ));
        }
        None => {
            return Err(CoreError::invalid_params(
                "Missing required field: consent.",
            ));
        }
    }
    match obj.get("id") {
        Some(Value::String(value)) if !value.trim().is_empty() && value.len() <= 512 => {
            Ok(value.clone())
        }
        Some(Value::String(_)) => Err(CoreError::invalid_params(
            "'id' must be a non-empty string of at most 512 bytes.",
        )),
        Some(_) => Err(CoreError::invalid_params("'id' must be a string.")),
        None => Err(CoreError::invalid_params("Missing required field: id.")),
    }
}

fn parse_feed_params(params: &Value) -> Result<(Option<usize>, Option<i64>), CoreError> {
    match params {
        Value::Null => Ok((None, None)),
        Value::Object(map) => {
            for key in map.keys() {
                if key != "limit" && key != "offset" {
                    return Err(CoreError::invalid_params(format!(
                        "Unknown parameter: {key}"
                    )));
                }
            }
            let limit = match map.get("limit") {
                None => None,
                Some(Value::Number(number)) => {
                    let Some(value) = number.as_u64() else {
                        return Err(CoreError::invalid_params(
                            "'limit' must be an integer between 1 and 100.",
                        ));
                    };
                    if !(1..=100).contains(&value) {
                        return Err(CoreError::invalid_params(
                            "'limit' must be an integer between 1 and 100.",
                        ));
                    }
                    Some(value as usize)
                }
                Some(_) => {
                    return Err(CoreError::invalid_params(
                        "'limit' must be an integer between 1 and 100.",
                    ));
                }
            };
            let offset = match map.get("offset") {
                None => None,
                Some(Value::Number(number)) => {
                    let Some(value) = number.as_i64() else {
                        return Err(CoreError::invalid_params(
                            "'offset' must be an integer between 0 and 1000000.",
                        ));
                    };
                    if !(0..=1_000_000).contains(&value) {
                        return Err(CoreError::invalid_params(
                            "'offset' must be an integer between 0 and 1000000.",
                        ));
                    }
                    Some(value)
                }
                Some(_) => {
                    return Err(CoreError::invalid_params(
                        "'offset' must be an integer between 0 and 1000000.",
                    ));
                }
            };
            Ok((limit, offset))
        }
        _ => Err(CoreError::invalid_params("Parameters must be an object.")),
    }
}

fn parse_report_params(params: &Value) -> Result<String, CoreError> {
    let Some(obj) = params.as_object() else {
        return Err(CoreError::invalid_params(
            "Parameters must be an object with 'format'.",
        ));
    };
    for key in obj.keys() {
        if key != "format" {
            return Err(CoreError::invalid_params(format!(
                "Unknown parameter: {key}"
            )));
        }
    }
    match obj.get("format").and_then(Value::as_str) {
        Some("markdown") => Ok("markdown".to_string()),
        Some("json") => Ok("json".to_string()),
        Some(_) => Err(CoreError::invalid_params(
            "'format' must be 'markdown' or 'json'.",
        )),
        None => Err(CoreError::invalid_params("Missing required field: format.")),
    }
}

fn write_value(writer: &SharedWriter, value: &Value) {
    let Ok(mut line) = serde_json::to_string(value) else {
        return;
    };
    line.push('\n');
    if let Ok(stdout) = writer.lock() {
        let mut guard = stdout;
        let _ = guard.write_all(line.as_bytes());
        let _ = guard.flush();
    }
}

fn trim_ascii(mut bytes: &[u8]) -> &[u8] {
    while let Some((first, rest)) = bytes.split_first() {
        if first.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    while let Some((last, rest)) = bytes.split_last() {
        if last.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

fn read_line_limited<R: BufRead>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max: usize,
) -> io::Result<ReadOutcome> {
    let mut too_long = false;
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            if too_long {
                return Ok(ReadOutcome::TooLong);
            }
            return Ok(if out.is_empty() {
                ReadOutcome::Eof
            } else {
                ReadOutcome::Line
            });
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            if !too_long {
                if out.len() + pos > max {
                    too_long = true;
                    out.clear();
                } else {
                    out.extend_from_slice(&available[..pos]);
                }
            }
            reader.consume(pos + 1);
            return Ok(if too_long {
                ReadOutcome::TooLong
            } else {
                ReadOutcome::Line
            });
        }
        let len = available.len();
        if !too_long {
            if out.len() + len > max {
                too_long = true;
                out.clear();
            } else {
                out.extend_from_slice(available);
            }
        }
        reader.consume(len);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn overview_params_default_to_no_force_refresh() {
        assert!(!parse_overview_params(&Value::Null).unwrap());
        assert!(!parse_overview_params(&json!({})).unwrap());
        assert!(parse_overview_params(&json!({"forceRefresh": true})).unwrap());
        assert!(!parse_overview_params(&json!({"forceRefresh": false})).unwrap());
    }

    #[test]
    fn overview_params_reject_unknown_keys_and_wrong_types() {
        let err = parse_overview_params(&json!({"unknown": true})).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidParams);
        let err = parse_overview_params(&json!({"forceRefresh": "yes"})).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidParams);
        let err = parse_overview_params(&json!([true])).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidParams);
    }

    #[test]
    fn scan_start_params_require_explicit_consent_and_supported_types() {
        assert_eq!(
            parse_scan_start_params(&json!({"scanType": "quick", "consent": true})).unwrap(),
            ScanType::Quick
        );
        assert_eq!(
            parse_scan_start_params(&json!({"scanType": "full", "consent": true})).unwrap(),
            ScanType::Full
        );
        for bad in [
            json!({}),
            json!({"scanType": "quick"}),
            json!({"scanType": "quick", "consent": false}),
            json!({"scanType": "quick", "consent": "true"}),
            json!({"scanType": "quick", "consent": 1}),
            json!({"consent": true}),
            json!({"scanType": "custom", "consent": true}),
            json!({"scanType": "offline", "consent": true}),
            json!({"scanType": "quick", "consent": true, "extra": true}),
            json!({"scanType": 1, "consent": true}),
            json!(null),
            json!(["quick"]),
        ] {
            let err = parse_scan_start_params(&bad).unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidParams, "input: {bad}");
        }
    }

    #[test]
    fn scan_cancel_params_require_explicit_consent_only() {
        assert!(parse_scan_cancel_params(&json!({"consent": true})).is_ok());
        for bad in [
            json!({}),
            json!({"consent": false}),
            json!({"consent": "yes"}),
            json!({"consent": true, "scanType": "quick"}),
            json!({"consent": true, "force": true}),
            json!(null),
        ] {
            let err = parse_scan_cancel_params(&bad).unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidParams, "input: {bad}");
        }
    }

    #[test]
    fn startup_recovery_and_report_params_are_strictly_validated() {
        assert_eq!(
            parse_startup_mutation_params(&json!({"id": "hkcu-run:App", "consent": true})).unwrap(),
            "hkcu-run:App"
        );
        for bad in [
            json!({"id": "hkcu-run:App"}),
            json!({"id": "hkcu-run:App", "consent": false}),
            json!({"id": "hkcu-run:App", "consent": "true"}),
            json!({"id": "", "consent": true}),
            json!({"id": 5, "consent": true}),
            json!({"consent": true}),
            json!({"id": "x", "consent": true, "extra": 1}),
            json!(null),
        ] {
            let err = parse_startup_mutation_params(&bad).unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidParams, "input: {bad}");
        }
        assert_eq!(parse_feed_params(&Value::Null).unwrap(), (None, None));
        assert_eq!(
            parse_feed_params(&json!({"limit": 100, "offset": 0})).unwrap(),
            (Some(100), Some(0))
        );
        for bad in [
            json!({"limit": 0}),
            json!({"limit": 101}),
            json!({"offset": -1}),
            json!({"offset": 1_000_001}),
            json!({"unknown": 1}),
        ] {
            assert_eq!(
                parse_feed_params(&bad).unwrap_err().code,
                ErrorCode::InvalidParams
            );
        }
        assert_eq!(
            parse_report_params(&json!({"format": "markdown"})).unwrap(),
            "markdown"
        );
        assert_eq!(
            parse_report_params(&json!({"format": "json"})).unwrap(),
            "json"
        );
        for bad in [
            json!({}),
            json!({"format": "html"}),
            json!({"format": 1}),
            json!({"format": "json", "extra": true}),
            json!(null),
        ] {
            assert_eq!(
                parse_report_params(&bad).unwrap_err().code,
                ErrorCode::InvalidParams
            );
        }
    }

    #[test]
    fn actions_list_params_are_strictly_validated() {
        assert_eq!(
            parse_actions_list_params(&Value::Null).unwrap(),
            (None, None, None)
        );
        assert_eq!(
            parse_actions_list_params(&json!({"limit": 10, "offset": 5, "type": "scan.start"}))
                .unwrap(),
            (Some(10), Some(5), Some("scan.start".to_string()))
        );
        for bad in [
            json!({"limit": 0}),
            json!({"limit": 101}),
            json!({"limit": "5"}),
            json!({"offset": -1}),
            json!({"offset": 1_000_001}),
            json!({"type": 5}),
            json!({"unknown": true}),
            json!([1]),
        ] {
            let err = parse_actions_list_params(&bad).unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidParams, "input: {bad}");
        }
    }

    #[test]
    fn threats_list_params_are_strictly_validated() {
        assert_eq!(
            parse_threats_list_params(&Value::Null).unwrap(),
            (None, None, false)
        );
        assert_eq!(
            parse_threats_list_params(&json!({})).unwrap(),
            (None, None, false)
        );
        assert_eq!(
            parse_threats_list_params(&json!({"limit": 200, "offset": 0, "onlyActive": true}))
                .unwrap(),
            (Some(200), Some(0), true)
        );
        assert_eq!(
            parse_threats_list_params(&json!({"onlyActive": false})).unwrap(),
            (None, None, false)
        );
        for bad in [
            json!({"limit": 0}),
            json!({"limit": 201}),
            json!({"limit": "50"}),
            json!({"limit": 1.5}),
            json!({"offset": -1}),
            json!({"offset": 1_000_001}),
            json!({"offset": "0"}),
            json!({"onlyActive": "yes"}),
            json!({"unknown": true}),
            json!([1]),
        ] {
            let err = parse_threats_list_params(&bad).unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidParams, "input: {bad}");
        }
    }

    #[test]
    fn threat_detection_params_are_strictly_validated() {
        assert_eq!(
            parse_threat_detections_params(&Value::Null).unwrap(),
            (None, None, None)
        );
        assert_eq!(
            parse_threat_detections_params(&json!({"limit": 10, "offset": 20, "threatId": 335323}))
                .unwrap(),
            (Some(10), Some(20), Some(335323))
        );
        for bad in [
            json!({"limit": 0}),
            json!({"limit": 201}),
            json!({"offset": -1}),
            json!({"threatId": 0}),
            json!({"threatId": -5}),
            json!({"threatId": "7"}),
            json!({"threatId": null}),
            json!({"unknown": 1}),
            json!(true),
        ] {
            let err = parse_threat_detections_params(&bad).unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidParams, "input: {bad}");
        }
    }

    #[test]
    fn scan_history_params_are_strictly_validated() {
        assert_eq!(
            parse_scan_history_params(&Value::Null).unwrap(),
            (None, None)
        );
        assert_eq!(parse_scan_history_params(&json!({})).unwrap(), (None, None));
        assert_eq!(
            parse_scan_history_params(&json!({"limit": 20})).unwrap(),
            (Some(20), None)
        );
        assert_eq!(
            parse_scan_history_params(&json!({"limit": 1, "beforeId": 5})).unwrap(),
            (Some(1), Some(5))
        );
        assert_eq!(
            parse_scan_history_params(&json!({"beforeId": 99})).unwrap(),
            (None, Some(99))
        );
        for bad in [
            json!({"limit": 0}),
            json!({"limit": 101}),
            json!({"limit": -1}),
            json!({"limit": 1.5}),
            json!({"limit": "20"}),
            json!({"beforeId": 0}),
            json!({"beforeId": -5}),
            json!({"beforeId": "5"}),
            json!({"beforeId": null}),
            json!({"unknown": 1}),
            json!([20]),
        ] {
            let err = parse_scan_history_params(&bad).unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidParams, "input: {bad}");
        }
    }
}
