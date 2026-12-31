use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const PROTOCOL_VERSION: u64 = 3;

fn unique_data_dir() -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("aegis-core-test-{}-{nanos}", std::process::id()))
}

struct CoreHarness {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    data_dir: PathBuf,
}

impl CoreHarness {
    fn start() -> Self {
        Self::start_in(unique_data_dir())
    }

    fn start_in(data_dir: PathBuf) -> Self {
        std::fs::create_dir_all(&data_dir).unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_aegis-core"))
            .arg("--stdio")
            .env("AEGIS_DATA_DIR", &data_dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn aegis-core");
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        let mut harness = Self {
            child,
            stdin,
            stdout,
            data_dir,
        };

        let ready = harness.read_json();
        assert_eq!(ready["type"], "event");
        assert_eq!(ready["event"], "core.ready");
        assert_eq!(ready["payload"]["protocolVersion"], PROTOCOL_VERSION);
        assert!(ready["payload"]["coreVersion"].is_string());
        harness
    }

    fn send_raw(&mut self, line: &str) {
        self.stdin.write_all(line.as_bytes()).unwrap();
        self.stdin.write_all(b"\n").unwrap();
        self.stdin.flush().unwrap();
    }

    fn send(&mut self, id: u64, method: &str, params: Value) {
        let message = json!({ "id": id, "method": method, "params": params });
        self.send_raw(&message.to_string());
    }

    fn read_json(&mut self) -> Value {
        let mut line = String::new();
        let read = self.stdout.read_line(&mut line).expect("read from core stdout");
        assert!(read > 0, "core closed stdout unexpectedly");
        serde_json::from_str(line.trim())
            .unwrap_or_else(|err| panic!("core emitted invalid JSON: {err}: {line}"))
    }

    /// Reads messages until the response with `id` arrives, skipping Core events.
    fn read_response(&mut self, id: u64) -> (Value, Vec<Value>) {
        let mut events = Vec::new();
        for _ in 0..200 {
            let message = self.read_json();
            if message["type"] == "event" {
                events.push(message);
                continue;
            }
            assert_eq!(message["id"], id, "unexpected response: {message}");
            return (message, events);
        }
        panic!("response for id {id} never arrived");
    }

    fn wait_exit(&mut self, timeout: Duration) -> Option<std::process::ExitStatus> {
        let start = Instant::now();
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return Some(status);
            }
            if start.elapsed() >= timeout {
                return None;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn shutdown(&mut self) {
        self.send(900, "system.shutdown", json!({}));
        let (response, _events) = self.read_response(900);
        assert_eq!(response["id"], 900);
        assert_eq!(response["ok"], true);
        assert_eq!(response["result"]["shuttingDown"], true);
        let status = self.wait_exit(Duration::from_secs(5)).expect("core should exit after shutdown");
        assert!(status.success());
    }
}

impl Drop for CoreHarness {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.data_dir);
    }
}

#[test]
fn health_roundtrip() {
    let mut core = CoreHarness::start();
    core.send(1, "system.health", json!({}));
    let response = core.read_json();
    assert_eq!(response["id"], 1);
    assert_eq!(response["ok"], true);
    let result = &response["result"];
    assert_eq!(result["protocolVersion"], PROTOCOL_VERSION);
    assert!(result["coreVersion"].is_string());
    assert!(result["pid"].as_u64().unwrap() > 0);
    assert!(result["uptimeMs"].is_u64());
    core.shutdown();
}

#[test]
fn unknown_method_returns_method_not_found() {
    let mut core = CoreHarness::start();
    core.send(2, "defender.disable_everything", json!({}));
    let response = core.read_json();
    assert_eq!(response["id"], 2);
    assert_eq!(response["ok"], false);
    assert_eq!(response["error"]["code"], "method_not_found");
    assert_eq!(response["error"]["retryable"], false);
    core.shutdown();
}

#[test]
fn malformed_json_returns_invalid_request_and_connection_survives() {
    let mut core = CoreHarness::start();
    core.send_raw("{this is not json");
    let response = core.read_json();
    assert!(response["id"].is_null());
    assert_eq!(response["ok"], false);
    assert_eq!(response["error"]["code"], "invalid_request");

    core.send(3, "system.health", json!({}));
    let follow_up = core.read_json();
    assert_eq!(follow_up["id"], 3);
    assert_eq!(follow_up["ok"], true);
    core.shutdown();
}

#[test]
fn missing_or_invalid_id_is_rejected() {
    let mut core = CoreHarness::start();
    core.send_raw(r#"{"method":"system.health"}"#);
    let missing = core.read_json();
    assert_eq!(missing["ok"], false);
    assert_eq!(missing["error"]["code"], "invalid_request");

    core.send_raw(r#"{"id":"abc","method":"system.health"}"#);
    let invalid = core.read_json();
    assert_eq!(invalid["ok"], false);
    assert_eq!(invalid["error"]["code"], "invalid_request");
    core.shutdown();
}

#[test]
fn empty_line_returns_invalid_request() {
    let mut core = CoreHarness::start();
    core.send_raw("");
    let response = core.read_json();
    assert_eq!(response["ok"], false);
    assert_eq!(response["error"]["code"], "invalid_request");
    core.shutdown();
}

#[test]
fn oversized_message_is_rejected_and_connection_survives() {
    let mut core = CoreHarness::start();
    let oversized = "a".repeat(70_000);
    core.send_raw(&oversized);
    let response = core.read_json();
    assert!(response["id"].is_null());
    assert_eq!(response["ok"], false);
    assert_eq!(response["error"]["code"], "message_too_large");

    core.send(4, "system.health", json!({}));
    let follow_up = core.read_json();
    assert_eq!(follow_up["id"], 4);
    assert_eq!(follow_up["ok"], true);
    core.shutdown();
}

#[test]
fn invalid_params_are_rejected() {
    let mut core = CoreHarness::start();
    core.send(5, "system.health", json!({"unexpected": true}));
    let response = core.read_json();
    assert_eq!(response["id"], 5);
    assert_eq!(response["ok"], false);
    assert_eq!(response["error"]["code"], "invalid_params");

    core.send(6, "settings.set_theme", json!({"theme": "blue"}));
    let invalid_theme = core.read_json();
    assert_eq!(invalid_theme["id"], 6);
    assert_eq!(invalid_theme["ok"], false);
    assert_eq!(invalid_theme["error"]["code"], "invalid_params");

    core.send(7, "settings.set_theme", json!({}));
    let missing_theme = core.read_json();
    assert_eq!(missing_theme["id"], 7);
    assert_eq!(missing_theme["ok"], false);
    assert_eq!(missing_theme["error"]["code"], "invalid_params");

    core.send(8, "defender.get_overview", json!({"forceRefresh": "yes"}));
    let wrong_type = core.read_json();
    assert_eq!(wrong_type["id"], 8);
    assert_eq!(wrong_type["ok"], false);
    assert_eq!(wrong_type["error"]["code"], "invalid_params");

    core.send(9, "defender.get_overview", json!({"unexpected": true}));
    let unknown_key = core.read_json();
    assert_eq!(unknown_key["id"], 9);
    assert_eq!(unknown_key["ok"], false);
    assert_eq!(unknown_key["error"]["code"], "invalid_params");
    core.shutdown();
}

#[test]
fn settings_default_and_set_theme_roundtrip() {
    let mut core = CoreHarness::start();
    core.send(10, "settings.get", json!({}));
    let initial = core.read_json();
    assert_eq!(initial["ok"], true);
    assert_eq!(initial["result"]["theme"], "system");

    core.send(11, "settings.set_theme", json!({"theme": "dark"}));
    let set = core.read_json();
    assert_eq!(set["ok"], true);
    assert_eq!(set["result"]["theme"], "dark");

    core.send(12, "settings.get", json!({}));
    let after = core.read_json();
    assert_eq!(after["result"]["theme"], "dark");
    core.shutdown();
}

#[test]
fn settings_persist_across_core_restart() {
    let data_dir = unique_data_dir();
    let mut first = CoreHarness::start_in(data_dir.clone());
    first.send(20, "settings.set_theme", json!({"theme": "light"}));
    let set = first.read_json();
    assert_eq!(set["ok"], true);
    first.shutdown();

    let persisted = std::fs::read_to_string(data_dir.join("settings.json")).expect("settings file");
    assert!(persisted.contains("light"));

    let mut second = CoreHarness::start_in(data_dir);
    second.send(21, "settings.get", json!({}));
    let loaded = second.read_json();
    assert_eq!(loaded["ok"], true);
    assert_eq!(loaded["result"]["theme"], "light");
    second.shutdown();
}

fn assert_overview_shape(result: &Value) {
    assert_eq!(result["fromCache"], false);
    let status = &result["status"];
    assert!(status["antivirusEnabled"].is_boolean());
    assert!(status["realTimeProtectionEnabled"].is_boolean());
    assert!(!status["antivirusSignatureVersion"].as_str().unwrap().is_empty());
    assert!(!status["amEngineVersion"].as_str().unwrap().is_empty());
    assert!(status["capturedAtUnixMs"].as_u64().unwrap() > 0);
    assert!(status["isTamperProtected"].is_boolean());
    assert!(status["runningMode"].is_string());
    assert!(status["onAccessProtectionEnabled"].is_boolean());
    if !result["preferences"].is_null() {
        let prefs = &result["preferences"];
        assert!(prefs["mapsReporting"].is_number());
        assert!(prefs["submitSamplesConsent"].is_number());
        assert!(prefs["cloudBlockLevel"].is_number());
        assert!(prefs["puaProtection"].is_number());
        assert!(prefs["enableNetworkProtection"].is_number());
    }
}

#[test]
fn defender_overview_returns_real_data_or_honest_error() {
    let mut core = CoreHarness::start();
    core.send(30, "defender.get_overview", json!({}));
    let response = core.read_json();
    assert_eq!(response["id"], 30);
    if response["ok"] == true {
        assert_overview_shape(&response["result"]);
    } else {
        let code = response["error"]["code"].as_str().unwrap_or_default();
        assert!(
            matches!(code, "defender_unavailable" | "timeout" | "busy"),
            "unexpected error code: {code}"
        );
    }
    core.shutdown();
}

#[test]
fn defender_overview_serves_cache_until_forced() {
    let mut core = CoreHarness::start();
    core.send(31, "defender.get_overview", json!({}));
    let first = core.read_json();
    assert_eq!(first["id"], 31);
    if first["ok"] != true {
        let code = first["error"]["code"].as_str().unwrap_or_default();
        assert!(
            matches!(code, "defender_unavailable" | "timeout" | "busy"),
            "unexpected error code: {code}"
        );
        core.shutdown();
        return;
    }

    assert_overview_shape(&first["result"]);
    let first_captured = first["result"]["status"]["capturedAtUnixMs"].as_u64().unwrap();

    core.send(32, "defender.get_overview", json!({}));
    let second = core.read_json();
    assert_eq!(second["ok"], true);
    assert_eq!(second["result"]["fromCache"], true);
    assert_eq!(
        second["result"]["status"]["capturedAtUnixMs"].as_u64().unwrap(),
        first_captured
    );

    core.send(33, "defender.get_overview", json!({"forceRefresh": true}));
    let forced = core.read_json();
    assert_eq!(forced["ok"], true);
    assert_eq!(forced["result"]["fromCache"], false);
    assert!(
        forced["result"]["status"]["capturedAtUnixMs"].as_u64().unwrap() >= first_captured
    );
    core.shutdown();
}

#[test]
fn shutdown_is_clean() {
    let mut core = CoreHarness::start();
    core.shutdown();
}

fn assert_scan_status_shape(status: &Value) {
    assert!(status["active"].is_null() || status["active"].is_object());
    assert!(status["pendingAction"].is_null() || status["pendingAction"].is_string());
    assert!(status["notice"].is_null() || status["notice"].is_object());
    assert!(status["lastScan"].is_null() || status["lastScan"].is_object());
    assert!(status["monitoringOk"].is_boolean());
    assert!(status["canStartQuick"].is_boolean());
    assert!(status["canStartFull"].is_boolean());
    assert!(status["canCancel"].is_boolean());
    if let Some(active) = status["active"].as_object() {
        assert!(active.get("scanType").is_some());
        assert!(active.get("phase").is_some());
        assert!(active.get("source").is_some());
        assert!(active.get("cancelRequested").is_some());
    }
    if let Some(notice) = status["notice"].as_object() {
        assert!(notice.get("code").is_some());
        assert!(notice.get("severity").is_some());
        assert!(notice.get("message").is_some());
        assert!(notice.get("atUnixMs").is_some());
    }
}

#[test]
fn scan_status_becomes_monitoring_ok_and_emits_status_events() {
    let mut core = CoreHarness::start();
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut saw_status_event = false;
    let mut ready_status = None;
    let mut request_id = 40u64;
    while Instant::now() < deadline {
        core.send(request_id, "scan.get_status", json!({}));
        let (response, events) = core.read_response(request_id);
        request_id += 1;
        assert_eq!(response["ok"], true, "scan.get_status failed: {response}");
        assert_scan_status_shape(&response["result"]);
        for event in events {
            if event["event"] == "scan.status" {
                saw_status_event = true;
                assert_scan_status_shape(&event["payload"]);
            }
        }
        if response["result"]["monitoringOk"] == true {
            ready_status = Some(response["result"].clone());
            break;
        }
        std::thread::sleep(Duration::from_millis(300));
    }
    let status = ready_status.expect("event-log monitor should become ready");
    assert!(status["active"].is_null(), "no scan should be running during this test");
    assert_eq!(status["canStartQuick"], true);
    assert_eq!(status["canStartFull"], true);
    assert_eq!(status["canCancel"], false);
    assert_eq!(status["pendingAction"], Value::Null);

    // The debounced scan.status push event should arrive once the monitor is ready.
    if !saw_status_event {
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline && !saw_status_event {
            core.send(request_id, "scan.get_status", json!({}));
            let (_response, events) = core.read_response(request_id);
            request_id += 1;
            if events.iter().any(|event| event["event"] == "scan.status") {
                saw_status_event = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(150));
        }
    }
    assert!(saw_status_event, "expected at least one scan.status event");
    core.shutdown();
}

#[test]
fn scan_history_returns_paginated_shape_from_real_event_log() {
    let mut core = CoreHarness::start();
    let mut request_id = 60u64;
    // Opening the Scan page starts with scan.get_status, which starts the event-log monitor.
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        core.send(request_id, "scan.get_status", json!({}));
        let (status, _events) = core.read_response(request_id);
        request_id += 1;
        assert_eq!(status["ok"], true);
        if status["result"]["monitoringOk"] == true || Instant::now() >= deadline {
            assert_eq!(status["result"]["monitoringOk"], true, "monitor did not become ready");
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
    }

    // The monitor's backlog reconciliation imports real Defender scan history into the fresh DB.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        core.send(request_id, "scan.get_history", json!({"limit": 5}));
        let (response, _events) = core.read_response(request_id);
        request_id += 1;
        assert_eq!(response["ok"], true, "scan.get_history failed: {response}");
        let result = &response["result"];
        assert!(result["items"].is_array());
        assert!(result["hasMore"].is_boolean());
        let items = result["items"].as_array().unwrap();
        assert!(items.len() <= 5);
        if !items.is_empty() || Instant::now() >= deadline {
            assert!(
                !items.is_empty(),
                "expected reconciled Defender scan history from the real event log"
            );
            for item in items {
                assert!(item["id"].as_i64().unwrap() > 0);
                assert!(item["scanType"].is_string());
                assert!(item["source"].is_string());
                let status = item["status"].as_str().unwrap();
                assert!(matches!(
                    status,
                    "completed" | "stopped" | "failed" | "startFailed" | "interrupted"
                ));
                assert!(item["endedAtUnixMs"].is_number() || item["startedAtUnixMs"].is_number());
            }
            if items.len() > 1 {
                assert!(items[0]["id"].as_i64().unwrap() > items[1]["id"].as_i64().unwrap());
            }
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
    }

    for bad in [
        json!({"limit": 0}),
        json!({"limit": 101}),
        json!({"limit": "5"}),
        json!({"beforeId": 0}),
        json!({"beforeId": "x"}),
        json!({"unknown": true}),
    ] {
        core.send(request_id, "scan.get_history", bad.clone());
        let (response, _events) = core.read_response(request_id);
        request_id += 1;
        assert_eq!(response["ok"], false, "input should fail: {bad}");
        assert_eq!(response["error"]["code"], "invalid_params", "input: {bad}");
    }
    core.shutdown();
}

#[test]
fn scan_start_and_cancel_require_consent_and_supported_types() {
    let mut core = CoreHarness::start();
    // Only invalid requests are sent here: no real UAC prompt or scan is ever triggered.
    let bad_starts = [
        json!({}),
        json!({"scanType": "quick"}),
        json!({"scanType": "quick", "consent": false}),
        json!({"scanType": "quick", "consent": "true"}),
        json!({"scanType": "custom", "consent": true}),
        json!({"scanType": "offline", "consent": true}),
        json!({"scanType": "quick", "consent": true, "extra": 1}),
        json!({"consent": true}),
        json!(null),
    ];
    let mut request_id = 80u64;
    for params in bad_starts {
        core.send(request_id, "scan.start", params.clone());
        let (response, _events) = core.read_response(request_id);
        request_id += 1;
        assert_eq!(response["ok"], false, "input should fail: {params}");
        assert_eq!(response["error"]["code"], "invalid_params", "input: {params}");
    }
    for params in [
        json!({}),
        json!({"consent": false}),
        json!({"consent": "true"}),
        json!({"consent": true, "extra": true}),
    ] {
        core.send(request_id, "scan.cancel", params.clone());
        let (response, _events) = core.read_response(request_id);
        request_id += 1;
        assert_eq!(response["ok"], false, "input should fail: {params}");
        assert_eq!(response["error"]["code"], "invalid_params", "input: {params}");
    }
    // The process is still healthy and no elevation helper was involved.
    core.send(request_id, "system.health", json!({}));
    let (health, _events) = core.read_response(request_id);
    assert_eq!(health["ok"], true);
    assert_eq!(health["result"]["protocolVersion"], PROTOCOL_VERSION);
    core.shutdown();
}

#[test]
fn scan_get_status_rejects_unexpected_parameters() {
    let mut core = CoreHarness::start();
    core.send(95, "scan.get_status", json!({"unexpected": true}));
    let (response, _events) = core.read_response(95);
    assert_eq!(response["ok"], false);
    assert_eq!(response["error"]["code"], "invalid_params");
    core.shutdown();
}

#[test]
fn elevated_helper_rejects_invalid_arguments_without_prompting() {
    let exe = env!("CARGO_BIN_EXE_aegis-core");
    for args in [
        vec!["--elevated-scan", "bogus"],
        vec!["--elevated-scan"],
        vec!["--elevated-scan", "start-quick", "extra"],
        vec!["--elevated-scan", "start-custom"],
        vec!["--elevated-scan", ""],
    ] {
        let output = Command::new(exe)
            .args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .expect("run helper mode");
        assert_eq!(
            output.status.code(),
            Some(20),
            "args {args:?} must exit with code 20, stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(output.stdout.is_empty(), "helper must never write to stdout");
    }
}
