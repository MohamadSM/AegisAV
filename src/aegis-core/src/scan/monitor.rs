use std::io::{BufRead, BufReader, Read, Write};
use std::os::windows::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use crate::error::sanitize_message;
use crate::log;
use crate::scan::event::{parse_monitor_line, MonitorLine};

pub const MAX_MONITOR_LINE_BYTES: usize = 64 * 1024;
const MAX_STDERR_BYTES: usize = 8 * 1024;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Fixed, allowlisted, read-only event-log monitor script.
/// Compile-time constant: no user input is ever interpolated.
/// Emits one compact JSON line per new Defender scan event (IDs 1000-1005).
pub const MONITOR_SCRIPT: &str = r#"
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$logName = 'Microsoft-Windows-Windows Defender/Operational'
$eventIds = 1000, 1001, 1002, 1003, 1004, 1005
$maxEvents = 80
$script:lastRecordId = [long]0
$script:readySent = $false

function Get-EventDataValue {
  param($data, [string]$name)
  foreach ($item in $data) {
    if ([string]$item.Name -eq $name) { return [string]$item.'#text' }
  }
  return $null
}

function Get-EventDataInt {
  param($data, [string]$name)
  $text = Get-EventDataValue $data $name
  if ($null -eq $text) { return $null }
  $parsed = 0
  if ([int]::TryParse($text.Trim(), [ref]$parsed)) { return $parsed }
  return $null
}

function Write-Line {
  param($value)
  [Console]::Out.WriteLine(($value | ConvertTo-Json -Compress -Depth 4))
  [Console]::Out.Flush()
}

function Convert-ScanEvent {
  param($evt)
  [xml]$xml = $evt.ToXml()
  $data = @($xml.Event.EventData.Data)
  $result = [ordered]@{
    recordId = [long]$evt.RecordId
    eventId = [int]$evt.Id
    timeUnixMs = [DateTimeOffset]::new($evt.TimeCreated.ToUniversalTime()).ToUnixTimeMilliseconds()
  }
  $scanId = Get-EventDataValue $data 'Scan ID'
  if ($scanId) { $result.scanId = $scanId }
  $params = Get-EventDataValue $data 'Scan Parameters'
  if ($params) { $result.scanParameters = $params }
  $paramsIndex = Get-EventDataInt $data 'Scan Parameters Index'
  if ($null -ne $paramsIndex) { $result.scanParametersIndex = $paramsIndex }
  $domain = Get-EventDataValue $data 'Domain'
  if ($domain) { $result.domain = $domain }
  $user = Get-EventDataValue $data 'User'
  if ($user) { $result.user = $user }
  $trigger = Get-EventDataValue $data 'Scan Trigger'
  if ($trigger) { $result.trigger = $trigger }
  $triggerIndex = Get-EventDataInt $data 'Scan Trigger Index'
  if ($null -ne $triggerIndex) { $result.triggerIndex = $triggerIndex }
  $resources = Get-EventDataValue $data 'Scan Resources'
  if ($resources) { $result.resources = $resources }
  $stopReason = Get-EventDataValue $data 'Stop Reason'
  if ($stopReason) { $result.stopReason = $stopReason }
  $stopIndex = Get-EventDataInt $data 'Stop Reason Index'
  if ($null -ne $stopIndex) { $result.stopReasonIndex = $stopIndex }
  $hours = Get-EventDataInt $data 'Scan Time Hours'
  if ($null -ne $hours) { $result.scanTimeHours = $hours }
  $minutes = Get-EventDataInt $data 'Scan Time Minutes'
  if ($null -ne $minutes) { $result.scanTimeMinutes = $minutes }
  $seconds = Get-EventDataInt $data 'Scan Time Seconds'
  if ($null -ne $seconds) { $result.scanTimeSeconds = $seconds }
  $errorCode = Get-EventDataValue $data 'Error Code'
  if ($errorCode) { $result.errorCode = $errorCode }
  $errorDescription = Get-EventDataValue $data 'Error Description'
  if ($errorDescription) { $result.errorDescription = $errorDescription }
  return [pscustomobject]$result
}

while ($true) {
  $emitted = $false
  try {
    $events = @(Get-WinEvent -FilterHashtable @{ LogName = $logName; Id = $eventIds } -MaxEvents $maxEvents -ErrorAction Stop)
    $fresh = @($events | Where-Object { [long]$_.RecordId -gt $script:lastRecordId } | Sort-Object RecordId)
    foreach ($evt in $fresh) {
      $recordId = [long]$evt.RecordId
      if ($recordId -le $script:lastRecordId) { continue }
      try {
        Write-Line (Convert-ScanEvent $evt)
      } catch {
        Write-Line ([pscustomobject]@{ error = ('Event parse failed: ' + [string]$_.Exception.Message); recordId = $recordId })
      }
      $emitted = $true
      $script:lastRecordId = $recordId
    }
  } catch {
    Write-Line ([pscustomobject]@{ error = [string]$_.Exception.Message })
    $emitted = $true
  }
  if (-not $script:readySent) {
    Write-Line ([pscustomobject]@{ ready = $true })
    $script:readySent = $true
  } elseif (-not $emitted) {
    Write-Line ([pscustomobject]@{ heartbeat = $true })
  }
  Start-Sleep -Milliseconds 1500
}
"#;

pub trait MonitorSink: Send + Sync {
    fn on_monitor_line(&self, line: MonitorLine);
    fn on_monitor_exit(&self);
}

pub trait MonitorHandle: Send + Sync {
    fn stop(&self);
}

pub trait MonitorDriver: Send + Sync {
    fn start(&self, sink: Arc<dyn MonitorSink>) -> Result<Box<dyn MonitorHandle>, String>;
}

impl MonitorHandle for ScanMonitor {
    fn stop(&self) {
        ScanMonitor::stop(self);
    }
}

/// Production driver: spawns the fixed PowerShell event-log monitor.
pub struct SystemMonitorDriver;

impl MonitorDriver for SystemMonitorDriver {
    fn start(&self, sink: Arc<dyn MonitorSink>) -> Result<Box<dyn MonitorHandle>, String> {
        Ok(Box::new(ScanMonitor::spawn(sink)?))
    }
}

enum ReadOutcome {
    Eof,
    Line,
    TooLong,
}

/// Persistent PowerShell worker that streams Defender scan events from the
/// Operational event log. The caller stops it explicitly (idle stop / shutdown).
pub struct ScanMonitor {
    stop: Arc<AtomicBool>,
    child: Arc<Mutex<Option<Child>>>,
    reader_thread: Mutex<Option<JoinHandle<()>>>,
    stderr_thread: Mutex<Option<JoinHandle<()>>>,
}

impl ScanMonitor {
    pub fn spawn(sink: Arc<dyn MonitorSink>) -> Result<Self, String> {
        let mut command = Command::new("powershell.exe");
        command
            .args(["-NoProfile", "-NonInteractive", "-Command", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .creation_flags(CREATE_NO_WINDOW);

        let mut child = command
            .spawn()
            .map_err(|err| format!("Could not start the event-log monitor: {err}"))?;

        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(MONITOR_SCRIPT.as_bytes());
            let _ = stdin.write_all(b"\n");
        }

        let Some(stdout) = child.stdout.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return Err("Event-log monitor stdout pipe is unavailable.".to_string());
        };
        let Some(stderr) = child.stderr.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return Err("Event-log monitor stderr pipe is unavailable.".to_string());
        };

        let stop = Arc::new(AtomicBool::new(false));
        let child_slot = Arc::new(Mutex::new(Some(child)));

        let stderr_thread = {
            let stop = Arc::clone(&stop);
            thread::spawn(move || {
                let text = read_capped(stderr, MAX_STDERR_BYTES);
                if !stop.load(Ordering::SeqCst) {
                    let detail = sanitize_message(text.trim(), 400);
                    if !detail.is_empty() {
                        log::warn("scan_monitor_stderr", &detail);
                    }
                }
            })
        };

        let reader_thread = {
            let sink = Arc::clone(&sink);
            let stop = Arc::clone(&stop);
            let child_slot = Arc::clone(&child_slot);
            thread::spawn(move || {
                let mut reader = BufReader::new(stdout);
                let mut line: Vec<u8> = Vec::new();
                loop {
                    line.clear();
                    match read_line_limited(&mut reader, &mut line, MAX_MONITOR_LINE_BYTES) {
                        Ok(ReadOutcome::Eof) => break,
                        Ok(ReadOutcome::TooLong) => sink.on_monitor_line(MonitorLine::Ignored(
                            "oversized monitor line".to_string(),
                        )),
                        Ok(ReadOutcome::Line) => {
                            let text = String::from_utf8_lossy(&line);
                            sink.on_monitor_line(parse_monitor_line(&text));
                        }
                        Err(_) => break,
                    }
                    if stop.load(Ordering::SeqCst) {
                        break;
                    }
                }
                if let Ok(mut guard) = child_slot.lock() {
                    if let Some(mut child) = guard.take() {
                        if stop.load(Ordering::SeqCst) {
                            let _ = child.kill();
                        }
                        let _ = child.wait();
                    }
                }
                sink.on_monitor_exit();
            })
        };

        Ok(Self {
            stop,
            child: child_slot,
            reader_thread: Mutex::new(Some(reader_thread)),
            stderr_thread: Mutex::new(Some(stderr_thread)),
        })
    }

    /// Stops the monitor, kills the PowerShell child, and joins its threads.
    /// Must not be called while holding a lock that the sink callback also acquires.
    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Ok(mut guard) = self.child.lock() {
            if let Some(child) = guard.as_mut() {
                let _ = child.kill();
            }
        }
        if let Ok(mut guard) = self.reader_thread.lock() {
            if let Some(handle) = guard.take() {
                let _ = handle.join();
            }
        }
        if let Ok(mut guard) = self.stderr_thread.lock() {
            if let Some(handle) = guard.take() {
                let _ = handle.join();
            }
        }
    }
}

impl Drop for ScanMonitor {
    fn drop(&mut self) {
        self.stop();
    }
}

fn read_capped<R: Read>(mut reader: R, max_bytes: usize) -> String {
    let mut collected: Vec<u8> = Vec::new();
    let mut buffer = [0u8; 4096];
    loop {
        match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => {
                if collected.len() < max_bytes {
                    let remaining = max_bytes - collected.len();
                    collected.extend_from_slice(&buffer[..remaining.min(n)]);
                }
            }
            Err(_) => break,
        }
    }
    String::from_utf8_lossy(&collected).into_owned()
}

fn read_line_limited<R: BufRead>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max: usize,
) -> std::io::Result<ReadOutcome> {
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
    use crate::scan::event::MonitorLine;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    #[test]
    fn monitor_script_is_fixed_and_read_only() {
        assert!(MONITOR_SCRIPT.contains("Microsoft-Windows-Windows Defender/Operational"));
        assert!(MONITOR_SCRIPT.contains("1000, 1001, 1002, 1003, 1004, 1005"));
        assert!(MONITOR_SCRIPT.contains("Get-WinEvent"));
        assert!(MONITOR_SCRIPT.contains("Start-Sleep -Milliseconds 1500"));
        assert!(MONITOR_SCRIPT.contains("heartbeat = $true"));
        assert!(MONITOR_SCRIPT.contains("ready = $true"));
        for forbidden in [
            "Set-MpPreference",
            "Add-MpPreference",
            "Remove-MpPreference",
            "Start-MpScan",
            "Start-MpWDOScan",
            "Remove-MpThreat",
            "MpCmdRun",
            "Remove-Item",
            "Set-Content",
            "Out-File",
            "Invoke-Expression",
            "iex ",
        ] {
            assert!(
                !MONITOR_SCRIPT.contains(forbidden),
                "monitor script must not contain {forbidden}"
            );
        }
    }

    struct ChannelSink {
        tx: mpsc::Sender<MonitorLine>,
    }

    impl MonitorSink for ChannelSink {
        fn on_monitor_line(&self, line: MonitorLine) {
            let _ = self.tx.send(line);
        }
        fn on_monitor_exit(&self) {}
    }

    #[test]
    fn real_event_log_monitor_emits_scan_events_read_only() {
        let (tx, rx) = mpsc::channel();
        let monitor = ScanMonitor::spawn(Arc::new(ChannelSink { tx })).expect("spawn monitor");
        let deadline = Instant::now() + Duration::from_secs(20);
        let mut events = Vec::new();
        let mut script_errors = Vec::new();
        let mut ready = false;
        let mut ready_at: Option<Instant> = None;
        let require_live = std::env::var("AEGIS_REQUIRE_LIVE_DEFENDER")
            .map(|v| v == "1")
            .unwrap_or(false);
        // Stop early once the first backlog passed (ready) and either events arrived or a short
        // grace window elapsed, so empty logs on CI runners do not stall for 20 seconds.
        while Instant::now() < deadline {
            match rx.recv_timeout(Duration::from_millis(250)) {
                Ok(MonitorLine::Event(event)) => {
                    events.push(event);
                    if ready && events.len() >= 3 {
                        break;
                    }
                }
                Ok(MonitorLine::ScriptError(err)) => script_errors.push(err),
                Ok(MonitorLine::Ready) => {
                    ready = true;
                    ready_at = Some(Instant::now());
                    if events.len() >= 3 {
                        break;
                    }
                }
                Ok(MonitorLine::Heartbeat) | Ok(MonitorLine::Ignored(_)) => {}
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    if let Some(at) = ready_at {
                        if events.len() >= 3 || at.elapsed() > Duration::from_millis(800) {
                            break;
                        }
                    }
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        monitor.stop();
        assert!(
            script_errors.is_empty(),
            "event-log monitor reported errors: {script_errors:?}"
        );
        assert!(ready, "event-log monitor never signaled ready");
        if require_live || !events.is_empty() {
            assert!(
                !events.is_empty(),
                "expected at least one Defender scan event in the Operational log"
            );
        }
        for event in &events {
            assert!((1000..=1005).contains(&event.event_id));
            assert!(event.record_id > 0);
            assert!(event.time_unix_ms > 0);
        }
        // Backlog is emitted in ascending RecordId order.
        let mut sorted = events.clone();
        sorted.sort_by_key(|e| e.record_id);
        assert_eq!(events, sorted);
    }
}
