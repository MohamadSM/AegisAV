use std::io::{Read, Write};
use std::os::windows::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const MAX_STDOUT_BYTES: usize = 64 * 1024;
const MAX_STDERR_BYTES: usize = 8 * 1024;

#[derive(Debug)]
pub enum PsRunError {
    Spawn(String),
    Timeout,
    Cancelled,
    Io(String),
}

#[derive(Debug)]
pub struct PsOutput {
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
}

/// Runs a fixed script provided by the core through Windows PowerShell reading from stdin.
/// The caller must never interpolate external or user input into `script`.
pub fn run_fixed_script(
    script: &str,
    timeout: Duration,
    shutdown: &AtomicBool,
) -> Result<PsOutput, PsRunError> {
    let mut command = Command::new("powershell.exe");
    command
        .args(["-NoProfile", "-NonInteractive", "-Command", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW);

    let mut child = command.spawn().map_err(|e| PsRunError::Spawn(e.to_string()))?;

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(script.as_bytes());
        let _ = stdin.write_all(b"\n");
    }

    let stdout_pipe = match child.stdout.take() {
        Some(pipe) => pipe,
        None => {
            terminate(&mut child);
            return Err(PsRunError::Io("stdout pipe unavailable".to_string()));
        }
    };
    let stderr_pipe = match child.stderr.take() {
        Some(pipe) => pipe,
        None => {
            terminate(&mut child);
            return Err(PsRunError::Io("stderr pipe unavailable".to_string()));
        }
    };

    let stdout_thread = thread::spawn(move || read_capped(stdout_pipe, MAX_STDOUT_BYTES));
    let stderr_thread = thread::spawn(move || read_capped(stderr_pipe, MAX_STDERR_BYTES));

    let started = Instant::now();
    loop {
        if shutdown.load(Ordering::SeqCst) {
            terminate(&mut child);
            let _ = stdout_thread.join();
            let _ = stderr_thread.join();
            return Err(PsRunError::Cancelled);
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                let stdout = stdout_thread.join().unwrap_or_default();
                let stderr = stderr_thread.join().unwrap_or_default();
                return Ok(PsOutput {
                    success: status.success(),
                    stdout,
                    stderr,
                });
            }
            Ok(None) => {
                if started.elapsed() >= timeout {
                    terminate(&mut child);
                    let _ = stdout_thread.join();
                    let _ = stderr_thread.join();
                    return Err(PsRunError::Timeout);
                }
                thread::sleep(Duration::from_millis(25));
            }
            Err(err) => {
                terminate(&mut child);
                let _ = stdout_thread.join();
                let _ = stderr_thread.join();
                return Err(PsRunError::Io(err.to_string()));
            }
        }
    }
}

fn terminate(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

fn read_capped<R: Read>(mut reader: R, max_bytes: usize) -> String {
    let mut collected: Vec<u8> = Vec::new();
    let mut buffer = [0u8; 4096];
    let mut truncated = false;
    loop {
        match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => {
                if collected.len() < max_bytes {
                    let remaining = max_bytes - collected.len();
                    let take = remaining.min(n);
                    collected.extend_from_slice(&buffer[..take]);
                    if take < n {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
            Err(_) => break,
        }
    }
    let mut text = String::from_utf8_lossy(&collected).into_owned();
    if truncated {
        text.push_str("\n[output truncated]");
    }
    text
}
