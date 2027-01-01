use std::ffi::{c_void, OsStr};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use crate::defender::powershell::run_fixed_script;
use crate::error::sanitize_message;
use crate::log;
use crate::scan::types::ScanType;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
pub const ELEVATED_SCAN_FLAG: &str = "--elevated-scan";
pub const CANCEL_HELPER_TIMEOUT: Duration = Duration::from_secs(60);
pub const SIGNATURE_UPDATE_TIMEOUT: Duration = Duration::from_secs(180);

/// Fixed, allowlisted, elevated signature-update script. No user input is interpolated.
pub const SIGNATURE_UPDATE_SCRIPT: &str = r#"
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
Update-MpSignature -ErrorAction Stop
"#;

/// The only four operations the elevated helper is ever allowed to perform.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelperAction {
    StartQuick,
    StartFull,
    Cancel,
    UpdateSignatures,
}

impl HelperAction {
    #[cfg(test)]
    pub const ALL: [HelperAction; 4] = [
        Self::StartQuick,
        Self::StartFull,
        Self::Cancel,
        Self::UpdateSignatures,
    ];

    pub fn as_arg(self) -> &'static str {
        match self {
            Self::StartQuick => "start-quick",
            Self::StartFull => "start-full",
            Self::Cancel => "cancel",
            Self::UpdateSignatures => "update-signatures",
        }
    }

    pub fn from_arg(value: &str) -> Option<Self> {
        match value {
            "start-quick" => Some(Self::StartQuick),
            "start-full" => Some(Self::StartFull),
            "cancel" => Some(Self::Cancel),
            "update-signatures" => Some(Self::UpdateSignatures),
            _ => None,
        }
    }

    pub fn from_scan_type(scan_type: ScanType) -> Option<Self> {
        match scan_type {
            ScanType::Quick => Some(Self::StartQuick),
            ScanType::Full => Some(Self::StartFull),
            _ => None,
        }
    }
}

/// Events reported by the launcher worker for one elevated helper attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LauncherEvent {
    /// The UAC prompt was accepted and the helper process was created.
    LaunchAccepted,
    /// The user declined the UAC prompt (ERROR_CANCELLED).
    LaunchCancelled,
    /// Elevation or process creation failed for any other reason.
    LaunchFailed(String),
    /// The helper process exited with this code.
    HelperExited(i32),
}

pub type LauncherCallback = Arc<dyn Fn(HelperAction, LauncherEvent) + Send + Sync>;

/// Starts the elevated helper asynchronously (a real UAC prompt happens on a worker thread).
pub trait ElevatedLauncher: Send + Sync {
    fn launch(&self, action: HelperAction, callback: LauncherCallback);
}

/// Stable helper exit codes (shared with the `--elevated-scan` helper mode).
pub mod helper_exit {
    pub const OK: i32 = 0;
    pub const ACCESS_DENIED: i32 = 10;
    pub const DEFENDER_ERROR: i32 = 11;
    pub const MPCMD_NOT_FOUND: i32 = 12;
    pub const CANCEL_TIMEOUT: i32 = 14;
    pub const SIGNATURE_TIMEOUT: i32 = 15;
    pub const INVALID_ARGS: i32 = 20;
    pub const SPAWN_FAILED: i32 = 21;
}

pub fn exit_code_message(action: HelperAction, code: i32) -> String {
    match code {
        helper_exit::OK => match action {
            HelperAction::Cancel => "Defender accepted the cancel request.".to_string(),
            HelperAction::UpdateSignatures => "Signature update command completed.".to_string(),
            _ => "The Defender operation completed.".to_string(),
        },
        helper_exit::ACCESS_DENIED => {
            "Windows denied the Defender operation (access denied).".to_string()
        }
        helper_exit::DEFENDER_ERROR => {
            "Defender reported an error while performing the operation.".to_string()
        }
        helper_exit::MPCMD_NOT_FOUND => {
            "MpCmdRun.exe was not found in the expected Defender installation location.".to_string()
        }
        helper_exit::CANCEL_TIMEOUT => {
            "The cancel operation timed out waiting for Defender.".to_string()
        }
        helper_exit::SIGNATURE_TIMEOUT => {
            "The signature update timed out waiting for Windows Defender.".to_string()
        }
        helper_exit::INVALID_ARGS => "The elevated helper received invalid arguments.".to_string(),
        helper_exit::SPAWN_FAILED => {
            "The elevated helper could not start MpCmdRun.exe.".to_string()
        }
        other => format!("The elevated helper exited with code {other}."),
    }
}

/// Parses `aegis-core --elevated-scan <action>`. Anything else is rejected.
pub fn parse_elevated_helper_args(args: &[String]) -> Option<HelperAction> {
    if args.len() != 2 || args[0] != ELEVATED_SCAN_FLAG {
        return None;
    }
    HelperAction::from_arg(&args[1])
}

/// Fixed, allowlisted MpCmdRun.exe arguments. No user input is ever included.
pub fn mpcmd_run_args(action: HelperAction) -> &'static [&'static str] {
    match action {
        HelperAction::StartQuick => &["-Scan", "-ScanType", "1", "-ReturnHR"],
        HelperAction::StartFull => &["-Scan", "-ScanType", "2", "-ReturnHR"],
        HelperAction::Cancel => &["-Scan", "-Cancel", "-ReturnHR"],
        HelperAction::UpdateSignatures => &[],
    }
}

fn version_key(name: &str) -> Vec<u64> {
    let mut parts = Vec::new();
    let mut current: u64 = 0;
    let mut in_number = false;
    for ch in name.chars() {
        if let Some(digit) = ch.to_digit(10) {
            current = current.saturating_mul(10).saturating_add(digit as u64);
            in_number = true;
        } else if in_number {
            parts.push(current);
            current = 0;
            in_number = false;
        }
    }
    if in_number {
        parts.push(current);
    }
    parts
}

/// Resolves MpCmdRun.exe from the newest Defender Platform version directory,
/// falling back to `%ProgramFiles%\Windows Defender\MpCmdRun.exe`.
pub fn resolve_mpcmdrun_path() -> Option<PathBuf> {
    if let Some(program_data) = std::env::var_os("ProgramData") {
        let root = PathBuf::from(program_data)
            .join("Microsoft")
            .join("Windows Defender")
            .join("Platform");
        if let Ok(entries) = std::fs::read_dir(&root) {
            let mut candidates: Vec<(Vec<u64>, PathBuf)> = Vec::new();
            for entry in entries.flatten() {
                let path = entry.path();
                if !path.is_dir() {
                    continue;
                }
                let exe = path.join("MpCmdRun.exe");
                if exe.is_file() {
                    if let Some(name) = path.file_name().and_then(OsStr::to_str) {
                        candidates.push((version_key(name), exe));
                    }
                }
            }
            if let Some((_, best)) = candidates.into_iter().max_by(|a, b| a.0.cmp(&b.0)) {
                return Some(best);
            }
        }
    }
    let fallback = std::env::var_os("ProgramFiles")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Program Files"))
        .join("Windows Defender")
        .join("MpCmdRun.exe");
    fallback.is_file().then_some(fallback)
}

fn map_mpcmd_exit(raw: u32) -> i32 {
    if raw == 0 {
        helper_exit::OK
    } else if raw == 0x8007_0005 {
        helper_exit::ACCESS_DENIED
    } else {
        helper_exit::DEFENDER_ERROR
    }
}

/// Runs one fixed elevated operation inside the helper process.
pub fn run_elevated_helper(action: HelperAction) -> i32 {
    if action == HelperAction::UpdateSignatures {
        let never_shutdown = std::sync::atomic::AtomicBool::new(false);
        return match run_fixed_script(
            SIGNATURE_UPDATE_SCRIPT,
            SIGNATURE_UPDATE_TIMEOUT,
            &never_shutdown,
        ) {
            Ok(output) if output.success => helper_exit::OK,
            Ok(_) => helper_exit::DEFENDER_ERROR,
            Err(crate::defender::powershell::PsRunError::Timeout) => helper_exit::SIGNATURE_TIMEOUT,
            Err(crate::defender::powershell::PsRunError::Cancelled) => helper_exit::DEFENDER_ERROR,
            Err(_) => helper_exit::SPAWN_FAILED,
        };
    }
    let Some(mpcmd) = resolve_mpcmdrun_path() else {
        return helper_exit::MPCMD_NOT_FOUND;
    };
    let mut command = Command::new(&mpcmd);
    command
        .args(mpcmd_run_args(action))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW);
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(_) => return helper_exit::SPAWN_FAILED,
    };
    let is_cancel = action == HelperAction::Cancel;
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let raw = status.code().unwrap_or(-1) as u32;
                return map_mpcmd_exit(raw);
            }
            Ok(None) => {
                if is_cancel && started.elapsed() >= CANCEL_HELPER_TIMEOUT {
                    let _ = child.kill();
                    let _ = child.wait();
                    return helper_exit::CANCEL_TIMEOUT;
                }
                thread::sleep(Duration::from_millis(50));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return helper_exit::DEFENDER_ERROR;
            }
        }
    }
}

/// Entry point for `aegis-core --elevated-scan <action>`.
pub fn elevated_helper_main(args: &[String]) -> i32 {
    match parse_elevated_helper_args(args) {
        Some(action) => run_elevated_helper(action),
        None => helper_exit::INVALID_ARGS,
    }
}

// ----- ShellExecuteExW("runas") launcher (unelevated Core -> elevated helper) -----

const SEE_MASK_NOCLOSEPROCESS: u32 = 0x0000_0040;
const SW_HIDE: i32 = 0;
const ERROR_CANCELLED: i32 = 1223;
const INFINITE: u32 = 0xFFFF_FFFF;
const WAIT_OBJECT_0: u32 = 0;

#[repr(C)]
struct ShellExecuteInfoW {
    cb_size: u32,
    f_mask: u32,
    hwnd: *mut c_void,
    lp_verb: *const u16,
    lp_file: *const u16,
    lp_parameters: *const u16,
    lp_directory: *const u16,
    n_show: i32,
    h_inst_app: *mut c_void,
    lp_id_list: *mut c_void,
    lp_class: *const u16,
    hkey_class: *mut c_void,
    dw_hot_key: u32,
    h_icon_or_monitor: *mut c_void,
    h_process: *mut c_void,
}

#[link(name = "shell32")]
extern "system" {
    fn ShellExecuteExW(info: *mut ShellExecuteInfoW) -> i32;
}

#[link(name = "kernel32")]
extern "system" {
    fn WaitForSingleObject(handle: *mut c_void, milliseconds: u32) -> u32;
    fn GetExitCodeProcess(handle: *mut c_void, exit_code: *mut u32) -> i32;
    fn CloseHandle(handle: *mut c_void) -> i32;
}

fn to_wide(value: &OsStr) -> Vec<u16> {
    value.encode_wide().chain(std::iter::once(0)).collect()
}

/// Production launcher: shows a real Windows UAC prompt via `runas` on the
/// current AegisAV Core executable in its fixed `--elevated-scan` helper mode.
pub struct ShellElevatedLauncher;

impl ShellElevatedLauncher {
    pub fn new() -> Self {
        Self
    }
}

impl ElevatedLauncher for ShellElevatedLauncher {
    fn launch(&self, action: HelperAction, callback: LauncherCallback) {
        thread::spawn(move || launch_blocking(action, callback));
    }
}

fn launch_blocking(action: HelperAction, callback: LauncherCallback) {
    let exe = match std::env::current_exe() {
        Ok(path) => path,
        Err(err) => {
            callback(
                action,
                LauncherEvent::LaunchFailed(format!(
                    "Could not resolve the AegisAV Core path: {}",
                    sanitize_message(&err.to_string(), 160)
                )),
            );
            return;
        }
    };
    let parameters = format!("{ELEVATED_SCAN_FLAG} {}", action.as_arg());
    let verb = to_wide(OsStr::new("runas"));
    let file = to_wide(exe.as_os_str());
    let params = to_wide(OsStr::new(&parameters));

    let mut info = ShellExecuteInfoW {
        cb_size: std::mem::size_of::<ShellExecuteInfoW>() as u32,
        f_mask: SEE_MASK_NOCLOSEPROCESS,
        hwnd: std::ptr::null_mut(),
        lp_verb: verb.as_ptr(),
        lp_file: file.as_ptr(),
        lp_parameters: params.as_ptr(),
        lp_directory: std::ptr::null(),
        n_show: SW_HIDE,
        h_inst_app: std::ptr::null_mut(),
        lp_id_list: std::ptr::null_mut(),
        lp_class: std::ptr::null(),
        hkey_class: std::ptr::null_mut(),
        dw_hot_key: 0,
        h_icon_or_monitor: std::ptr::null_mut(),
        h_process: std::ptr::null_mut(),
    };
    log::info(
        "scan_elevation_requested",
        &format!("action={}", action.as_arg()),
    );
    // SAFETY: `info` is a correctly sized SHELLEXECUTEINFOWW with valid null-terminated strings.
    let executed = unsafe { ShellExecuteExW(&mut info) };
    if executed == 0 {
        let err = std::io::Error::last_os_error();
        let code = err.raw_os_error().unwrap_or(0);
        if code == ERROR_CANCELLED {
            log::info(
                "scan_elevation_cancelled",
                &format!("action={}", action.as_arg()),
            );
            callback(action, LauncherEvent::LaunchCancelled);
        } else {
            log::warn(
                "scan_elevation_failed",
                &format!("action={} code={code}", action.as_arg()),
            );
            callback(
                action,
                LauncherEvent::LaunchFailed(format!(
                    "Windows could not start the elevated helper (error {code}): {}",
                    sanitize_message(&err.to_string(), 160)
                )),
            );
        }
        return;
    }
    if info.h_process.is_null() {
        callback(
            action,
            LauncherEvent::LaunchFailed(
                "Windows did not return a handle to the elevated helper.".to_string(),
            ),
        );
        return;
    }

    callback(action, LauncherEvent::LaunchAccepted);
    // SAFETY: h_process is a valid process handle returned by ShellExecuteExW.
    let wait = unsafe { WaitForSingleObject(info.h_process, INFINITE) };
    let mut exit_code: u32 = 0xFFFF_FFFF;
    let got_code = wait == WAIT_OBJECT_0
        // SAFETY: h_process is valid; exit_code points to a live u32.
        && unsafe { GetExitCodeProcess(info.h_process, &mut exit_code) } != 0;
    // SAFETY: handle is owned by this call (SEE_MASK_NOCLOSEPROCESS).
    unsafe { CloseHandle(info.h_process) };
    if got_code {
        log::info(
            "scan_helper_exited",
            &format!("action={} code={exit_code}", action.as_arg()),
        );
        callback(action, LauncherEvent::HelperExited(exit_code as i32));
    } else {
        callback(action, LauncherEvent::HelperExited(-1));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn update_signatures_action_is_allowlisted_and_uses_a_fixed_script() {
        let args = vec![
            "--elevated-scan".to_string(),
            "update-signatures".to_string(),
        ];
        assert_eq!(
            parse_elevated_helper_args(&args),
            Some(HelperAction::UpdateSignatures)
        );
        assert_eq!(HelperAction::UpdateSignatures.as_arg(), "update-signatures");
        assert!(SIGNATURE_UPDATE_SCRIPT.contains("Update-MpSignature"));
        for forbidden in [
            "Set-MpPreference",
            "Add-MpPreference",
            "Remove-MpPreference",
            "Remove-MpThreat",
            "Start-MpScan",
            "Invoke-Expression",
        ] {
            assert!(!SIGNATURE_UPDATE_SCRIPT.contains(forbidden));
        }
        assert!(mpcmd_run_args(HelperAction::UpdateSignatures).is_empty());
        assert!(exit_code_message(
            HelperAction::UpdateSignatures,
            helper_exit::SIGNATURE_TIMEOUT
        )
        .contains("timed out"));
        assert!(
            exit_code_message(HelperAction::UpdateSignatures, helper_exit::OK)
                .contains("completed")
        );
    }

    #[test]
    fn elevated_helper_args_are_strictly_allowlisted() {
        let ok = vec!["--elevated-scan".to_string(), "start-quick".to_string()];
        assert_eq!(
            parse_elevated_helper_args(&ok),
            Some(HelperAction::StartQuick)
        );
        let ok = vec!["--elevated-scan".to_string(), "cancel".to_string()];
        assert_eq!(parse_elevated_helper_args(&ok), Some(HelperAction::Cancel));
        let extra = vec![
            "--elevated-scan".to_string(),
            "start-quick".to_string(),
            "C:\\Windows\\System32\\cmd.exe".to_string(),
        ];
        assert_eq!(parse_elevated_helper_args(&extra), None);
        let unknown = vec!["--elevated-scan".to_string(), "start-custom".to_string()];
        assert_eq!(parse_elevated_helper_args(&unknown), None);
        assert_eq!(parse_elevated_helper_args(&[]), None);
        let wrong_flag = vec!["--stdio".to_string(), "start-quick".to_string()];
        assert_eq!(parse_elevated_helper_args(&wrong_flag), None);
    }

    #[test]
    fn mpcmd_arguments_are_fixed_per_action() {
        assert_eq!(
            mpcmd_run_args(HelperAction::StartQuick),
            &["-Scan", "-ScanType", "1", "-ReturnHR"]
        );
        assert_eq!(
            mpcmd_run_args(HelperAction::StartFull),
            &["-Scan", "-ScanType", "2", "-ReturnHR"]
        );
        assert_eq!(
            mpcmd_run_args(HelperAction::Cancel),
            &["-Scan", "-Cancel", "-ReturnHR"]
        );
    }

    #[test]
    fn version_keys_order_platform_directories_numerically() {
        let mut names = ["4.18.26110.9-0", "4.18.26110.10-0", "4.18.25100.5-0"];
        names.sort_by_key(|n| version_key(n));
        assert_eq!(names.last(), Some(&"4.18.26110.10-0"));
        assert_eq!(version_key("4.18.26110.10-0"), vec![4, 18, 26110, 10, 0]);
        assert!(version_key("4.18.26110.10-0") > version_key("4.18.26110.9-0"));
    }

    #[test]
    fn mpcmd_exit_codes_map_to_stable_helper_codes() {
        assert_eq!(map_mpcmd_exit(0), helper_exit::OK);
        assert_eq!(map_mpcmd_exit(0x8007_0005), helper_exit::ACCESS_DENIED);
        assert_eq!(map_mpcmd_exit(0x8001_06BA), helper_exit::DEFENDER_ERROR);
        assert_eq!(map_mpcmd_exit(2), helper_exit::DEFENDER_ERROR);
    }

    #[test]
    fn mpcmdrun_resolves_to_an_existing_defender_binary_if_present() {
        if let Some(path) = resolve_mpcmdrun_path() {
            assert!(
                path.is_file(),
                "resolved MpCmdRun path must exist: {path:?}"
            );
            assert_eq!(
                path.file_name().and_then(OsStr::to_str),
                Some("MpCmdRun.exe")
            );
            let text = path.to_string_lossy().to_ascii_lowercase();
            assert!(text.contains("platform") || text.contains("windows defender"));
        }
    }

    #[test]
    fn helper_action_args_roundtrip_and_are_allowlisted() {
        assert_eq!(
            HelperAction::from_arg("start-quick"),
            Some(HelperAction::StartQuick)
        );
        assert_eq!(
            HelperAction::from_arg("start-full"),
            Some(HelperAction::StartFull)
        );
        assert_eq!(HelperAction::from_arg("cancel"), Some(HelperAction::Cancel));
        assert_eq!(HelperAction::from_arg("start-custom"), None);
        assert_eq!(HelperAction::from_arg("offline"), None);
        assert_eq!(HelperAction::from_arg(""), None);
        for action in HelperAction::ALL {
            assert_eq!(HelperAction::from_arg(action.as_arg()), Some(action));
        }
        assert_eq!(
            HelperAction::from_scan_type(ScanType::Quick),
            Some(HelperAction::StartQuick)
        );
        assert_eq!(
            HelperAction::from_scan_type(ScanType::Full),
            Some(HelperAction::StartFull)
        );
        assert_eq!(HelperAction::from_scan_type(ScanType::Custom), None);
        assert_eq!(HelperAction::from_scan_type(ScanType::Unknown), None);
    }

    #[test]
    fn exit_codes_map_to_honest_messages() {
        assert!(
            exit_code_message(HelperAction::StartQuick, helper_exit::ACCESS_DENIED)
                .contains("access denied")
        );
        assert!(
            exit_code_message(HelperAction::Cancel, helper_exit::DEFENDER_ERROR)
                .contains("Defender reported an error")
        );
        assert!(
            exit_code_message(HelperAction::StartFull, helper_exit::MPCMD_NOT_FOUND)
                .contains("MpCmdRun.exe")
        );
        assert!(exit_code_message(HelperAction::StartQuick, 99).contains("99"));
    }
}
