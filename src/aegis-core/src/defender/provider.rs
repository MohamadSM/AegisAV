use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crate::defender::powershell::{run_fixed_script, PsRunError};
use crate::error::{sanitize_message, CoreError};
use crate::log;

pub const QUERY_TIMEOUT: Duration = Duration::from_secs(20);

/// Read-only Defender overview query (status + selected preferences).
/// Compile-time constant: no user input is ever interpolated.
pub const DEFENDER_OVERVIEW_SCRIPT: &str = r#"
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
function Convert-ToIso($value) {
  if ($value -is [datetime] -and $value.Year -gt 2000) { return $value.ToUniversalTime().ToString('o') }
  return $null
}
function Get-NumberOrNull($object, [string]$name) {
  $property = $object.PSObject.Properties[$name]
  if ($null -ne $property -and $null -ne $property.Value) { return [long]$property.Value }
  return $null
}
$s = Get-MpComputerStatus
$tamper = $null
if ($null -ne $s.IsTamperProtected) { $tamper = [bool]$s.IsTamperProtected }
$tamperSource = $null
if ($null -ne $s.TamperProtectionSource) { $tamperSource = [string]$s.TamperProtectionSource }
$runningMode = $null
if ($null -ne $s.AMRunningMode) { $runningMode = [string]$s.AMRunningMode }
$onAccess = $null
if ($null -ne $s.OnAccessProtectionEnabled) { $onAccess = [bool]$s.OnAccessProtectionEnabled }
$antispyware = $null
if ($null -ne $s.AntispywareEnabled) { $antispyware = [bool]$s.AntispywareEnabled }
$quickOverdue = $null
if ($null -ne $s.QuickScanOverdue) { $quickOverdue = [bool]$s.QuickScanOverdue }
$fullOverdue = $null
if ($null -ne $s.FullScanOverdue) { $fullOverdue = [bool]$s.FullScanOverdue }
$status = [pscustomobject]@{
  amServiceEnabled = [bool]$s.AMServiceEnabled
  antivirusEnabled = [bool]$s.AntivirusEnabled
  realTimeProtectionEnabled = [bool]$s.RealTimeProtectionEnabled
  isTamperProtected = $tamper
  tamperProtectionSource = $tamperSource
  behaviorMonitorEnabled = [bool]$s.BehaviorMonitorEnabled
  ioavProtectionEnabled = [bool]$s.IoavProtectionEnabled
  nisEnabled = [bool]$s.NISEnabled
  antispywareEnabled = $antispyware
  onAccessProtectionEnabled = $onAccess
  runningMode = $runningMode
  antivirusSignatureVersion = [string]$s.AntivirusSignatureVersion
  antivirusSignatureLastUpdated = (Convert-ToIso $s.AntivirusSignatureLastUpdated)
  antivirusSignatureAge = [long]$s.AntivirusSignatureAge
  amEngineVersion = [string]$s.AMEngineVersion
  amProductVersion = [string]$s.AMProductVersion
  amServiceVersion = [string]$s.AMServiceVersion
  defenderSignaturesOutOfDate = [bool]$s.DefenderSignaturesOutOfDate
  fullScanRequired = [bool]$s.FullScanRequired
  rebootRequired = [bool]$s.RebootRequired
  quickScanAge = (Get-NumberOrNull $s 'QuickScanAge')
  fullScanAge = (Get-NumberOrNull $s 'FullScanAge')
  quickScanStartTime = (Convert-ToIso $s.QuickScanStartTime)
  quickScanEndTime = (Convert-ToIso $s.QuickScanEndTime)
  fullScanStartTime = (Convert-ToIso $s.FullScanStartTime)
  fullScanEndTime = (Convert-ToIso $s.FullScanEndTime)
  quickScanOverdue = $quickOverdue
  fullScanOverdue = $fullOverdue
}
$preferences = $null
try {
  $p = Get-MpPreference
  $preferences = [pscustomobject]@{
    mapsReporting = (Get-NumberOrNull $p 'MAPSReporting')
    submitSamplesConsent = (Get-NumberOrNull $p 'SubmitSamplesConsent')
    cloudBlockLevel = (Get-NumberOrNull $p 'CloudBlockLevel')
    puaProtection = (Get-NumberOrNull $p 'PUAProtection')
    enableNetworkProtection = (Get-NumberOrNull $p 'EnableNetworkProtection')
  }
} catch {
  $preferences = $null
}
[pscustomobject]@{
  status = $status
  preferences = $preferences
} | ConvertTo-Json -Compress -Depth 4
"#;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DefenderStatus {
    pub am_service_enabled: bool,
    pub antivirus_enabled: bool,
    pub real_time_protection_enabled: bool,
    #[serde(default)]
    pub is_tamper_protected: Option<bool>,
    #[serde(default)]
    pub tamper_protection_source: Option<String>,
    pub behavior_monitor_enabled: bool,
    pub ioav_protection_enabled: bool,
    pub nis_enabled: bool,
    #[serde(default)]
    pub antispyware_enabled: Option<bool>,
    #[serde(default)]
    pub on_access_protection_enabled: Option<bool>,
    #[serde(default)]
    pub running_mode: Option<String>,
    pub antivirus_signature_version: String,
    #[serde(default)]
    pub antivirus_signature_last_updated: Option<String>,
    pub antivirus_signature_age: i64,
    pub am_engine_version: String,
    pub am_product_version: String,
    pub am_service_version: String,
    pub defender_signatures_out_of_date: bool,
    pub full_scan_required: bool,
    pub reboot_required: bool,
    #[serde(default)]
    pub quick_scan_age: Option<i64>,
    #[serde(default)]
    pub full_scan_age: Option<i64>,
    #[serde(default)]
    pub quick_scan_start_time: Option<String>,
    #[serde(default)]
    pub quick_scan_end_time: Option<String>,
    #[serde(default)]
    pub full_scan_start_time: Option<String>,
    #[serde(default)]
    pub full_scan_end_time: Option<String>,
    #[serde(default)]
    pub quick_scan_overdue: Option<bool>,
    #[serde(default)]
    pub full_scan_overdue: Option<bool>,
    #[serde(default)]
    pub captured_at_unix_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DefenderPreferences {
    #[serde(default)]
    pub maps_reporting: Option<i64>,
    #[serde(default)]
    pub submit_samples_consent: Option<i64>,
    #[serde(default)]
    pub cloud_block_level: Option<i64>,
    #[serde(default)]
    pub pua_protection: Option<i64>,
    #[serde(default)]
    pub enable_network_protection: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DefenderOverview {
    pub status: DefenderStatus,
    #[serde(default)]
    pub preferences: Option<DefenderPreferences>,
    #[serde(default)]
    pub from_cache: bool,
}

pub fn query_overview(shutdown: &AtomicBool) -> Result<DefenderOverview, CoreError> {
    if shutdown.load(Ordering::SeqCst) {
        return Err(CoreError::shutting_down());
    }

    let output = run_fixed_script(DEFENDER_OVERVIEW_SCRIPT, QUERY_TIMEOUT, shutdown).map_err(
        |e| match e {
            PsRunError::Timeout => CoreError::timeout(format!(
                "Defender query timed out after {} seconds.",
                QUERY_TIMEOUT.as_secs()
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
        },
    )?;

    if !output.success {
        let detail = sanitize_message(output.stderr.trim(), 300);
        let detail = if detail.is_empty() {
            "PowerShell exited with an error.".to_string()
        } else {
            detail
        };
        log::warn("defender_query_failed", "source=Get-MpComputerStatus");
        return Err(CoreError::defender_unavailable(format!(
            "Windows Defender query failed: {detail}"
        )));
    }

    let mut overview: DefenderOverview =
        serde_json::from_str(output.stdout.trim()).map_err(|err| {
            log::warn(
                "defender_parse_failed",
                &format!("kind={:?}", err.classify()),
            );
            CoreError::defender_unavailable("Windows Defender returned an unexpected response.")
        })?;

    overview.status.captured_at_unix_ms = crate::system::now_unix_ms();
    overview.from_cache = false;
    Ok(overview)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"{"status":{"amServiceEnabled":true,"antivirusEnabled":true,"realTimeProtectionEnabled":true,"isTamperProtected":true,"tamperProtectionSource":"Signatures","behaviorMonitorEnabled":true,"ioavProtectionEnabled":true,"nisEnabled":true,"antispywareEnabled":true,"onAccessProtectionEnabled":true,"runningMode":"Normal","antivirusSignatureVersion":"1.469.46.0","antivirusSignatureLastUpdated":"2026-12-30T16:37:44.0000000Z","antivirusSignatureAge":0,"amEngineVersion":"1.1.26110.12","amProductVersion":"4.18.26110.10","amServiceVersion":"4.18.26110.10","defenderSignaturesOutOfDate":false,"fullScanRequired":false,"rebootRequired":false,"quickScanAge":1,"fullScanAge":0,"quickScanStartTime":"2026-12-30T07:11:44.0000000Z","quickScanEndTime":"2026-12-30T07:17:28.0000000Z","fullScanStartTime":"2026-12-30T14:13:12.0000000Z","fullScanEndTime":"2026-12-30T19:25:14.0000000Z","quickScanOverdue":false,"fullScanOverdue":false},"preferences":{"mapsReporting":2,"submitSamplesConsent":2,"cloudBlockLevel":0,"puaProtection":1,"enableNetworkProtection":0}}"#;

    #[test]
    fn parses_sample_overview_json() {
        let overview: DefenderOverview = serde_json::from_str(SAMPLE).expect("parse sample");
        assert!(!overview.from_cache);
        assert_eq!(overview.status.captured_at_unix_ms, 0);
        assert!(overview.status.real_time_protection_enabled);
        assert_eq!(overview.status.is_tamper_protected, Some(true));
        assert_eq!(
            overview.status.tamper_protection_source.as_deref(),
            Some("Signatures")
        );
        assert_eq!(overview.status.running_mode.as_deref(), Some("Normal"));
        assert_eq!(overview.status.on_access_protection_enabled, Some(true));
        assert_eq!(overview.status.antispyware_enabled, Some(true));
        assert_eq!(overview.status.quick_scan_age, Some(1));
        assert_eq!(overview.status.full_scan_age, Some(0));
        assert_eq!(overview.status.quick_scan_overdue, Some(false));
        assert_eq!(
            overview.status.antivirus_signature_last_updated.as_deref(),
            Some("2026-12-30T16:37:44.0000000Z")
        );
        let prefs = overview.preferences.expect("preferences");
        assert_eq!(prefs.maps_reporting, Some(2));
        assert_eq!(prefs.submit_samples_consent, Some(2));
        assert_eq!(prefs.cloud_block_level, Some(0));
        assert_eq!(prefs.pua_protection, Some(1));
        assert_eq!(prefs.enable_network_protection, Some(0));
    }

    #[test]
    fn optional_fields_and_preferences_may_be_missing() {
        let sample = r#"{"status":{"amServiceEnabled":true,"antivirusEnabled":true,"realTimeProtectionEnabled":false,"behaviorMonitorEnabled":false,"ioavProtectionEnabled":false,"nisEnabled":false,"antivirusSignatureVersion":"1.0","antivirusSignatureAge":1,"amEngineVersion":"e","amProductVersion":"p","amServiceVersion":"s","defenderSignaturesOutOfDate":true,"fullScanRequired":false,"rebootRequired":true},"preferences":null}"#;
        let overview: DefenderOverview = serde_json::from_str(sample).expect("parse");
        assert_eq!(overview.status.is_tamper_protected, None);
        assert_eq!(overview.status.running_mode, None);
        assert_eq!(overview.status.quick_scan_age, None);
        assert!(overview.preferences.is_none());
        assert!(overview.status.defender_signatures_out_of_date);
    }

    #[test]
    fn missing_preference_values_become_none() {
        let sample = r#"{"status":{"amServiceEnabled":true,"antivirusEnabled":true,"realTimeProtectionEnabled":true,"behaviorMonitorEnabled":true,"ioavProtectionEnabled":true,"nisEnabled":true,"antivirusSignatureVersion":"1.0","antivirusSignatureAge":0,"amEngineVersion":"e","amProductVersion":"p","amServiceVersion":"s","defenderSignaturesOutOfDate":false,"fullScanRequired":false,"rebootRequired":false},"preferences":{"mapsReporting":2,"submitSamplesConsent":null}}"#;
        let overview: DefenderOverview = serde_json::from_str(sample).expect("parse");
        let prefs = overview.preferences.expect("preferences");
        assert_eq!(prefs.maps_reporting, Some(2));
        assert_eq!(prefs.submit_samples_consent, None);
        assert_eq!(prefs.pua_protection, None);
    }

    #[test]
    fn serializes_wire_names_in_camel_case() {
        let overview: DefenderOverview = serde_json::from_str(SAMPLE).expect("parse sample");
        let value = serde_json::to_value(&overview).unwrap();
        assert_eq!(
            value.get("fromCache"),
            Some(&serde_json::Value::Bool(false))
        );
        assert!(value.get("from_cache").is_none());
        let status = &value["status"];
        assert!(status.get("realTimeProtectionEnabled").is_some());
        assert!(status.get("capturedAtUnixMs").is_some());
        assert!(status.get("runningMode").is_some());
        assert!(status.get("quickScanEndTime").is_some());
        assert!(value["preferences"].get("mapsReporting").is_some());
        assert!(value["preferences"]
            .get("enableNetworkProtection")
            .is_some());
    }

    #[test]
    fn malformed_overview_is_rejected() {
        let sample = r#"{"status":{"amServiceEnabled":true}}"#;
        assert!(serde_json::from_str::<DefenderOverview>(sample).is_err());
    }
}
