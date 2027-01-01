use serde::{Deserialize, Serialize};

use crate::actions::types::ActionRecord;
use crate::diagnostics::Diagnostics;
use crate::error::CoreError;
use crate::scan::types::ScanRecord;
use crate::smart::types::SmartHealth;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportDocument {
    pub generated_at_unix_ms: u64,
    pub format: String,
    pub file_extension: String,
    pub suggested_file_name: String,
    pub content: String,
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn utc_parts(unix_ms: u64) -> (i64, i64, i64, i64, i64, i64) {
    let secs = (unix_ms / 1000) as i64;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    (y, m, d, rem / 3600, (rem % 3600) / 60, rem % 60)
}

pub fn utc_compact_timestamp(unix_ms: u64) -> String {
    let (y, m, d, hh, mm, ss) = utc_parts(unix_ms);
    format!("{y:04}{m:02}{d:02}-{hh:02}{mm:02}{ss:02}")
}

pub fn utc_datetime(unix_ms: u64) -> String {
    let (y, m, d, hh, mm, ss) = utc_parts(unix_ms);
    format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02}:{ss:02} UTC")
}

fn opt_time(value: Option<i64>) -> String {
    value
        .map(|ms| utc_datetime(ms.max(0) as u64))
        .unwrap_or_else(|| "unknown time".to_string())
}

fn markdown_report(
    health: &SmartHealth,
    diagnostics: &Diagnostics,
    scans: &[ScanRecord],
    actions: &[ActionRecord],
    now: u64,
) -> String {
    let mut out = String::new();
    out.push_str("# AegisAV Report\n\n");
    out.push_str(&format!("- Generated (UTC): {}\n", utc_datetime(now)));
    out.push_str(&format!(
        "- Core version: {} · Protocol: {}\n",
        diagnostics.core_version, diagnostics.protocol_version
    ));
    out.push_str(&format!(
        "- Health score: {}/100 ({})\n",
        health.score, health.band
    ));
    out.push_str(&format!(
        "- Defender overview available: {} · Threat snapshot loaded: {}\n\n",
        if health.overview_available {
            "yes"
        } else {
            "no"
        },
        if health.threats_snapshot_loaded {
            "yes"
        } else {
            "no"
        }
    ));

    out.push_str(
        "## Health factors\n\n| Factor | Status | Earned/Weight | Detail |\n|---|---|---|---|\n",
    );
    for factor in &health.factors {
        let status = serde_json::to_string(&factor.status)
            .unwrap_or_else(|_| "\"unknown\"".to_string())
            .trim_matches('"')
            .to_string();
        out.push_str(&format!(
            "| {} | {} | {}/{} | {} |\n",
            factor.title,
            status,
            factor.earned,
            factor.weight,
            factor.detail.replace('|', "/")
        ));
    }
    out.push('\n');

    out.push_str("## Recommendations\n\n");
    for recommendation in &health.recommendations {
        out.push_str(&format!(
            "- **{}** (`{}`): {}\n",
            recommendation.title, recommendation.kind, recommendation.detail
        ));
    }
    out.push('\n');

    out.push_str(&format!(
        "## Unresolved threats ({})\n\n",
        health.unresolved_threats_total
    ));
    if health.unresolved_threats.is_empty() {
        out.push_str("- None in the saved snapshot.\n");
    } else {
        for threat in &health.unresolved_threats {
            let state = if threat.is_active {
                "active"
            } else {
                "inactive"
            };
            out.push_str(&format!(
                "- {} (ID {}) — severity ID {}, {}, {} failed of {} detection(s)\n",
                if threat.threat_name.trim().is_empty() {
                    "Unknown threat"
                } else {
                    &threat.threat_name
                },
                threat.threat_id,
                threat.severity_id,
                state,
                threat.failed_detections,
                threat.detections
            ));
        }
    }
    out.push('\n');

    out.push_str("## Recent scans (last 10)\n\n");
    if scans.is_empty() {
        out.push_str("- No scan history recorded.\n");
    } else {
        for scan in scans {
            let when = opt_time(scan.ended_at_unix_ms.or(scan.started_at_unix_ms));
            let duration = scan
                .scan_time_seconds
                .map(|s| format!("{s} s"))
                .unwrap_or_else(|| "duration unknown".to_string());
            let mut line = format!(
                "- {} · {} scan · {} · {} · source: {}",
                when,
                scan.scan_type.as_str(),
                scan.status.as_str(),
                duration,
                scan.source.as_str()
            );
            if let Some(initiator) = &scan.initiator {
                line.push_str(&format!(" · {initiator}"));
            }
            if let Some(reason) = &scan.stop_reason {
                line.push_str(&format!(" · {reason}"));
            }
            if let Some(error) = scan.error_message.as_ref().or(scan.error_code.as_ref()) {
                line.push_str(&format!(" · {error}"));
            }
            out.push_str(&line);
            out.push('\n');
        }
    }
    out.push('\n');

    out.push_str("## Recent actions (last 10)\n\n");
    if actions.is_empty() {
        out.push_str("- No actions have been recorded.\n");
    } else {
        for action in actions {
            let when = opt_time(
                action
                    .completed_at_unix_ms
                    .or(Some(action.requested_at_unix_ms)),
            );
            out.push_str(&format!(
                "- {} · {} · {} · {} · {}",
                when,
                action.action_type,
                action.target.as_deref().unwrap_or("-"),
                action.status.as_str(),
                action.outcome.as_deref().unwrap_or("no outcome text")
            ));
            if let Some(code) = &action.error_code {
                out.push_str(&format!(" (error: {code})"));
            }
            out.push('\n');
        }
    }
    out.push('\n');

    out.push_str("## Diagnostics\n\n");
    out.push_str(&format!(
        "- Uptime: {} ms · PID {}\n",
        diagnostics.uptime_ms, diagnostics.pid
    ));
    out.push_str(&format!(
        "- Local database size: {} bytes\n",
        diagnostics
            .database_size_bytes
            .map(|b| b.to_string())
            .unwrap_or_else(|| "unknown".to_string())
    ));
    out.push_str(&format!(
        "- Rows: scans {}, threats {}, detections {}, actions {}, active startup isolations {}\n",
        diagnostics.scan_runs,
        diagnostics.threat_records,
        diagnostics.detection_records,
        diagnostics.action_records,
        diagnostics.active_startup_isolations
    ));
    out.push_str(&format!(
        "- Threat refresh: {} (duration {} ms)\n",
        serde_json::to_string(&diagnostics.last_threat_refresh_state)
            .unwrap_or_default()
            .trim_matches('"'),
        diagnostics
            .last_threat_refresh_duration_ms
            .map(|d| d.to_string())
            .unwrap_or_else(|| "unknown".to_string())
    ));
    out.push_str("\n> Generated locally by AegisAV from Windows Defender's reported state and the local SQLite store. No telemetry or cloud service is involved.\n");
    out
}

/// Builds a local Markdown or JSON report from already-collected assessment data.
pub fn generate(
    format: &str,
    health: &SmartHealth,
    diagnostics: &Diagnostics,
    scans: &[ScanRecord],
    actions: &[ActionRecord],
) -> Result<ReportDocument, CoreError> {
    let now = health
        .generated_at_unix_ms
        .max(diagnostics.generated_at_unix_ms);
    let stamp = utc_compact_timestamp(now);
    match format {
        "markdown" => Ok(ReportDocument {
            generated_at_unix_ms: now,
            format: "markdown".to_string(),
            file_extension: "md".to_string(),
            suggested_file_name: format!("aegisav-report-{stamp}.md"),
            content: markdown_report(health, diagnostics, scans, actions, now),
        }),
        "json" => {
            let value = serde_json::json!({
                "generatedAtUnixMs": now,
                "generatedAtUtc": utc_datetime(now),
                "appVersion": diagnostics.core_version,
                "protocolVersion": diagnostics.protocol_version,
                "health": health,
                "recentScans": scans,
                "recentActions": actions,
                "diagnostics": diagnostics,
            });
            let content = serde_json::to_string_pretty(&value)
                .map_err(|_| CoreError::operation_failed("Could not serialize the report."))?;
            Ok(ReportDocument {
                generated_at_unix_ms: now,
                format: "json".to_string(),
                file_extension: "json".to_string(),
                suggested_file_name: format!("aegisav-report-{stamp}.json"),
                content,
            })
        }
        _ => Err(CoreError::invalid_params(
            "'format' must be 'markdown' or 'json'.",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::smart::types::{
        HealthFactor, HealthFactorStatus, SignatureUpdatePhase, SignatureUpdateStatus,
        SmartRecommendation,
    };
    use crate::threats::types::{ThreatRefreshState, UnresolvedThreat};

    fn sample_health() -> SmartHealth {
        SmartHealth {
            generated_at_unix_ms: 1_798_761_600_000,
            score: 90,
            band: "attention".to_string(),
            overview_available: true,
            overview_error: None,
            threats_snapshot_loaded: true,
            factors: vec![HealthFactor {
                id: "realtime_protection".to_string(),
                title: "Real-time protection".to_string(),
                status: HealthFactorStatus::Pass,
                weight: 25,
                earned: 25,
                detail: "Enabled.".to_string(),
            }],
            recommendations: vec![SmartRecommendation {
                id: "failed_actions".to_string(),
                title: "Review detections".to_string(),
                detail: "Some actions did not succeed.".to_string(),
                kind: "open_windows_security".to_string(),
            }],
            unresolved_threats: vec![UnresolvedThreat {
                threat_id: 7,
                threat_name: "Trojan:Win32/Sample".to_string(),
                severity: crate::threats::types::ThreatSeverity::High,
                severity_id: 3,
                is_active: false,
                failed_detections: 2,
                detections: 5,
            }],
            unresolved_threats_total: 1,
        }
    }

    fn sample_diagnostics() -> Diagnostics {
        Diagnostics {
            generated_at_unix_ms: 1_798_761_600_500,
            core_version: "0.14.0",
            protocol_version: 7,
            pid: 4242,
            uptime_ms: 1234,
            database_size_bytes: Some(4096),
            scan_runs: 2,
            threat_records: 1,
            detection_records: 5,
            action_records: 3,
            active_startup_isolations: 1,
            threats_snapshot_loaded: true,
            last_threat_refresh_state: ThreatRefreshState::Idle,
            last_threat_refresh_duration_ms: Some(1500),
        }
    }

    #[test]
    fn utc_helpers_are_correct_for_known_dates() {
        assert_eq!(utc_compact_timestamp(0), "19700101-000000");
        assert_eq!(utc_datetime(1_798_761_600_000), "2027-01-01 00:00:00 UTC");
        assert_eq!(utc_compact_timestamp(1_798_761_600_000), "20270101-000000");
        // 2024-02-29 (leap day) 12:34:56 UTC = 1970 + 19782 days? compute via known epoch seconds.
        assert_eq!(utc_datetime(1_709_210_096_000), "2024-02-29 12:34:56 UTC");
    }

    #[test]
    fn markdown_report_contains_sections_and_honest_values() {
        let document = generate(
            "markdown",
            &sample_health(),
            &sample_diagnostics(),
            &[],
            &[],
        )
        .unwrap();
        assert_eq!(document.format, "markdown");
        assert_eq!(document.file_extension, "md");
        assert_eq!(
            document.suggested_file_name,
            "aegisav-report-20270101-000000.md"
        );
        let content = &document.content;
        assert!(content.contains("# AegisAV Report"));
        assert!(content.contains("Health score: 90/100 (attention)"));
        assert!(content.contains("| Real-time protection | pass | 25/25 | Enabled. |"));
        assert!(content.contains("**Review detections** (`open_windows_security`)"));
        assert!(content.contains("Trojan:Win32/Sample (ID 7)"));
        assert!(content.contains("No scan history recorded."));
        assert!(content.contains("No actions have been recorded."));
        assert!(content.contains("Local database size: 4096 bytes"));
        assert!(content.contains("No telemetry or cloud service"));
    }

    #[test]
    fn json_report_is_valid_and_invalid_format_is_rejected() {
        let mut scan = ScanRecord {
            id: 1,
            scan_id: Some("{S}".to_string()),
            scan_type: crate::scan::types::ScanType::Quick,
            source: crate::scan::types::ScanSource::External,
            status: crate::scan::types::RecordStatus::Completed,
            started_at_unix_ms: Some(1_798_761_600_000),
            ended_at_unix_ms: Some(1_798_761_660_000),
            scan_time_seconds: Some(60),
            initiator: Some("DEVBOX\\MohamadSM".to_string()),
            trigger: Some("Not specified".to_string()),
            resources: None,
            stop_reason: None,
            error_code: None,
            error_message: None,
        };
        scan.id = 1;
        let action = ActionRecord {
            id: 1,
            action_type: "scan.start".to_string(),
            target: Some("quick".to_string()),
            status: crate::actions::types::ActionStatus::Succeeded,
            requested_at_unix_ms: 1_798_761_600_000,
            completed_at_unix_ms: Some(1_798_761_605_000),
            outcome: Some("Quick scan started.".to_string()),
            error_code: None,
            reversible: false,
            undo_info: None,
        };
        let document = generate(
            "json",
            &sample_health(),
            &sample_diagnostics(),
            &[scan],
            &[action],
        )
        .unwrap();
        assert_eq!(document.file_extension, "json");
        let parsed: serde_json::Value =
            serde_json::from_str(&document.content).expect("valid json");
        assert_eq!(parsed["health"]["score"], 90);
        assert_eq!(parsed["recentScans"][0]["scanType"], "quick");
        assert_eq!(parsed["recentActions"][0]["actionType"], "scan.start");
        assert_eq!(parsed["diagnostics"]["protocolVersion"], 7);

        let markdown = generate(
            "markdown",
            &sample_health(),
            &sample_diagnostics(),
            &[],
            &[],
        )
        .unwrap();
        let _ = markdown;
        let err = generate("html", &sample_health(), &sample_diagnostics(), &[], &[]).unwrap_err();
        assert_eq!(err.code, crate::error::ErrorCode::InvalidParams);
    }

    #[test]
    fn signature_update_status_serialization_is_untouched_by_reports() {
        let status = SignatureUpdateStatus::default();
        assert_eq!(status.phase, SignatureUpdatePhase::Idle);
    }
}
