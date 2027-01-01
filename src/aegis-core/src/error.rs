use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCode {
    InvalidRequest,
    InvalidParams,
    MethodNotFound,
    MessageTooLarge,
    DefenderUnavailable,
    Timeout,
    Busy,
    ShuttingDown,
    InternalError,
    ScanInProgress,
    NoActiveScan,
    ScanNotCancellable,
    MonitoringUnavailable,
    StorageUnavailable,
    NotSupported,
    Conflict,
}

impl ErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::InvalidParams => "invalid_params",
            Self::MethodNotFound => "method_not_found",
            Self::MessageTooLarge => "message_too_large",
            Self::DefenderUnavailable => "defender_unavailable",
            Self::Timeout => "timeout",
            Self::Busy => "busy",
            Self::ShuttingDown => "shutting_down",
            Self::InternalError => "internal_error",
            Self::ScanInProgress => "scan_in_progress",
            Self::NoActiveScan => "no_active_scan",
            Self::ScanNotCancellable => "scan_not_cancellable",
            Self::MonitoringUnavailable => "monitoring_unavailable",
            Self::StorageUnavailable => "storage_unavailable",
            Self::NotSupported => "not_supported",
            Self::Conflict => "conflict",
        }
    }
}

#[derive(Debug, Clone)]
pub struct CoreError {
    pub code: ErrorCode,
    pub message: String,
    pub retryable: bool,
}

impl CoreError {
    pub fn new(code: ErrorCode, message: impl Into<String>, retryable: bool) -> Self {
        Self {
            code,
            message: message.into(),
            retryable,
        }
    }

    pub fn invalid_request(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::InvalidRequest, message, false)
    }

    pub fn invalid_params(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::InvalidParams, message, false)
    }

    pub fn method_not_found(method: &str) -> Self {
        Self::new(
            ErrorCode::MethodNotFound,
            format!("Unknown method: {method}"),
            false,
        )
    }

    pub fn defender_unavailable(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::DefenderUnavailable, message, true)
    }

    pub fn timeout(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Timeout, message, true)
    }

    pub fn busy(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Busy, message, true)
    }

    pub fn shutting_down() -> Self {
        Self::new(ErrorCode::ShuttingDown, "Core is shutting down.", false)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::InternalError, message, false)
    }

    pub fn scan_in_progress(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::ScanInProgress, message, true)
    }

    pub fn no_active_scan() -> Self {
        Self::new(
            ErrorCode::NoActiveScan,
            "No scan is currently running.",
            false,
        )
    }

    pub fn scan_not_cancellable(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::ScanNotCancellable, message, false)
    }

    pub fn monitoring_unavailable(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::MonitoringUnavailable, message, true)
    }

    pub fn storage_unavailable(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::StorageUnavailable, message, true)
    }

    pub fn not_supported(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::NotSupported, message, false)
    }

    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Conflict, message, false)
    }

    pub fn operation_failed(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::InternalError, message, false)
    }

    pub fn to_wire(&self) -> WireError {
        WireError {
            code: self.code.as_str(),
            message: self.message.clone(),
            retryable: self.retryable,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct WireError {
    pub code: &'static str,
    pub message: String,
    pub retryable: bool,
}

/// Keeps foreign error text on a single line and bounds its length.
pub fn sanitize_message(input: &str, max_chars: usize) -> String {
    let single_line: String = input
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let trimmed = single_line.trim();
    let mut out: String = trimmed.chars().take(max_chars).collect();
    if trimmed.chars().count() > max_chars {
        out.push_str("...");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_collapses_control_chars_and_truncates() {
        let cleaned = sanitize_message("first line\r\nsecond\tline", 100);
        assert_eq!(cleaned, "first line  second line");
        let short = sanitize_message("abcdefghij", 4);
        assert_eq!(short, "abcd...");
    }
}
