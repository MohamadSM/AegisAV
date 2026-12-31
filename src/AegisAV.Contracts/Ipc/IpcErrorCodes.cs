namespace AegisAV.Contracts.Ipc;

public static class IpcErrorCodes
{
    public const string InvalidRequest = "invalid_request";
    public const string InvalidParams = "invalid_params";
    public const string MethodNotFound = "method_not_found";
    public const string MessageTooLarge = "message_too_large";
    public const string DefenderUnavailable = "defender_unavailable";
    public const string Timeout = "timeout";
    public const string Busy = "busy";
    public const string ShuttingDown = "shutting_down";
    public const string InternalError = "internal_error";
    public const string ScanInProgress = "scan_in_progress";
    public const string NoActiveScan = "no_active_scan";
    public const string ScanNotCancellable = "scan_not_cancellable";
    public const string MonitoringUnavailable = "monitoring_unavailable";
    public const string StorageUnavailable = "storage_unavailable";

    // Client-side codes, produced by the app when Core cannot be reached.
    public const string CoreDisconnected = "core_disconnected";
    public const string RequestCancelled = "request_cancelled";
}
