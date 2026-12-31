namespace AegisAV.Contracts.Models;

public enum ScanType
{
    Quick,
    Full,
    Custom,
    Unknown,
}

public enum ScanSource
{
    Aegisav,
    External,
}

public enum ActiveScanPhase
{
    ElevationPending,
    Starting,
    Running,
    Paused,
}

public enum PendingAction
{
    StartQuick,
    StartFull,
    Cancel,
}

public enum NoticeSeverity
{
    Info,
    Warning,
    Error,
}

public enum ScanRecordStatus
{
    Running,
    Completed,
    Stopped,
    Failed,
    StartFailed,
    Interrupted,
}

public sealed record ActiveScan
{
    public string? ScanId { get; init; }
    public required ScanType ScanType { get; init; }
    public required ActiveScanPhase Phase { get; init; }
    public required ScanSource Source { get; init; }
    public long? StartedAtUnixMs { get; init; }
    public string? Initiator { get; init; }
    public string? Trigger { get; init; }
    public bool CancelRequested { get; init; }
}

public sealed record ScanNotice
{
    public required string Code { get; init; }
    public required NoticeSeverity Severity { get; init; }
    public required string Message { get; init; }
    public long AtUnixMs { get; init; }
}

public sealed record ScanRecord
{
    public long Id { get; init; }
    public string? ScanId { get; init; }
    public required ScanType ScanType { get; init; }
    public required ScanSource Source { get; init; }
    public required ScanRecordStatus Status { get; init; }
    public long? StartedAtUnixMs { get; init; }
    public long? EndedAtUnixMs { get; init; }
    public long? ScanTimeSeconds { get; init; }
    public string? Initiator { get; init; }
    public string? Trigger { get; init; }
    public string? Resources { get; init; }
    public string? StopReason { get; init; }
    public string? ErrorCode { get; init; }
    public string? ErrorMessage { get; init; }
}

public sealed record ScanStatus
{
    public ActiveScan? Active { get; init; }
    public PendingAction? PendingAction { get; init; }
    public ScanNotice? Notice { get; init; }
    public ScanRecord? LastScan { get; init; }
    public bool MonitoringOk { get; init; }
    public bool CanStartQuick { get; init; }
    public bool CanStartFull { get; init; }
    public bool CanCancel { get; init; }
}
