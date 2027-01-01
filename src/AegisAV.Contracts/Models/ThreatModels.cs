namespace AegisAV.Contracts.Models;

public enum ThreatSeverity
{
    Low,
    Moderate,
    High,
    Severe,
    Unknown,
}

public enum ThreatRefreshState
{
    Idle,
    Running,
    Failed,
}

public sealed record ThreatRecord
{
    public long ThreatId { get; init; }
    public string ThreatName { get; init; } = string.Empty;
    public ThreatSeverity Severity { get; init; }
    public long SeverityId { get; init; }
    public long CategoryId { get; init; }
    public bool IsActive { get; init; }
    public bool DidThreatExecute { get; init; }
    public long RollupStatus { get; init; }
    public long TypeId { get; init; }
    public IReadOnlyList<string> Resources { get; init; } = Array.Empty<string>();
    public long DetectionCount { get; init; }
}

public sealed record ThreatDetectionRecord
{
    public string DetectionId { get; init; } = string.Empty;
    public long ThreatId { get; init; }
    public string? ThreatName { get; init; }
    public long? InitialDetectionUnixMs { get; init; }
    public long? LastStatusChangeUnixMs { get; init; }
    public long? RemediationUnixMs { get; init; }
    public long ThreatStatusId { get; init; }
    public long CleaningActionId { get; init; }
    public bool ActionSuccess { get; init; }
    public long DetectionSourceTypeId { get; init; }
    public long CurrentExecutionStatusId { get; init; }
    public long AdditionalActionsBitmask { get; init; }
    public long ThreatStatusErrorCode { get; init; }
    public string? AmProductVersion { get; init; }
    public string? ProcessName { get; init; }
    public string? DomainUser { get; init; }
    public IReadOnlyList<string> Resources { get; init; } = Array.Empty<string>();
}

public sealed record ThreatSummary
{
    public long ThreatsTotal { get; init; }
    public long ActiveThreats { get; init; }
    public long ExecutedThreats { get; init; }
    public long DetectionsTotal { get; init; }
    public long FailedActions { get; init; }
}

public sealed record ThreatsStatus
{
    public bool Loaded { get; init; }
    public long? CapturedAtUnixMs { get; init; }
    public ThreatRefreshState RefreshState { get; init; }
    public long? RefreshStartedAtUnixMs { get; init; }
    public string? LastError { get; init; }
    public long? RefreshDurationMs { get; init; }
    public ThreatSummary Summary { get; init; } = new();
}

public sealed record ThreatOverview
{
    public bool Loaded { get; init; }
    public long? CapturedAtUnixMs { get; init; }
    public ThreatRefreshState RefreshState { get; init; }
    public long? RefreshStartedAtUnixMs { get; init; }
    public string? LastError { get; init; }
    public long? RefreshDurationMs { get; init; }
    public ThreatSummary Summary { get; init; } = new();
    public long RefreshTimeoutSeconds { get; init; }
}

public sealed record ThreatPage
{
    public IReadOnlyList<ThreatRecord> Items { get; init; } = Array.Empty<ThreatRecord>();
    public long Total { get; init; }
    public long Offset { get; init; }
    public long Limit { get; init; }
    public bool HasMore { get; init; }
    public bool Loaded { get; init; }
}

public sealed record ThreatDetectionPage
{
    public IReadOnlyList<ThreatDetectionRecord> Items { get; init; } = Array.Empty<ThreatDetectionRecord>();
    public long Total { get; init; }
    public long Offset { get; init; }
    public long Limit { get; init; }
    public bool HasMore { get; init; }
    public bool Loaded { get; init; }
}
