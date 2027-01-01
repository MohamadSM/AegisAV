namespace AegisAV.Contracts.Models;

public enum HealthFactorStatus
{
    Pass,
    Warn,
    Fail,
    Unknown,
}

public sealed record HealthFactor
{
    public string Id { get; init; } = string.Empty;
    public string Title { get; init; } = string.Empty;
    public HealthFactorStatus Status { get; init; }
    public long Weight { get; init; }
    public long Earned { get; init; }
    public string Detail { get; init; } = string.Empty;
}

public sealed record SmartRecommendation
{
    public string Id { get; init; } = string.Empty;
    public string Title { get; init; } = string.Empty;
    public string Detail { get; init; } = string.Empty;
    public string Kind { get; init; } = string.Empty;
}

public sealed record UnresolvedThreat
{
    public long ThreatId { get; init; }
    public string ThreatName { get; init; } = string.Empty;
    public ThreatSeverity Severity { get; init; }
    public long SeverityId { get; init; }
    public bool IsActive { get; init; }
    public long FailedDetections { get; init; }
    public long Detections { get; init; }
}

public sealed record SmartHealth
{
    public long GeneratedAtUnixMs { get; init; }
    public long Score { get; init; }
    public string Band { get; init; } = string.Empty;
    public bool OverviewAvailable { get; init; }
    public string? OverviewError { get; init; }
    public bool ThreatsSnapshotLoaded { get; init; }
    public IReadOnlyList<HealthFactor> Factors { get; init; } = Array.Empty<HealthFactor>();
    public IReadOnlyList<SmartRecommendation> Recommendations { get; init; } = Array.Empty<SmartRecommendation>();
    public IReadOnlyList<UnresolvedThreat> UnresolvedThreats { get; init; } = Array.Empty<UnresolvedThreat>();
    public long UnresolvedThreatsTotal { get; init; }
}

public sealed record SignatureInfo
{
    public string? Version { get; init; }
    public string? LastUpdatedIso { get; init; }
    public long? AgeDays { get; init; }
    public bool? OutOfDate { get; init; }
}

public enum SignatureUpdatePhase
{
    Idle,
    RequestingApproval,
    Updating,
    Verifying,
}

public sealed record SignatureUpdateStatus
{
    public SignatureUpdatePhase Phase { get; init; }
    public long? StartedAtUnixMs { get; init; }
    public long? FinishedAtUnixMs { get; init; }
    public SignatureInfo? Before { get; init; }
    public SignatureInfo? After { get; init; }
    public bool? Verified { get; init; }
    public string Message { get; init; } = string.Empty;
    public string? LastError { get; init; }
}
