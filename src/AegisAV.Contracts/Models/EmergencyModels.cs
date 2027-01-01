namespace AegisAV.Contracts.Models;

public enum IncidentLevel
{
    Normal,
    Watch,
    Elevated,
    Critical,
}

public sealed record IncidentSignal
{
    public string Id { get; init; } = string.Empty;
    public string Title { get; init; } = string.Empty;
    public string Status { get; init; } = string.Empty;
    public string Detail { get; init; } = string.Empty;
}

public sealed record CleanupStep
{
    public long Order { get; init; }
    public string Title { get; init; } = string.Empty;
    public string Detail { get; init; } = string.Empty;
    public string ActionKind { get; init; } = string.Empty;
}

public sealed record EmergencyStatus
{
    public long GeneratedAtUnixMs { get; init; }
    public IncidentLevel Level { get; init; }
    public string Title { get; init; } = string.Empty;
    public string Summary { get; init; } = string.Empty;
    public bool OverviewAvailable { get; init; }
    public string? OverviewError { get; init; }
    public bool ThreatsSnapshotLoaded { get; init; }
    public long ActiveThreats { get; init; }
    public long ExecutedThreats { get; init; }
    public long FailedDetections { get; init; }
    public long ThreatsTotal { get; init; }
    public long DetectionsTotal { get; init; }
    public IReadOnlyList<IncidentSignal> Signals { get; init; } = Array.Empty<IncidentSignal>();
    public IReadOnlyList<UnresolvedThreat> UnresolvedThreats { get; init; } = Array.Empty<UnresolvedThreat>();
    public long UnresolvedThreatsTotal { get; init; }
    public IReadOnlyList<CleanupStep> Steps { get; init; } = Array.Empty<CleanupStep>();
    public bool HighVolume { get; init; }
    public string? HighVolumeNote { get; init; }
}
