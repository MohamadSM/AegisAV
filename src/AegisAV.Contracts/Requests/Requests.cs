using AegisAV.Contracts.Models;

namespace AegisAV.Contracts.Requests;

public sealed record EmptyRequest;

public sealed record SetThemeRequest
{
    public required AppTheme Theme { get; init; }
}

public sealed record DefenderOverviewRequest
{
    public bool ForceRefresh { get; init; }
}

public sealed record ScanStartRequest
{
    public required ScanType ScanType { get; init; }
    public bool Consent { get; init; }
}

public sealed record ScanCancelRequest
{
    public bool Consent { get; init; }
}

public sealed record ScanHistoryRequest
{
    public int? Limit { get; init; }
    public long? BeforeId { get; init; }
}

public sealed record ThreatListRequest
{
    public int? Limit { get; init; }
    public long? Offset { get; init; }
    public bool? OnlyActive { get; init; }
}

public sealed record ThreatDetectionsRequest
{
    public int? Limit { get; init; }
    public long? Offset { get; init; }
    public long? ThreatId { get; init; }
}

public sealed record ActionListRequest
{
    public int? Limit { get; init; }
    public long? Offset { get; init; }
    public string? Type { get; init; }
}

public sealed record StartupMutationRequest
{
    public required string Id { get; init; }
    public bool Consent { get; init; }
}

public sealed record NotificationFeedRequest
{
    public int? Limit { get; init; }
    public long? Offset { get; init; }
}

public sealed record ReportGenerateRequest
{
    public required string Format { get; init; }
}
