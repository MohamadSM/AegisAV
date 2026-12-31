using AegisAV.Contracts.Models;

namespace AegisAV.Contracts.Responses;

public sealed record ShutdownResult
{
    public bool ShuttingDown { get; init; }
}

public sealed record ScanAcceptedResult
{
    public bool Accepted { get; init; }
}

public sealed record ScanHistoryResult
{
    public IReadOnlyList<ScanRecord> Items { get; init; } = Array.Empty<ScanRecord>();
    public bool HasMore { get; init; }
}
