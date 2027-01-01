namespace AegisAV.Contracts.Models;

public enum ActionStatus
{
    Pending,
    Succeeded,
    Failed,
    Declined,
}

public sealed record ActionRecord
{
    public long Id { get; init; }
    public string ActionType { get; init; } = string.Empty;
    public string? Target { get; init; }
    public ActionStatus Status { get; init; }
    public long RequestedAtUnixMs { get; init; }
    public long? CompletedAtUnixMs { get; init; }
    public string? Outcome { get; init; }
    public string? ErrorCode { get; init; }
    public bool Reversible { get; init; }
    public string? UndoInfo { get; init; }
}

public sealed record ActionPage
{
    public IReadOnlyList<ActionRecord> Items { get; init; } = Array.Empty<ActionRecord>();
    public long Total { get; init; }
    public long Offset { get; init; }
    public long Limit { get; init; }
    public bool HasMore { get; init; }
}
