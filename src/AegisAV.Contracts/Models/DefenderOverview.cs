namespace AegisAV.Contracts.Models;

public sealed record DefenderOverview
{
    public required DefenderStatus Status { get; init; }
    public DefenderPreferences? Preferences { get; init; }
    public bool FromCache { get; init; }
}
