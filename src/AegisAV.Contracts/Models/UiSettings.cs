namespace AegisAV.Contracts.Models;

public sealed record UiSettings
{
    public required AppTheme Theme { get; init; }
}
