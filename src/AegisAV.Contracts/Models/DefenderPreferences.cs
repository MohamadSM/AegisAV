namespace AegisAV.Contracts.Models;

/// <summary>Raw, read-only preference values reported by Get-MpPreference.</summary>
public sealed record DefenderPreferences
{
    public long? MapsReporting { get; init; }
    public long? SubmitSamplesConsent { get; init; }
    public long? CloudBlockLevel { get; init; }
    public long? PuaProtection { get; init; }
    public long? EnableNetworkProtection { get; init; }
}
