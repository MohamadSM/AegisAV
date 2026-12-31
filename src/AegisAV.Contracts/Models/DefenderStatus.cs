namespace AegisAV.Contracts.Models;

public sealed record DefenderStatus
{
    public required bool AmServiceEnabled { get; init; }
    public required bool AntivirusEnabled { get; init; }
    public required bool RealTimeProtectionEnabled { get; init; }
    public bool? IsTamperProtected { get; init; }
    public string? TamperProtectionSource { get; init; }
    public required bool BehaviorMonitorEnabled { get; init; }
    public required bool IoavProtectionEnabled { get; init; }
    public required bool NisEnabled { get; init; }
    public bool? AntispywareEnabled { get; init; }
    public bool? OnAccessProtectionEnabled { get; init; }
    public string? RunningMode { get; init; }
    public required string AntivirusSignatureVersion { get; init; }
    public string? AntivirusSignatureLastUpdated { get; init; }
    public required long AntivirusSignatureAge { get; init; }
    public required string AmEngineVersion { get; init; }
    public required string AmProductVersion { get; init; }
    public required string AmServiceVersion { get; init; }
    public required bool DefenderSignaturesOutOfDate { get; init; }
    public required bool FullScanRequired { get; init; }
    public required bool RebootRequired { get; init; }
    public long? QuickScanAge { get; init; }
    public long? FullScanAge { get; init; }
    public string? QuickScanStartTime { get; init; }
    public string? QuickScanEndTime { get; init; }
    public string? FullScanStartTime { get; init; }
    public string? FullScanEndTime { get; init; }
    public bool? QuickScanOverdue { get; init; }
    public bool? FullScanOverdue { get; init; }
    public required long CapturedAtUnixMs { get; init; }
}
