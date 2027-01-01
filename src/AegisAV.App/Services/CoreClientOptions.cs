namespace AegisAV.App.Services;

public sealed class CoreClientOptions
{
    public required string CoreExecutablePath { get; init; }
    public TimeSpan HealthInterval { get; init; } = TimeSpan.FromSeconds(5);
    public TimeSpan HealthRequestTimeout { get; init; } = TimeSpan.FromSeconds(3);
    public TimeSpan DefaultRequestTimeout { get; init; } = TimeSpan.FromSeconds(10);
    public TimeSpan DefenderStatusTimeout { get; init; } = TimeSpan.FromSeconds(25);
    public TimeSpan ScanStatusTimeout { get; init; } = TimeSpan.FromSeconds(15);
    public TimeSpan ScanControlTimeout { get; init; } = TimeSpan.FromSeconds(25);
    public TimeSpan ScanHistoryTimeout { get; init; } = TimeSpan.FromSeconds(10);
    public TimeSpan ThreatsRequestTimeout { get; init; } = TimeSpan.FromSeconds(10);
    public TimeSpan RecoveryTimeout { get; init; } = TimeSpan.FromSeconds(35);
    public TimeSpan ReportTimeout { get; init; } = TimeSpan.FromSeconds(35);
    public TimeSpan ShutdownTimeout { get; init; } = TimeSpan.FromSeconds(2);
    public int MaxRestartAttempts { get; init; } = 3;
}
