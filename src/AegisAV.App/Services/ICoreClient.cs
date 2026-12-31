using AegisAV.Contracts.Models;
using AegisAV.Contracts.Responses;

namespace AegisAV.App.Services;

public sealed class ScanStatusChangedEventArgs : EventArgs
{
    public required ScanStatus Status { get; init; }
}

public enum CoreConnectionState
{
    Disconnected,
    Starting,
    Connected,
    Restarting,
}

public sealed class CoreConnectionStateChangedEventArgs : EventArgs
{
    public required CoreConnectionState State { get; init; }
    public string? Message { get; init; }
}

public sealed class IpcException : Exception
{
    public IpcException(string code, string message, bool retryable = false) : base(message)
    {
        Code = code;
        Retryable = retryable;
    }

    public string Code { get; }
    public bool Retryable { get; }
}

public interface ICoreClient : IAsyncDisposable
{
    CoreConnectionState State { get; }
    string? LastError { get; }
    string? CoreVersion { get; }
    int? CorePid { get; }
    event EventHandler<CoreConnectionStateChangedEventArgs>? StateChanged;
    event EventHandler<ScanStatusChangedEventArgs>? ScanStatusChanged;

    Task StartAsync(CancellationToken cancellationToken = default);
    Task<CoreHealth> GetHealthAsync(CancellationToken cancellationToken = default);
    Task<DefenderOverview> GetDefenderOverviewAsync(bool forceRefresh = false, CancellationToken cancellationToken = default);
    Task<UiSettings> GetSettingsAsync(CancellationToken cancellationToken = default);
    Task SetThemeAsync(AppTheme theme, CancellationToken cancellationToken = default);
    Task<ScanStatus> GetScanStatusAsync(CancellationToken cancellationToken = default);
    Task<ScanAcceptedResult> StartScanAsync(ScanType scanType, CancellationToken cancellationToken = default);
    Task<ScanAcceptedResult> CancelScanAsync(CancellationToken cancellationToken = default);
    Task<ScanHistoryResult> GetScanHistoryAsync(int? limit = null, long? beforeId = null, CancellationToken cancellationToken = default);
    Task ReconnectAsync(CancellationToken cancellationToken = default);
    Task StopAsync();
}
