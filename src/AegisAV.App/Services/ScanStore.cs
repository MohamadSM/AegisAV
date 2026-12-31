using AegisAV.Contracts.Ipc;
using AegisAV.Contracts.Models;
using Microsoft.UI.Dispatching;

namespace AegisAV.App.Services;

/// <summary>Shared, connection-aware scan status for the Scan page and header actions.</summary>
public sealed class ScanStore : IDisposable
{
    private static readonly TimeSpan PollInterval = TimeSpan.FromSeconds(2);

    private readonly ICoreClient _coreClient;
    private readonly DefenderStore _defenderStore;
    private readonly DispatcherQueue _dispatcher;
    private readonly DispatcherQueueTimer _pollTimer;
    private bool _disposed;
    private bool _refreshInFlight;
    private bool _refreshRequested;
    private ScanStatus? _status;

    public ScanStore(ICoreClient coreClient, DefenderStore defenderStore, DispatcherQueue dispatcher)
    {
        _coreClient = coreClient;
        _defenderStore = defenderStore;
        _dispatcher = dispatcher;
        ConnectionState = coreClient.State;
        ConnectionMessage = coreClient.LastError;
        _coreClient.StateChanged += OnCoreStateChanged;
        _coreClient.ScanStatusChanged += OnScanStatusEvent;
        _pollTimer = _dispatcher.CreateTimer();
        _pollTimer.Interval = PollInterval;
        _pollTimer.IsRepeating = true;
        _pollTimer.Tick += OnPollTimerTick;
    }

    public ScanStatus? Status => _status;
    public string? ErrorMessage { get; private set; }
    public bool HasError => !string.IsNullOrEmpty(ErrorMessage);
    public bool IsLoading { get; private set; }
    public CoreConnectionState ConnectionState { get; private set; }
    public string? ConnectionMessage { get; private set; }
    public event EventHandler? Changed;

    public string CoreDetailsText
    {
        get
        {
            if (ConnectionState != CoreConnectionState.Connected)
            {
                return "Core: —";
            }
            var version = _coreClient.CoreVersion;
            var pid = _coreClient.CorePid;
            if (string.IsNullOrWhiteSpace(version) || pid is null)
            {
                return "Core: connected";
            }
            return $"Core: v{version} · protocol {IpcProtocol.Version} · PID {pid}";
        }
    }

    public async Task RefreshStatusAsync(bool silent = false)
    {
        if (_disposed) return;
        if (_refreshInFlight)
        {
            if (!silent) _refreshRequested = true;
            return;
        }

        if (_coreClient.State != CoreConnectionState.Connected)
        {
            _status = null;
            ErrorMessage = _coreClient.LastError ?? "Core is not connected.";
            UpdatePolling();
            Notify();
            return;
        }

        _refreshInFlight = true;
        if (!silent)
        {
            IsLoading = true;
            Notify();
        }

        try
        {
            var status = await _coreClient.GetScanStatusAsync();
            if (_coreClient.State == CoreConnectionState.Connected)
            {
                ApplyStatus(status);
                ErrorMessage = null;
            }
        }
        catch (IpcException ex)
        {
            if (!silent)
            {
                _status = null;
            }
            ErrorMessage = DescribeError(ex);
        }
        catch (Exception ex)
        {
            if (!silent)
            {
                _status = null;
            }
            ErrorMessage = "Unexpected error while reading scan status: " + ex.Message;
        }
        finally
        {
            _refreshInFlight = false;
            IsLoading = false;
            UpdatePolling();
            Notify();
            if (_refreshRequested && _coreClient.State == CoreConnectionState.Connected && !_disposed)
            {
                _refreshRequested = false;
                _ = RefreshStatusAsync();
            }
        }
    }

    /// <summary>Sends an explicit-consent start request. Returns null on acceptance, otherwise an error message.</summary>
    public async Task<string?> StartAsync(ScanType scanType)
    {
        if (_coreClient.State != CoreConnectionState.Connected)
        {
            return "Core is not connected.";
        }
        try
        {
            await _coreClient.StartScanAsync(scanType);
            _ = RefreshStatusAsync(silent: true);
            return null;
        }
        catch (IpcException ex)
        {
            return DescribeControlError(ex);
        }
        catch (Exception ex)
        {
            return "Unexpected error while starting the scan: " + ex.Message;
        }
    }

    /// <summary>Sends an explicit-consent cancel request. Returns null on acceptance, otherwise an error message.</summary>
    public async Task<string?> CancelAsync()
    {
        if (_coreClient.State != CoreConnectionState.Connected)
        {
            return "Core is not connected.";
        }
        try
        {
            await _coreClient.CancelScanAsync();
            _ = RefreshStatusAsync(silent: true);
            return null;
        }
        catch (IpcException ex)
        {
            return DescribeControlError(ex);
        }
        catch (Exception ex)
        {
            return "Unexpected error while requesting cancellation: " + ex.Message;
        }
    }

    public async Task ReconnectAsync()
    {
        try
        {
            await _coreClient.ReconnectAsync();
        }
        catch (Exception ex)
        {
            ErrorMessage = "Could not reconnect to Core: " + ex.Message;
            Notify();
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _pollTimer.Stop();
        _pollTimer.Tick -= OnPollTimerTick;
        _coreClient.StateChanged -= OnCoreStateChanged;
        _coreClient.ScanStatusChanged -= OnScanStatusEvent;
    }

    private void ApplyStatus(ScanStatus status)
    {
        var wasActive = _status?.Active is not null;
        _status = status;
        if (wasActive && status.Active is null && _coreClient.State == CoreConnectionState.Connected)
        {
            // A scan reached a terminal state in Core: refresh the shared Defender overview.
            _ = _defenderStore.RefreshAsync(forceRefresh: false);
        }
        UpdatePolling();
    }

    private void UpdatePolling()
    {
        var shouldPoll = !_disposed
            && ConnectionState == CoreConnectionState.Connected
            && _status is { } status
            && (status.Active is not null || status.PendingAction is not null);
        if (shouldPoll && !_pollTimer.IsRunning)
        {
            _pollTimer.Start();
        }
        else if (!shouldPoll && _pollTimer.IsRunning)
        {
            _pollTimer.Stop();
        }
    }

    private void OnPollTimerTick(DispatcherQueueTimer sender, object args)
    {
        if (_disposed) return;
        if (ConnectionState == CoreConnectionState.Connected && _status is { } status &&
            (status.Active is not null || status.PendingAction is not null))
        {
            _ = RefreshStatusAsync(silent: true);
        }
        else
        {
            UpdatePolling();
        }
    }

    private void OnCoreStateChanged(object? sender, CoreConnectionStateChangedEventArgs e)
    {
        if (!_dispatcher.HasThreadAccess)
        {
            _dispatcher.TryEnqueue(() => HandleConnectionState(e.State, e.Message));
            return;
        }
        HandleConnectionState(e.State, e.Message);
    }

    private void HandleConnectionState(CoreConnectionState state, string? message)
    {
        if (_disposed) return;
        ConnectionState = state;
        ConnectionMessage = message ?? _coreClient.LastError;

        if (state == CoreConnectionState.Connected)
        {
            _status = null;
            ErrorMessage = null;
            UpdatePolling();
            Notify();
            _ = RefreshStatusAsync();
            return;
        }

        _status = null;
        ErrorMessage = state == CoreConnectionState.Disconnected
            ? (string.IsNullOrWhiteSpace(ConnectionMessage) ? null : ConnectionMessage)
            : null;
        UpdatePolling();
        Notify();
    }

    private void OnScanStatusEvent(object? sender, ScanStatusChangedEventArgs e)
    {
        if (!_dispatcher.HasThreadAccess)
        {
            _dispatcher.TryEnqueue(() => HandleScanStatusEvent(e.Status));
            return;
        }
        HandleScanStatusEvent(e.Status);
    }

    private void HandleScanStatusEvent(ScanStatus status)
    {
        if (_disposed) return;
        if (ConnectionState != CoreConnectionState.Connected) return;
        ApplyStatus(status);
        ErrorMessage = null;
        Notify();
    }

    private void Notify() => Changed?.Invoke(this, EventArgs.Empty);

    private static string DescribeError(IpcException ex) => ex.Code switch
    {
        IpcErrorCodes.Timeout => "The scan status request timed out. " + ex.Message,
        IpcErrorCodes.MonitoringUnavailable => "Event-log monitoring is unavailable: " + ex.Message,
        IpcErrorCodes.CoreDisconnected => "The Core process is not connected: " + ex.Message,
        _ => ex.Message,
    };

    private static string DescribeControlError(IpcException ex) => ex.Code switch
    {
        IpcErrorCodes.Timeout => "Core did not respond in time. " + ex.Message,
        IpcErrorCodes.CoreDisconnected => "The Core process is not connected: " + ex.Message,
        _ => ex.Message,
    };
}
