using AegisAV.Contracts.Ipc;
using AegisAV.Contracts.Models;
using Microsoft.UI.Dispatching;

namespace AegisAV.App.Services;

/// <summary>Shared, connection-aware cache of the Defender overview for all pages.</summary>
public sealed class DefenderStore : IDisposable
{
    private readonly ICoreClient _coreClient;
    private readonly DispatcherQueue _dispatcher;
    private bool _disposed;
    private bool _refreshRequested;

    public DefenderStore(ICoreClient coreClient, DispatcherQueue dispatcher)
    {
        _coreClient = coreClient;
        _dispatcher = dispatcher;
        ConnectionState = coreClient.State;
        ConnectionMessage = coreClient.LastError;
        _coreClient.StateChanged += OnCoreStateChanged;
    }

    public DefenderOverview? Overview { get; private set; }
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

    public async Task RefreshAsync(bool forceRefresh)
    {
        if (IsLoading)
        {
            _refreshRequested = true;
            return;
        }

        if (_coreClient.State != CoreConnectionState.Connected)
        {
            Overview = null;
            ErrorMessage = _coreClient.LastError ?? "Core is not connected.";
            Notify();
            return;
        }

        IsLoading = true;
        ErrorMessage = null;
        Notify();

        try
        {
            var overview = await _coreClient.GetDefenderOverviewAsync(forceRefresh);
            if (_coreClient.State == CoreConnectionState.Connected)
            {
                Overview = overview;
                ErrorMessage = null;
            }
        }
        catch (IpcException ex)
        {
            Overview = null;
            ErrorMessage = DescribeError(ex);
        }
        catch (Exception ex)
        {
            Overview = null;
            ErrorMessage = "Unexpected error while reading Defender status: " + ex.Message;
        }
        finally
        {
            IsLoading = false;
            Notify();
            if (_refreshRequested && _coreClient.State == CoreConnectionState.Connected)
            {
                _refreshRequested = false;
                _ = RefreshAsync(forceRefresh: false);
            }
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
        _coreClient.StateChanged -= OnCoreStateChanged;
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
            Overview = null;
            ErrorMessage = null;
            _ = RefreshAsync(forceRefresh: false);
            return;
        }

        Overview = null;
        ErrorMessage = state == CoreConnectionState.Disconnected
            ? (string.IsNullOrWhiteSpace(ConnectionMessage) ? null : ConnectionMessage)
            : null;
        Notify();
    }

    private void Notify() => Changed?.Invoke(this, EventArgs.Empty);

    private static string DescribeError(IpcException ex) => ex.Code switch
    {
        IpcErrorCodes.Timeout => "The Defender status query timed out. " + ex.Message,
        IpcErrorCodes.DefenderUnavailable => "Windows Defender is unavailable: " + ex.Message,
        IpcErrorCodes.Busy => "Another Defender operation is already running. Try again in a moment.",
        IpcErrorCodes.CoreDisconnected => "The Core process is not connected: " + ex.Message,
        _ => ex.Message,
    };
}
