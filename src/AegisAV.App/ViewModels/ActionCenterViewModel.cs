using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Runtime.CompilerServices;
using AegisAV.App.Services;
using AegisAV.Contracts.Ipc;
using AegisAV.Contracts.Models;
using CommunityToolkit.Mvvm.Input;
using Microsoft.UI.Dispatching;

namespace AegisAV.App.ViewModels;

public sealed class ActionRow
{
    public string Title { get; init; } = string.Empty;
    public string StatusText { get; init; } = string.Empty;
    public string TimeText { get; init; } = string.Empty;
    public string OutcomeText { get; init; } = string.Empty;
    public bool HasOutcome => !string.IsNullOrEmpty(OutcomeText);
    public string DetailText { get; init; } = string.Empty;
    public string ErrorText { get; init; } = string.Empty;
    public bool HasError => !string.IsNullOrEmpty(ErrorText);
}

public sealed class ActionCenterViewModel : INotifyPropertyChanged, IDisposable
{
    private const int PageSize = 50;

    private readonly ICoreClient _client;
    private readonly DispatcherQueue _dispatcher;
    private bool _disposed;

    private CoreConnectionState _connectionState;
    private string? _connectionMessage;
    private string _errorMessage = string.Empty;
    private bool _isLoading;
    private bool _isLoadingMore;
    private long _total;
    private long _offset;
    private bool _hasMore;
    private string _countText = string.Empty;
    private bool _emptyVisible;

    public ActionCenterViewModel(ICoreClient client, DispatcherQueue dispatcher)
    {
        _client = client;
        _dispatcher = dispatcher;
        _connectionState = client.State;
        _connectionMessage = client.LastError;

        RefreshCommand = new AsyncRelayCommand(RefreshAsync, () => CanRefresh);
        LoadMoreCommand = new AsyncRelayCommand(LoadMoreAsync, () => HasMore);
        ReconnectCommand = new AsyncRelayCommand(ReconnectAsync);
        _client.StateChanged += OnStateChanged;
        RefreshDerived();
    }

    public ObservableCollection<ActionRow> Actions { get; } = new();
    public IAsyncRelayCommand RefreshCommand { get; }
    public IAsyncRelayCommand LoadMoreCommand { get; }
    public IAsyncRelayCommand ReconnectCommand { get; }
    public event PropertyChangedEventHandler? PropertyChanged;

    public bool IsDisconnected => _connectionState == CoreConnectionState.Disconnected;
    public bool IsWaitingForCore => _connectionState is CoreConnectionState.Starting or CoreConnectionState.Restarting;
    public bool HasError => !string.IsNullOrEmpty(_errorMessage);
    public string ErrorMessage => _errorMessage;
    public bool CanRefresh => _connectionState == CoreConnectionState.Connected && !_isLoading;
    public bool HasMore => _hasMore && !_isLoading && !_isLoadingMore && Actions.Count > 0;
    public string LoadMoreText => _isLoadingMore ? "Loading…" : "Load more actions";
    public string CountText { get => _countText; private set => SetProperty(ref _countText, value); }
    public bool EmptyVisible { get => _emptyVisible; private set => SetProperty(ref _emptyVisible, value); }
    public bool LoadingVisible => _isLoading && Actions.Count == 0 && _connectionState == CoreConnectionState.Connected;

    public async Task OnPageLoadedAsync()
    {
        if (_connectionState != CoreConnectionState.Connected) return;
        await LoadAsync(reset: true);
    }

    private async Task RefreshAsync() => await LoadAsync(reset: true);

    private async Task LoadMoreAsync() => await LoadAsync(reset: false);

    private async Task LoadAsync(bool reset)
    {
        if (_connectionState != CoreConnectionState.Connected)
        {
            if (reset) Actions.Clear();
            RefreshDerived();
            return;
        }
        if (reset)
        {
            if (_isLoading) return;
            _isLoading = true;
        }
        else
        {
            if (_isLoading || _isLoadingMore || !_hasMore) return;
            _isLoadingMore = true;
        }
        if (reset) _errorMessage = string.Empty;
        RefreshDerived();
        try
        {
            var offset = reset ? 0 : _offset;
            var page = await _client.GetActionsAsync(PageSize, offset, null);
            if (reset)
            {
                Actions.Clear();
                _offset = 0;
            }
            foreach (var record in page.Items)
            {
                Actions.Add(ToRow(record));
            }
            _offset = offset + page.Items.Count;
            _total = page.Total;
            _hasMore = page.HasMore;
            _errorMessage = string.Empty;
        }
        catch (IpcException ex)
        {
            _errorMessage = DescribeError(ex);
        }
        catch (Exception ex)
        {
            _errorMessage = "Could not load action history: " + ex.Message;
        }
        finally
        {
            _isLoading = false;
            _isLoadingMore = false;
            RefreshDerived();
        }
    }

    private async Task ReconnectAsync()
    {
        try
        {
            await _client.ReconnectAsync();
        }
        catch (Exception ex)
        {
            _errorMessage = "Could not reconnect to Core: " + ex.Message;
            RefreshDerived();
        }
    }

    private void OnStateChanged(object? sender, CoreConnectionStateChangedEventArgs e)
    {
        if (!_dispatcher.HasThreadAccess)
        {
            _dispatcher.TryEnqueue(() => HandleStateChanged(e.State, e.Message));
            return;
        }
        HandleStateChanged(e.State, e.Message);
    }

    private void HandleStateChanged(CoreConnectionState state, string? message)
    {
        if (_disposed) return;
        _connectionState = state;
        _connectionMessage = message ?? _client.LastError;
        if (state == CoreConnectionState.Connected)
        {
            _errorMessage = string.Empty;
            RefreshDerived();
            _ = LoadAsync(reset: true);
            return;
        }
        Actions.Clear();
        _total = 0;
        _offset = 0;
        _hasMore = false;
        _errorMessage = state == CoreConnectionState.Disconnected && !string.IsNullOrWhiteSpace(_connectionMessage)
            ? _connectionMessage!
            : string.Empty;
        RefreshDerived();
    }

    private void RefreshDerived()
    {
        var connected = _connectionState == CoreConnectionState.Connected;
        CountText = connected && Actions.Count > 0
            ? $"Showing {Actions.Count} of {_total} recorded action(s)"
            : string.Empty;
        EmptyVisible = connected && !_isLoading && Actions.Count == 0 && !HasError;
        foreach (var name in new[]
        {
            nameof(IsDisconnected), nameof(IsWaitingForCore), nameof(HasError), nameof(ErrorMessage),
            nameof(CanRefresh), nameof(HasMore), nameof(LoadMoreText), nameof(CountText), nameof(EmptyVisible),
            nameof(LoadingVisible),
        })
        {
            OnPropertyChanged(name);
        }
        RefreshCommand.NotifyCanExecuteChanged();
        LoadMoreCommand.NotifyCanExecuteChanged();
        ReconnectCommand.NotifyCanExecuteChanged();
    }

    private static ActionRow ToRow(ActionRecord record)
    {
        var label = record.ActionType switch
        {
            "scan.start" => "Scan start",
            "scan.cancel" => "Scan cancel",
            "update.signatures" => "Signature update",
            "startup.disable" => "Startup item disabled",
            "startup.restore" => "Startup item restored",
            "app.repair" => "Application repair",
            _ => record.ActionType,
        };
        var title = string.IsNullOrWhiteSpace(record.Target) ? label : $"{label} · {record.Target}";
        var requested = "Requested: " + DefenderFormat.FormatUnixMs(record.RequestedAtUnixMs);
        var completed = record.CompletedAtUnixMs is long ms
            ? " · Completed: " + DefenderFormat.FormatUnixMs(ms)
            : " · Not completed";
        var detail = $"Action #{record.Id} · Reversible: {(record.Reversible ? "Yes" : "No")}";
        if (!string.IsNullOrWhiteSpace(record.ErrorCode))
        {
            detail += " · Error code: " + record.ErrorCode;
        }
        return new ActionRow
        {
            Title = title,
            StatusText = record.Status switch
            {
                ActionStatus.Pending => "Pending",
                ActionStatus.Succeeded => "Succeeded",
                ActionStatus.Failed => "Failed",
                ActionStatus.Declined => "Declined",
                _ => "Unknown",
            },
            TimeText = requested + completed,
            OutcomeText = record.Outcome ?? string.Empty,
            DetailText = detail,
            ErrorText = string.Empty,
        };
    }

    private static string DescribeError(IpcException ex) => ex.Code switch
    {
        IpcErrorCodes.Timeout => "The action history request timed out. " + ex.Message,
        IpcErrorCodes.StorageUnavailable => "Action history is unavailable: " + ex.Message,
        IpcErrorCodes.CoreDisconnected => "The Core process is not connected: " + ex.Message,
        _ => ex.Message,
    };

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _client.StateChanged -= OnStateChanged;
    }

    private void OnPropertyChanged([CallerMemberName] string? propertyName = null) =>
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));

    private bool SetProperty<T>(ref T field, T value, [CallerMemberName] string? propertyName = null)
    {
        if (EqualityComparer<T>.Default.Equals(field, value)) return false;
        field = value;
        OnPropertyChanged(propertyName);
        return true;
    }
}
