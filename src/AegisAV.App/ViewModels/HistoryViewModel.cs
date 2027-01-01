using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Runtime.CompilerServices;
using AegisAV.App.Services;
using AegisAV.Contracts.Ipc;
using AegisAV.Contracts.Models;
using CommunityToolkit.Mvvm.Input;
using Microsoft.UI.Dispatching;

namespace AegisAV.App.ViewModels;

public sealed class NotificationRow
{
    public string KindText { get; init; } = string.Empty;
    public string SeverityText { get; init; } = string.Empty;
    public string Title { get; init; } = string.Empty;
    public string Detail { get; init; } = string.Empty;
    public string TimeText { get; init; } = string.Empty;
    public string VerificationText { get; init; } = string.Empty;
    public bool HasVerification => !string.IsNullOrEmpty(VerificationText);
}

public sealed class HistoryNoteRow
{
    public string Text { get; init; } = string.Empty;
}

public sealed class HistoryViewModel : INotifyPropertyChanged, IDisposable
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
    private long _offset;
    private long _total;
    private bool _hasMore;
    private string _countText = string.Empty;
    private bool _emptyVisible;

    public HistoryViewModel(ICoreClient client, DispatcherQueue dispatcher)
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

    public ObservableCollection<NotificationRow> Items { get; } = new();
    public ObservableCollection<HistoryNoteRow> Notes { get; } = new();
    public IAsyncRelayCommand RefreshCommand { get; }
    public IAsyncRelayCommand LoadMoreCommand { get; }
    public IAsyncRelayCommand ReconnectCommand { get; }
    public event PropertyChangedEventHandler? PropertyChanged;

    public bool IsDisconnected => _connectionState == CoreConnectionState.Disconnected;
    public bool IsWaitingForCore => _connectionState is CoreConnectionState.Starting or CoreConnectionState.Restarting;
    public bool HasError => !string.IsNullOrEmpty(_errorMessage);
    public string ErrorMessage => _errorMessage;
    public bool IsLoading => _isLoading;
    public bool CanRefresh => _connectionState == CoreConnectionState.Connected && !_isLoading && !_isLoadingMore;
    public bool HasMore => _hasMore && !_isLoading && !_isLoadingMore && Items.Count > 0;
    public string LoadMoreText => _isLoadingMore ? "Loading…" : "Load more";
    public string CountText { get => _countText; private set => SetProperty(ref _countText, value); }
    public bool EmptyVisible { get => _emptyVisible; private set => SetProperty(ref _emptyVisible, value); }
    public bool NotesVisible => Notes.Count > 0;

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
            if (reset) Items.Clear();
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
            var feed = await _client.GetNotificationFeedAsync(PageSize, offset);
            if (reset)
            {
                Items.Clear();
                _offset = 0;
                Notes.Clear();
                foreach (var note in feed.Notes)
                {
                    Notes.Add(new HistoryNoteRow { Text = note });
                }
                OnPropertyChanged(nameof(NotesVisible));
            }
            foreach (var item in feed.Items)
            {
                Items.Add(new NotificationRow
                {
                    KindText = item.Kind switch
                    {
                        "detection" => "Detection",
                        "scan" => "Scan",
                        "action" => "Action",
                        _ => item.Kind,
                    },
                    SeverityText = item.Severity switch
                    {
                        "critical" => "Critical",
                        "warning" => "Warning",
                        _ => "Info",
                    },
                    Title = item.Title,
                    Detail = item.Detail,
                    TimeText = item.TimestampUnixMs > 0 ? DefenderFormat.FormatUnixMs(item.TimestampUnixMs) : "Time unknown",
                    VerificationText = item.VerificationDetail ?? string.Empty,
                });
            }
            _offset = offset + feed.Items.Count;
            _total = feed.Total;
            _hasMore = feed.HasMore;
            _errorMessage = string.Empty;
        }
        catch (IpcException ex)
        {
            _errorMessage = DescribeError(ex);
        }
        catch (Exception ex)
        {
            _errorMessage = "Could not load the history feed: " + ex.Message;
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
        try { await _client.ReconnectAsync(); }
        catch (Exception ex) { _errorMessage = "Could not reconnect to Core: " + ex.Message; RefreshDerived(); }
    }

    private void OnStateChanged(object? sender, CoreConnectionStateChangedEventArgs e)
    {
        if (!_dispatcher.HasThreadAccess) { _dispatcher.TryEnqueue(() => HandleStateChanged(e.State, e.Message)); return; }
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
        Items.Clear();
        Notes.Clear();
        _total = 0;
        _offset = 0;
        _hasMore = false;
        _errorMessage = state == CoreConnectionState.Disconnected && !string.IsNullOrWhiteSpace(_connectionMessage) ? _connectionMessage! : string.Empty;
        OnPropertyChanged(nameof(NotesVisible));
        RefreshDerived();
    }

    private void RefreshDerived()
    {
        var connected = _connectionState == CoreConnectionState.Connected;
        CountText = connected && (Items.Count > 0 || _total > 0) ? $"Showing {Items.Count} of {_total} item(s)" : string.Empty;
        EmptyVisible = connected && !_isLoading && Items.Count == 0 && !HasError;
        foreach (var name in new[]
        {
            nameof(IsDisconnected), nameof(IsWaitingForCore), nameof(HasError), nameof(ErrorMessage),
            nameof(IsLoading), nameof(CanRefresh), nameof(HasMore), nameof(LoadMoreText),
            nameof(CountText), nameof(EmptyVisible), nameof(NotesVisible),
        }) OnPropertyChanged(name);
        RefreshCommand.NotifyCanExecuteChanged();
        LoadMoreCommand.NotifyCanExecuteChanged();
        ReconnectCommand.NotifyCanExecuteChanged();
    }

    private static string DescribeError(IpcException ex) => ex.Code switch
    {
        IpcErrorCodes.Timeout => "The history request timed out. " + ex.Message,
        IpcErrorCodes.StorageUnavailable => "History storage is unavailable: " + ex.Message,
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
