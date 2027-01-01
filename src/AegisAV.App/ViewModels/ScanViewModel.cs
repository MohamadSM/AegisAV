using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using AegisAV.App.Services;
using AegisAV.Contracts.Ipc;
using AegisAV.Contracts.Models;
using CommunityToolkit.Mvvm.Input;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml.Controls;

namespace AegisAV.App.ViewModels;

public sealed class ScanHistoryRow
{
    public string TypeText { get; init; } = string.Empty;
    public string StatusText { get; init; } = string.Empty;
    public string StartedText { get; init; } = string.Empty;
    public string DurationText { get; init; } = string.Empty;
    public string SourceText { get; init; } = string.Empty;
    public string DetailText { get; init; } = string.Empty;
    public bool HasDetail => !string.IsNullOrEmpty(DetailText);
}

public sealed class ScanViewModel : INotifyPropertyChanged
{
    private const int HistoryPageSize = 20;

    private readonly ScanStore _store;
    private readonly ICoreClient _client;
    private readonly DispatcherQueue _dispatcher;
    private readonly DispatcherQueueTimer _elapsedTimer;
    private readonly DispatcherQueueTimer _statusRefreshTimer;

    private bool _isBusyAction;
    private bool _isRefreshingHistory;
    private bool _isLoadingMore;
    private bool _hasMore;
    private long? _nextBeforeId;
    private CoreConnectionState _lastConnectionState;
    private bool _lastActivePresent;

    private string _stateTitle = "Connecting to Core...";
    private string _stateDetail = "Waiting for the AegisAV Core process.";
    private string _elapsedText = string.Empty;
    private string _activeDetailsText = string.Empty;
    private string _lastScanSummaryText = "Last scan: none recorded yet.";
    private string _cancelButtonText = "Cancel scan";
    private string _controlErrorMessage = string.Empty;
    private string _historyErrorMessage = string.Empty;
    private string _noticeMessage = string.Empty;
    private string _noticeTitle = "Notice";
    private InfoBarSeverity _noticeLevel = InfoBarSeverity.Informational;
    private bool _noticeVisible;
    private bool _activeDetailsVisible;
    private bool _elapsedVisible;
    private bool _showIndeterminate;
    private bool _idleVisible;
    private bool _externalBadgeVisible;
    private bool _historyEmpty;
    private bool _hasMoreHistory;

    public ScanViewModel(ScanStore store, ICoreClient client, DispatcherQueue dispatcher)
    {
        _store = store;
        _client = client;
        _dispatcher = dispatcher;
        _lastConnectionState = store.ConnectionState;
        _lastActivePresent = store.Status?.Active is not null;

        RefreshCommand = new AsyncRelayCommand(RefreshAsync, () => CanRefresh);
        LoadMoreCommand = new AsyncRelayCommand(LoadMoreAsync, () => HasMoreHistory);
        ReconnectCommand = new AsyncRelayCommand(ReconnectAsync);
        OpenWindowsSecurityCommand = new RelayCommand(OpenWindowsSecurity);

        _elapsedTimer = _dispatcher.CreateTimer();
        _elapsedTimer.Interval = TimeSpan.FromSeconds(1);
        _elapsedTimer.IsRepeating = true;
        _elapsedTimer.Tick += (_, _) => UpdateElapsed();

        // Keeps the read-only event-log monitor alive while the Scan page stays open.
        _statusRefreshTimer = _dispatcher.CreateTimer();
        _statusRefreshTimer.Interval = TimeSpan.FromSeconds(30);
        _statusRefreshTimer.IsRepeating = true;
        _statusRefreshTimer.Tick += (_, _) => _ = RefreshStatusSilentlyAsync();

        _store.Changed += OnStoreChanged;
        RefreshDerived();
        if (_store.ConnectionState == CoreConnectionState.Connected)
        {
            _ = LoadHistoryAsync(reset: true);
        }
    }

    public ObservableCollection<ScanHistoryRow> History { get; } = new();
    public IAsyncRelayCommand RefreshCommand { get; }
    public IAsyncRelayCommand LoadMoreCommand { get; }
    public IAsyncRelayCommand ReconnectCommand { get; }
    public IRelayCommand OpenWindowsSecurityCommand { get; }
    public event PropertyChangedEventHandler? PropertyChanged;

    // ----- Connection / status read state -----
    public bool IsLoading => _store.IsLoading;
    public bool HasError => _store.HasError;
    public string ErrorMessage => _store.ErrorMessage ?? string.Empty;
    public bool IsDisconnected => _store.ConnectionState == CoreConnectionState.Disconnected;
    public bool IsWaitingForCore => _store.ConnectionState is CoreConnectionState.Starting or CoreConnectionState.Restarting;
    public bool CanRefresh => _store.ConnectionState == CoreConnectionState.Connected && !IsLoading && !_isRefreshingHistory;
    public string CoreDetailsText => _store.CoreDetailsText;

    // ----- Activity card -----
    public string StateTitle { get => _stateTitle; private set => SetProperty(ref _stateTitle, value); }
    public string StateDetail { get => _stateDetail; private set => SetProperty(ref _stateDetail, value); }
    public string ElapsedText { get => _elapsedText; private set => SetProperty(ref _elapsedText, value); }
    public string ActiveDetailsText { get => _activeDetailsText; private set => SetProperty(ref _activeDetailsText, value); }
    public string LastScanSummaryText { get => _lastScanSummaryText; private set => SetProperty(ref _lastScanSummaryText, value); }
    public string CancelButtonText { get => _cancelButtonText; private set => SetProperty(ref _cancelButtonText, value); }
    public bool ShowIndeterminate { get => _showIndeterminate; private set => SetProperty(ref _showIndeterminate, value); }
    public bool IdleVisible { get => _idleVisible; private set => SetProperty(ref _idleVisible, value); }
    public bool ExternalBadgeVisible { get => _externalBadgeVisible; private set => SetProperty(ref _externalBadgeVisible, value); }
    public bool ActiveDetailsVisible { get => _activeDetailsVisible; private set => SetProperty(ref _activeDetailsVisible, value); }
    public bool ElapsedVisible { get => _elapsedVisible; private set => SetProperty(ref _elapsedVisible, value); }

    // ----- Notices / control errors -----
    public bool NoticeVisible { get => _noticeVisible; private set => SetProperty(ref _noticeVisible, value); }
    public string NoticeMessage { get => _noticeMessage; private set => SetProperty(ref _noticeMessage, value); }
    public string NoticeTitle { get => _noticeTitle; private set => SetProperty(ref _noticeTitle, value); }
    public InfoBarSeverity NoticeLevel { get => _noticeLevel; private set => SetProperty(ref _noticeLevel, value); }

    public string ControlErrorMessage
    {
        get => _controlErrorMessage;
        private set
        {
            if (SetProperty(ref _controlErrorMessage, value)) OnPropertyChanged(nameof(HasControlError));
        }
    }

    public bool HasControlError => !string.IsNullOrEmpty(_controlErrorMessage);

    // ----- Controls -----
    public bool CanStartQuick => !_isBusyAction && _store.ConnectionState == CoreConnectionState.Connected && _store.Status?.CanStartQuick == true;
    public bool CanStartFull => !_isBusyAction && _store.ConnectionState == CoreConnectionState.Connected && _store.Status?.CanStartFull == true;
    public bool CanCancel => !_isBusyAction && _store.ConnectionState == CoreConnectionState.Connected && _store.Status?.CanCancel == true;

    // ----- History -----
    public string HistoryErrorMessage
    {
        get => _historyErrorMessage;
        private set
        {
            if (SetProperty(ref _historyErrorMessage, value)) OnPropertyChanged(nameof(HasHistoryError));
        }
    }

    public bool HasHistoryError => !string.IsNullOrEmpty(_historyErrorMessage);
    public bool HistoryEmpty { get => _historyEmpty; private set => SetProperty(ref _historyEmpty, value); }
    public bool HasMoreHistory { get => _hasMoreHistory; private set => SetProperty(ref _hasMoreHistory, value); }
    public string LoadMoreText => _isLoadingMore ? "Loading…" : "Load more";

    // ----- Page actions (called by ScanPage after confirmation dialogs) -----

    public async Task OnPageLoadedAsync()
    {
        if (!_statusRefreshTimer.IsRunning) _statusRefreshTimer.Start();
        if (_store.ConnectionState != CoreConnectionState.Connected) return;
        await _store.RefreshStatusAsync();
        await LoadHistoryAsync(reset: true);
    }

    public void OnPageUnloaded()
    {
        if (_statusRefreshTimer.IsRunning) _statusRefreshTimer.Stop();
    }

    private async Task RefreshStatusSilentlyAsync()
    {
        if (_store.ConnectionState != CoreConnectionState.Connected) return;
        await _store.RefreshStatusAsync(silent: true);
    }

    public async Task StartQuickAsync() => await StartAsync(ScanType.Quick);

    public async Task StartFullAsync() => await StartAsync(ScanType.Full);

    public async Task CancelAsync()
    {
        if (_isBusyAction) return;
        _isBusyAction = true;
        ControlErrorMessage = string.Empty;
        RefreshDerived();
        try
        {
            var error = await _store.CancelAsync();
            if (error is not null) ControlErrorMessage = error;
        }
        finally
        {
            _isBusyAction = false;
            RefreshDerived();
        }
    }

    private async Task StartAsync(ScanType scanType)
    {
        if (_isBusyAction) return;
        _isBusyAction = true;
        ControlErrorMessage = string.Empty;
        RefreshDerived();
        try
        {
            var error = await _store.StartAsync(scanType);
            if (error is not null) ControlErrorMessage = error;
        }
        finally
        {
            _isBusyAction = false;
            RefreshDerived();
        }
    }

    private async Task RefreshAsync()
    {
        ControlErrorMessage = string.Empty;
        await _store.RefreshStatusAsync();
        await LoadHistoryAsync(reset: true);
    }

    private async Task ReconnectAsync() => await _store.ReconnectAsync();

    private async Task LoadMoreAsync() => await LoadHistoryAsync(reset: false);

    private async Task LoadHistoryAsync(bool reset)
    {
        if (_store.ConnectionState != CoreConnectionState.Connected) return;
        if (reset)
        {
            if (_isRefreshingHistory) return;
            _isRefreshingHistory = true;
            HistoryErrorMessage = string.Empty;
        }
        else
        {
            if (_isRefreshingHistory || _isLoadingMore || !_hasMore || _nextBeforeId is null) return;
            _isLoadingMore = true;
        }
        OnHistoryChanged();

        try
        {
            var page = await _client.GetScanHistoryAsync(HistoryPageSize, reset ? null : _nextBeforeId);
            if (reset)
            {
                History.Clear();
                _nextBeforeId = null;
            }
            foreach (var record in page.Items)
            {
                History.Add(ToRow(record));
                _nextBeforeId = record.Id;
            }
            _hasMore = page.HasMore;
        }
        catch (IpcException ex)
        {
            HistoryErrorMessage = DescribeHistoryError(ex);
        }
        catch (Exception ex)
        {
            HistoryErrorMessage = "Could not load scan history: " + ex.Message;
        }
        finally
        {
            _isRefreshingHistory = false;
            _isLoadingMore = false;
            OnHistoryChanged();
        }
    }

    private void OnStoreChanged(object? sender, EventArgs e)
    {
        if (!_dispatcher.HasThreadAccess)
        {
            _dispatcher.TryEnqueue(HandleStoreChanged);
            return;
        }
        HandleStoreChanged();
    }

    private void HandleStoreChanged()
    {
        var connected = _store.ConnectionState == CoreConnectionState.Connected;
        if (connected && _lastConnectionState != CoreConnectionState.Connected)
        {
            _ = LoadHistoryAsync(reset: true);
        }
        else if (!connected && _lastConnectionState == CoreConnectionState.Connected)
        {
            History.Clear();
            _hasMore = false;
            _nextBeforeId = null;
            HistoryErrorMessage = string.Empty;
            OnHistoryChanged();
        }
        _lastConnectionState = _store.ConnectionState;

        var activeNow = connected && _store.Status?.Active is not null;
        if (_lastActivePresent && !activeNow && connected)
        {
            _ = LoadHistoryAsync(reset: true);
        }
        _lastActivePresent = activeNow;

        RefreshDerived();
    }

    private void RefreshDerived()
    {
        var connected = _store.ConnectionState == CoreConnectionState.Connected;
        var status = connected ? _store.Status : null;
        var active = status?.Active;
        var pending = status?.PendingAction;

        if (!connected)
        {
            if (IsWaitingForCore)
            {
                StateTitle = _store.ConnectionState == CoreConnectionState.Restarting ? "Restarting Core..." : "Starting Core...";
                StateDetail = string.IsNullOrWhiteSpace(_store.ConnectionMessage)
                    ? "Waiting for the AegisAV Core process."
                    : _store.ConnectionMessage!;
            }
            else if (IsDisconnected)
            {
                StateTitle = "Core is not connected";
                StateDetail = "Start or reconnect the Core process to manage scans.";
            }
            else
            {
                StateTitle = "Connecting to Core...";
                StateDetail = "Waiting for the AegisAV Core process.";
            }
        }
        else if (status is null)
        {
            if (IsLoading)
            {
                StateTitle = "Reading scan status...";
                StateDetail = "Checking Defender event-log monitoring and scan state.";
            }
            else if (HasError)
            {
                StateTitle = "Scan status unavailable";
                StateDetail = "AegisAV could not read the current scan state.";
            }
            else
            {
                StateTitle = "Reading scan status...";
                StateDetail = "Waiting for the first scan status update from Core.";
            }
        }
        else if (active is null)
        {
            StateTitle = "No scan is running.";
            StateDetail = status.MonitoringOk
                ? "AegisAV is monitoring the Windows Defender event log (read-only, no elevation required)."
                : "Event-log monitoring is not ready yet; scan control is disabled until it recovers.";
        }
        else
        {
            var typeName = TypeName(active.ScanType);
            switch (active.Phase)
            {
                case ActiveScanPhase.ElevationPending:
                    StateTitle = "Waiting for Windows approval…";
                    StateDetail = $"Approve the Windows UAC prompt to start the {typeName} scan. Nothing runs unless you approve.";
                    break;
                case ActiveScanPhase.Starting:
                    StateTitle = $"Starting {typeName} scan…";
                    StateDetail = "Windows approved elevation. Waiting for Defender to report the scan started.";
                    break;
                case ActiveScanPhase.Paused:
                    StateTitle = $"{typeName} scan is paused";
                    StateDetail = active.Source == ScanSource.External
                        ? $"Defender reported the scan as paused. Started outside AegisAV by {active.Initiator ?? "an unknown user"}."
                        : "Defender reported the scan as paused.";
                    break;
                default:
                    StateTitle = $"{typeName} scan is running";
                    StateDetail = active.Source == ScanSource.External
                        ? $"Started outside AegisAV by {active.Initiator ?? "an unknown user"} ({active.Trigger ?? "unknown trigger"})."
                        : "Started by AegisAV after your approval. Defender is running the scan.";
                    break;
            }
        }

        var notice = status?.Notice;
        NoticeVisible = notice is not null;
        NoticeMessage = notice?.Message ?? string.Empty;
        NoticeTitle = notice?.Severity switch
        {
            Contracts.Models.NoticeSeverity.Error => "Problem",
            Contracts.Models.NoticeSeverity.Warning => "Warning",
            _ => "Notice",
        };
        NoticeLevel = notice?.Severity switch
        {
            Contracts.Models.NoticeSeverity.Error => InfoBarSeverity.Error,
            Contracts.Models.NoticeSeverity.Warning => InfoBarSeverity.Warning,
            _ => InfoBarSeverity.Informational,
        };

        var showDetails = active is not null && active.Phase is ActiveScanPhase.Running or ActiveScanPhase.Paused;
        ActiveDetailsVisible = showDetails;
        ActiveDetailsText = showDetails ? BuildActiveDetails(active!, status!) : string.Empty;
        ExternalBadgeVisible = showDetails && active!.Source == ScanSource.External;
        ElapsedVisible = showDetails && active?.StartedAtUnixMs is not null;
        if (ElapsedVisible)
        {
            UpdateElapsed();
            if (!_elapsedTimer.IsRunning) _elapsedTimer.Start();
        }
        else
        {
            ElapsedText = string.Empty;
            if (_elapsedTimer.IsRunning) _elapsedTimer.Stop();
        }

        ShowIndeterminate = connected && active is not null &&
            (active.Phase is ActiveScanPhase.ElevationPending or ActiveScanPhase.Starting || pending == PendingAction.Cancel);
        IdleVisible = connected && status is not null && active is null;
        CancelButtonText = pending == PendingAction.Cancel || active?.CancelRequested == true ? "Cancelling…" : "Cancel scan";
        LastScanSummaryText = BuildLastScanSummary(status?.LastScan);

        RaiseDerivedProperties();
    }

    private void UpdateElapsed()
    {
        var active = _store.Status?.Active;
        if (active?.StartedAtUnixMs is not long started)
        {
            ElapsedText = string.Empty;
            return;
        }
        var nowMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        var seconds = Math.Max(0, (nowMs - started) / 1000);
        ElapsedText = "Elapsed: " + FormatElapsed(seconds);
    }

    private void OnHistoryChanged()
    {
        var connected = _store.ConnectionState == CoreConnectionState.Connected;
        HistoryEmpty = connected && !_isRefreshingHistory && History.Count == 0 && !HasHistoryError;
        HasMoreHistory = _hasMore && !_isLoadingMore && History.Count > 0;
        OnPropertyChanged(nameof(LoadMoreText));
        OnPropertyChanged(nameof(CanRefresh));
        RefreshCommand.NotifyCanExecuteChanged();
        LoadMoreCommand.NotifyCanExecuteChanged();
    }

    private void RaiseDerivedProperties()
    {
        foreach (var name in new[]
        {
            nameof(IsLoading), nameof(HasError), nameof(ErrorMessage), nameof(IsDisconnected),
            nameof(IsWaitingForCore), nameof(CanRefresh), nameof(CoreDetailsText),
            nameof(CanStartQuick), nameof(CanStartFull), nameof(CanCancel),
            nameof(ShowIndeterminate), nameof(IdleVisible),
        })
        {
            OnPropertyChanged(name);
        }
        RefreshCommand.NotifyCanExecuteChanged();
        ReconnectCommand.NotifyCanExecuteChanged();
        OnHistoryChanged();
    }

    private static string BuildActiveDetails(ActiveScan active, ScanStatus status)
    {
        var lines = new List<string>();
        if (active.StartedAtUnixMs is long started)
        {
            lines.Add("Started: " + DefenderFormat.FormatUnixMs(started));
        }
        if (active.Source == ScanSource.External)
        {
            lines.Add($"Started outside AegisAV by {active.Initiator ?? "unknown user"} · Trigger: {active.Trigger ?? "unknown"}");
        }
        else
        {
            lines.Add("Started by AegisAV after your approval.");
        }
        if (!string.IsNullOrWhiteSpace(active.ScanId))
        {
            lines.Add("Scan ID: " + active.ScanId);
        }
        if (status.PendingAction == PendingAction.Cancel)
        {
            lines.Add("Requesting administrator approval to cancel…");
        }
        else if (active.CancelRequested)
        {
            lines.Add("Cancellation was requested; waiting for Defender to report the scan stopped.");
        }
        return string.Join("\n", lines);
    }

    private static string BuildLastScanSummary(ScanRecord? last)
    {
        if (last is null) return "Last scan: none recorded yet.";
        var when = last.EndedAtUnixMs ?? last.StartedAtUnixMs;
        var whenText = when is long ms ? DefenderFormat.FormatUnixMs(ms) : "time unknown";
        return $"Last scan: {TypeText(last.ScanType)} — {StatusText(last.Status)} — {whenText} — {FormatRecordDuration(last)}";
    }

    private static ScanHistoryRow ToRow(ScanRecord record)
    {
        var source = record.Source == ScanSource.Aegisav
            ? "Started by AegisAV"
            : "Outside AegisAV";
        if (!string.IsNullOrWhiteSpace(record.Initiator))
        {
            source += " · " + record.Initiator;
        }
        if (!string.IsNullOrWhiteSpace(record.Trigger))
        {
            source += " · " + record.Trigger;
        }
        return new ScanHistoryRow
        {
            TypeText = TypeText(record.ScanType),
            StatusText = StatusText(record.Status),
            StartedText = record.StartedAtUnixMs is long started
                ? "Started: " + DefenderFormat.FormatUnixMs(started)
                : "Start time unknown",
            DurationText = "Duration: " + FormatRecordDuration(record),
            SourceText = source,
            DetailText = record.StopReason ?? record.ErrorMessage ?? string.Empty,
        };
    }

    private static string TypeName(ScanType scanType) => scanType switch
    {
        ScanType.Quick => "Quick",
        ScanType.Full => "Full",
        ScanType.Custom => "Custom",
        _ => "Unknown",
    };

    private static string TypeText(ScanType scanType) => scanType switch
    {
        ScanType.Quick => "Quick scan",
        ScanType.Full => "Full scan",
        ScanType.Custom => "Custom scan",
        _ => "Unknown scan",
    };

    private static string StatusText(ScanRecordStatus status) => status switch
    {
        ScanRecordStatus.Completed => "Completed",
        ScanRecordStatus.Stopped => "Stopped before completion",
        ScanRecordStatus.Failed => "Failed",
        ScanRecordStatus.StartFailed => "Start failed",
        ScanRecordStatus.Interrupted => "Interrupted",
        _ => "In progress",
    };

    private static string FormatRecordDuration(ScanRecord record)
    {
        if (record.ScanTimeSeconds is long scanTime) return FormatDuration(scanTime);
        if (record.StartedAtUnixMs is long started && record.EndedAtUnixMs is long ended)
        {
            return FormatDuration(Math.Max(0, (ended - started) / 1000));
        }
        return "—";
    }

    private static string FormatElapsed(long seconds)
    {
        var hours = seconds / 3600;
        var minutes = (seconds % 3600) / 60;
        var secs = seconds % 60;
        return $"{hours}:{minutes:00}:{secs:00}";
    }

    private static string FormatDuration(long seconds)
    {
        var hours = seconds / 3600;
        var minutes = (seconds % 3600) / 60;
        var secs = seconds % 60;
        if (hours > 0) return $"{hours} h {minutes} min {secs:00} s";
        if (minutes > 0) return $"{minutes} min {secs:00} s";
        return $"{secs} s";
    }

    private static string DescribeHistoryError(IpcException ex) => ex.Code switch
    {
        IpcErrorCodes.Timeout => "The scan history request timed out. " + ex.Message,
        IpcErrorCodes.StorageUnavailable => "Scan history is unavailable: " + ex.Message,
        IpcErrorCodes.CoreDisconnected => "The Core process is not connected: " + ex.Message,
        _ => ex.Message,
    };

    private void OpenWindowsSecurity()
    {
        try
        {
            Process.Start(new ProcessStartInfo
            {
                FileName = "windowsdefender://threat",
                UseShellExecute = true,
            });
            ControlErrorMessage = string.Empty;
        }
        catch (Exception ex)
        {
            ControlErrorMessage = "Could not open Windows Security: " + ex.Message;
        }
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
