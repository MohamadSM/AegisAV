using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using AegisAV.App.Services;
using AegisAV.Contracts.Ipc;
using AegisAV.Contracts.Models;
using CommunityToolkit.Mvvm.Input;
using Microsoft.UI.Dispatching;

namespace AegisAV.App.ViewModels;

public sealed class ThreatRow
{
    public long ThreatId { get; init; }
    public string ThreatName { get; init; } = string.Empty;
    public string SeverityText { get; init; } = string.Empty;
    public string BadgesText { get; init; } = string.Empty;
    public string ThreatIdText { get; init; } = string.Empty;
    public string DetectionCountText { get; init; } = string.Empty;
    public string ResourceText { get; init; } = string.Empty;
}

public sealed class DetectionRow
{
    public string ThreatText { get; init; } = string.Empty;
    public string DetectionIdText { get; init; } = string.Empty;
    public string DetectedText { get; init; } = string.Empty;
    public string ActionText { get; init; } = string.Empty;
    public string ActionSuccessText { get; init; } = string.Empty;
    public string ProcessText { get; init; } = string.Empty;
    public bool HasProcess { get; init; }
    public string ResourceText { get; init; } = string.Empty;
    public string ExtraText { get; init; } = string.Empty;
    public bool HasExtra { get; init; }
}

public sealed class ThreatCenterViewModel : INotifyPropertyChanged, IDisposable
{
    private const int PageSize = 50;

    private readonly ICoreClient _client;
    private readonly DispatcherQueue _dispatcher;
    private bool _disposed;

    private CoreConnectionState _connectionState;
    private string? _connectionMessage;
    private bool _autoRefreshAttempted;

    private string _errorMessage = string.Empty;
    private string _controlErrorMessage = string.Empty;

    private bool _overviewLoaded;
    private ThreatRefreshState _refreshState = ThreatRefreshState.Idle;
    private long? _capturedAtUnixMs;
    private long? _refreshStartedAtUnixMs;
    private long? _refreshDurationMs;
    private string? _lastRefreshError;
    private long _refreshTimeoutSeconds = 900;
    private ThreatSummary _summary = new();

    private bool _onlyActiveThreats;
    private bool _isLoadingThreats;
    private bool _isLoadingDetections;
    private bool _isLoadingOverview;
    private long _threatsTotal;
    private long _threatsOffset;
    private bool _threatsHasMore;
    private long _detectionsTotal;
    private long _detectionsOffset;
    private bool _detectionsHasMore;
    private long? _filterThreatId;
    private string? _filterThreatName;

    public ThreatCenterViewModel(ICoreClient client, DispatcherQueue dispatcher)
    {
        _client = client;
        _dispatcher = dispatcher;
        _connectionState = client.State;
        _connectionMessage = client.LastError;

        RefreshCommand = new AsyncRelayCommand(RefreshAsync, () => CanRefresh);
        ReconnectCommand = new AsyncRelayCommand(ReconnectAsync);
        LoadMoreThreatsCommand = new AsyncRelayCommand(LoadMoreThreatsAsync, () => HasMoreThreats);
        LoadMoreDetectionsCommand = new AsyncRelayCommand(LoadMoreDetectionsAsync, () => HasMoreDetections);
        ClearDetectionsFilterCommand = new AsyncRelayCommand(ClearDetectionsFilterAsync);
        OpenWindowsSecurityCommand = new RelayCommand(OpenWindowsSecurity);

        _client.StateChanged += OnStateChanged;
        _client.ThreatsStatusChanged += OnThreatsStatusEvent;
        RefreshDerived();
        if (_connectionState == CoreConnectionState.Connected)
        {
            _ = RefreshOverviewAndListsAsync(allowAutoRefresh: true);
        }
    }

    public ObservableCollection<ThreatRow> Threats { get; } = new();
    public ObservableCollection<DetectionRow> Detections { get; } = new();
    public IAsyncRelayCommand RefreshCommand { get; }
    public IAsyncRelayCommand ReconnectCommand { get; }
    public IAsyncRelayCommand LoadMoreThreatsCommand { get; }
    public IAsyncRelayCommand LoadMoreDetectionsCommand { get; }
    public IAsyncRelayCommand ClearDetectionsFilterCommand { get; }
    public IRelayCommand OpenWindowsSecurityCommand { get; }
    public event PropertyChangedEventHandler? PropertyChanged;

    // ----- Connection / errors -----
    public bool IsDisconnected => _connectionState == CoreConnectionState.Disconnected;
    public bool IsWaitingForCore => _connectionState is CoreConnectionState.Starting or CoreConnectionState.Restarting;
    public bool HasError => !string.IsNullOrEmpty(_errorMessage);
    public string ErrorMessage => _errorMessage;

    public string ControlErrorMessage
    {
        get => _controlErrorMessage;
        private set
        {
            if (SetProperty(ref _controlErrorMessage, value)) OnPropertyChanged(nameof(HasControlError));
        }
    }

    public bool HasControlError => !string.IsNullOrEmpty(_controlErrorMessage);

    // ----- Overview -----
    public bool IsRefreshing => _refreshState == ThreatRefreshState.Running;
    public bool CanRefresh => _connectionState == CoreConnectionState.Connected && !IsRefreshing;
    public bool ShowNotLoaded => _connectionState == CoreConnectionState.Connected && !_overviewLoaded && !IsRefreshing;
    public bool ShowLoadedContent => _connectionState == CoreConnectionState.Connected && _overviewLoaded;
    public string RefreshButtonText => IsRefreshing ? "Refreshing…" : "Refresh threat data";
    public string RefreshStatusTitle { get; private set; } = "Connecting to Core...";
    public string RefreshStatusDetail { get; private set; } = "Waiting for the AegisAV Core process.";
    public string LastUpdatedText { get; private set; } = "No threat snapshot saved yet.";
    public string SlowQueryNote { get; private set; } = string.Empty;
    public bool HasSlowQueryNote => !string.IsNullOrEmpty(SlowQueryNote);
    public string ThreatsTotalText => _summary.ThreatsTotal.ToString();
    public string ActiveThreatsText => _summary.ActiveThreats.ToString();
    public string ExecutedThreatsText => _summary.ExecutedThreats.ToString();
    public string DetectionsTotalText => _summary.DetectionsTotal.ToString();
    public string FailedActionsText => _summary.FailedActions.ToString();
    public bool ActiveThreatWarningVisible => _overviewLoaded && _summary.ActiveThreats > 0;
    public string ActiveThreatWarningText => $"Windows Defender reports {_summary.ActiveThreats} active threat(s). Review them below; remediation is performed by Windows Defender (open Windows Security).";
    public bool FailedActionsWarningVisible => _overviewLoaded && _summary.FailedActions > 0;
    public string FailedActionsWarningText => $"{_summary.FailedActions} detection(s) report an action that did not succeed. Open Windows Security to review the current state.";

    // ----- Threats list -----
    public bool OnlyActiveThreats
    {
        get => _onlyActiveThreats;
        set
        {
            if (SetProperty(ref _onlyActiveThreats, value))
            {
                _ = LoadThreatsAsync(reset: true);
            }
        }
    }

    public bool HasThreats => Threats.Count > 0;
    public bool ThreatsEmptyVisible => _connectionState == CoreConnectionState.Connected && _overviewLoaded && Threats.Count == 0 && !_isLoadingThreats;
    public string ThreatsCountText => _overviewLoaded ? $"Showing {Threats.Count} of {_threatsTotal} threat(s)" : string.Empty;
    public bool HasMoreThreats => _threatsHasMore && !_isLoadingThreats && Threats.Count > 0;
    public string LoadMoreThreatsText => _isLoadingThreats ? "Loading…" : "Load more threats";
    public bool ThreatsLoadingVisible => _isLoadingThreats && Threats.Count == 0;

    // ----- Detections list -----
    public bool HasDetections => Detections.Count > 0;
    public bool DetectionsEmptyVisible => _connectionState == CoreConnectionState.Connected && _overviewLoaded && Detections.Count == 0 && !_isLoadingDetections;
    public string DetectionsCountText => _overviewLoaded ? $"Showing {Detections.Count} of {_detectionsTotal} detection(s)" : string.Empty;
    public bool HasMoreDetections => _detectionsHasMore && !_isLoadingDetections && Detections.Count > 0;
    public string LoadMoreDetectionsText => _isLoadingDetections ? "Loading…" : "Load more detections";
    public bool DetectionsLoadingVisible => _isLoadingDetections && Detections.Count == 0;
    public bool DetectionsFilterVisible => _filterThreatId is not null;
    public string DetectionsFilterText => _filterThreatId is long id
        ? $"Filtered by threat: {_filterThreatName ?? "Unknown threat"} (ID {id})"
        : string.Empty;

    // ----- Page actions -----

    public async Task OnPageLoadedAsync()
    {
        if (_connectionState != CoreConnectionState.Connected) return;
        await RefreshOverviewAndListsAsync(allowAutoRefresh: true);
    }

    public async Task ShowDetectionsForThreatAsync(long threatId)
    {
        _filterThreatId = threatId;
        _filterThreatName = Threats.FirstOrDefault(t => t.ThreatId == threatId)?.ThreatName;
        RefreshDerived();
        await LoadDetectionsAsync(reset: true);
    }

    private async Task RefreshAsync()
    {
        if (!CanRefresh) return;
        ControlErrorMessage = string.Empty;
        await StartRefreshCoreAsync();
        await RefreshOverviewAsync();
        RefreshDerived();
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

    private async Task LoadMoreThreatsAsync()
    {
        if (!HasMoreThreats) return;
        await LoadThreatsAsync(reset: false);
    }

    private async Task LoadMoreDetectionsAsync()
    {
        if (!HasMoreDetections) return;
        await LoadDetectionsAsync(reset: false);
    }

    private async Task ClearDetectionsFilterAsync()
    {
        _filterThreatId = null;
        _filterThreatName = null;
        RefreshDerived();
        await LoadDetectionsAsync(reset: true);
    }

    private async Task RefreshOverviewAndListsAsync(bool allowAutoRefresh)
    {
        if (_connectionState != CoreConnectionState.Connected) return;
        await RefreshOverviewAsync();
        if (allowAutoRefresh && !_overviewLoaded && _refreshState == ThreatRefreshState.Idle && !_autoRefreshAttempted)
        {
            _autoRefreshAttempted = true;
            await StartRefreshCoreAsync();
        }
        await LoadThreatsAsync(reset: true);
        await LoadDetectionsAsync(reset: true);
    }

    private async Task RefreshOverviewAsync()
    {
        if (_connectionState != CoreConnectionState.Connected) return;
        if (_isLoadingOverview) return;
        _isLoadingOverview = true;
        try
        {
            var overview = await _client.GetThreatsOverviewAsync();
            ApplyOverview(overview);
            _errorMessage = string.Empty;
        }
        catch (IpcException ex)
        {
            _errorMessage = DescribeError(ex);
        }
        catch (Exception ex)
        {
            _errorMessage = "Unexpected error while reading threat status: " + ex.Message;
        }
        finally
        {
            _isLoadingOverview = false;
            RefreshDerived();
        }
    }

    private async Task StartRefreshCoreAsync()
    {
        if (_connectionState != CoreConnectionState.Connected) return;
        try
        {
            var status = await _client.RefreshThreatsAsync();
            ApplyStatus(status);
            _errorMessage = string.Empty;
        }
        catch (IpcException ex) when (ex.Code == IpcErrorCodes.Busy)
        {
            // A refresh is already running; the status event will deliver the result.
            await RefreshOverviewAsync();
        }
        catch (IpcException ex)
        {
            ControlErrorMessage = DescribeControlError(ex);
        }
        catch (Exception ex)
        {
            ControlErrorMessage = "Unexpected error while starting the threat refresh: " + ex.Message;
        }
        RefreshDerived();
    }

    private async Task LoadThreatsAsync(bool reset)
    {
        if (_connectionState != CoreConnectionState.Connected)
        {
            if (reset) Threats.Clear();
            RefreshDerived();
            return;
        }
        if (_isLoadingThreats) return;
        if (!reset && (!_threatsHasMore || _threatsOffset <= 0)) return;
        _isLoadingThreats = true;
        RefreshDerived();
        try
        {
            var offset = reset ? 0 : _threatsOffset;
            var page = await _client.GetThreatsAsync(PageSize, offset, _onlyActiveThreats);
            if (reset)
            {
                Threats.Clear();
                _threatsOffset = 0;
            }
            foreach (var record in page.Items)
            {
                Threats.Add(ToThreatRow(record));
            }
            _threatsOffset = offset + page.Items.Count;
            _threatsTotal = page.Total;
            _threatsHasMore = page.HasMore;
            if (page.Loaded != _overviewLoaded)
            {
                _overviewLoaded = page.Loaded;
            }
        }
        catch (IpcException ex)
        {
            ControlErrorMessage = DescribeError(ex);
        }
        catch (Exception ex)
        {
            ControlErrorMessage = "Could not load threats: " + ex.Message;
        }
        finally
        {
            _isLoadingThreats = false;
            RefreshDerived();
        }
    }

    private async Task LoadDetectionsAsync(bool reset)
    {
        if (_connectionState != CoreConnectionState.Connected)
        {
            if (reset) Detections.Clear();
            RefreshDerived();
            return;
        }
        if (_isLoadingDetections) return;
        if (!reset && (!_detectionsHasMore || _detectionsOffset <= 0)) return;
        _isLoadingDetections = true;
        RefreshDerived();
        try
        {
            var offset = reset ? 0 : _detectionsOffset;
            var page = await _client.GetThreatDetectionsAsync(PageSize, offset, _filterThreatId);
            if (reset)
            {
                Detections.Clear();
                _detectionsOffset = 0;
            }
            foreach (var record in page.Items)
            {
                Detections.Add(ToDetectionRow(record));
            }
            _detectionsOffset = offset + page.Items.Count;
            _detectionsTotal = page.Total;
            _detectionsHasMore = page.HasMore;
            if (page.Loaded != _overviewLoaded)
            {
                _overviewLoaded = page.Loaded;
            }
        }
        catch (IpcException ex)
        {
            ControlErrorMessage = DescribeError(ex);
        }
        catch (Exception ex)
        {
            ControlErrorMessage = "Could not load detections: " + ex.Message;
        }
        finally
        {
            _isLoadingDetections = false;
            RefreshDerived();
        }
    }

    private void ApplyOverview(ThreatOverview overview)
    {
        _overviewLoaded = overview.Loaded;
        _refreshState = overview.RefreshState;
        _capturedAtUnixMs = overview.CapturedAtUnixMs;
        _refreshStartedAtUnixMs = overview.RefreshStartedAtUnixMs;
        _refreshDurationMs = overview.RefreshDurationMs;
        _lastRefreshError = overview.LastError;
        _refreshTimeoutSeconds = overview.RefreshTimeoutSeconds > 0 ? overview.RefreshTimeoutSeconds : 900;
        _summary = overview.Summary ?? new ThreatSummary();
    }

    private void ApplyStatus(ThreatsStatus status)
    {
        _overviewLoaded = status.Loaded;
        _refreshState = status.RefreshState;
        _capturedAtUnixMs = status.CapturedAtUnixMs;
        _refreshStartedAtUnixMs = status.RefreshStartedAtUnixMs;
        _refreshDurationMs = status.RefreshDurationMs;
        _lastRefreshError = status.LastError;
        _summary = status.Summary ?? new ThreatSummary();
    }

    private void OnThreatsStatusEvent(object? sender, ThreatsStatusChangedEventArgs e)
    {
        if (!_dispatcher.HasThreadAccess)
        {
            _dispatcher.TryEnqueue(() => HandleThreatsStatus(e.Status));
            return;
        }
        HandleThreatsStatus(e.Status);
    }

    private void HandleThreatsStatus(ThreatsStatus status)
    {
        if (_disposed) return;
        var wasRunning = _refreshState == ThreatRefreshState.Running;
        ApplyStatus(status);
        RefreshDerived();
        if (wasRunning && status.RefreshState != ThreatRefreshState.Running)
        {
            _ = ReloadListsAfterRefreshAsync();
        }
    }

    private async Task ReloadListsAfterRefreshAsync()
    {
        await LoadThreatsAsync(reset: true);
        await LoadDetectionsAsync(reset: true);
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
            _autoRefreshAttempted = false;
            RefreshDerived();
            _ = RefreshOverviewAndListsAsync(allowAutoRefresh: true);
            return;
        }
        Threats.Clear();
        Detections.Clear();
        _threatsTotal = 0;
        _threatsOffset = 0;
        _threatsHasMore = false;
        _detectionsTotal = 0;
        _detectionsOffset = 0;
        _detectionsHasMore = false;
        _overviewLoaded = false;
        _refreshState = ThreatRefreshState.Idle;
        _summary = new ThreatSummary();
        _errorMessage = state == CoreConnectionState.Disconnected && !string.IsNullOrWhiteSpace(_connectionMessage)
            ? _connectionMessage!
            : string.Empty;
        RefreshDerived();
    }

    private void RefreshDerived()
    {
        var connected = _connectionState == CoreConnectionState.Connected;
        if (!connected)
        {
            if (IsWaitingForCore)
            {
                RefreshStatusTitle = _connectionState == CoreConnectionState.Restarting ? "Restarting Core..." : "Starting Core...";
                RefreshStatusDetail = string.IsNullOrWhiteSpace(_connectionMessage)
                    ? "Waiting for the AegisAV Core process."
                    : _connectionMessage!;
            }
            else if (IsDisconnected)
            {
                RefreshStatusTitle = "Core is not connected";
                RefreshStatusDetail = "Start or reconnect the Core process to read Windows Defender threat data.";
            }
            else
            {
                RefreshStatusTitle = "Connecting to Core...";
                RefreshStatusDetail = "Waiting for the AegisAV Core process.";
            }
            SlowQueryNote = string.Empty;
        }
        else if (IsRefreshing)
        {
            RefreshStatusTitle = "Reading Defender threat data…";
            RefreshStatusDetail = "Windows Defender is enumerating its threat and detection history. This read-only query can take several minutes on systems with a large history; it runs in the background and AegisAV stays responsive.";
            SlowQueryNote = $"Query timeout: {_refreshTimeoutSeconds} seconds. You can leave this page; the result is saved to local history when it completes.";
        }
        else if (_refreshState == ThreatRefreshState.Failed && _overviewLoaded)
        {
            RefreshStatusTitle = "Threat data refresh failed — showing last saved snapshot";
            RefreshStatusDetail = _lastRefreshError ?? "The Defender threat query failed.";
            SlowQueryNote = string.Empty;
        }
        else if (_refreshState == ThreatRefreshState.Failed)
        {
            RefreshStatusTitle = "Threat data refresh failed";
            RefreshStatusDetail = _lastRefreshError ?? "The Defender threat query failed.";
            SlowQueryNote = string.Empty;
        }
        else if (_overviewLoaded)
        {
            RefreshStatusTitle = "Threat data is loaded";
            RefreshStatusDetail = "Cached snapshot of Windows Defender's threat and detection records. AegisAV does not remove, quarantine, or restore anything here.";
            SlowQueryNote = string.Empty;
        }
        else
        {
            RefreshStatusTitle = "Threat data has not been loaded yet";
            RefreshStatusDetail = "Load the read-only threat snapshot from Windows Defender. On systems with a large history this query can take several minutes; it runs in the background and AegisAV stays responsive.";
            SlowQueryNote = $"Query timeout: {_refreshTimeoutSeconds} seconds.";
        }

        if (_overviewLoaded && _capturedAtUnixMs is long captured)
        {
            var text = "Threat data updated: " + DefenderFormat.FormatUnixMs(captured);
            if (_refreshDurationMs is long duration)
            {
                text += $" (query took {FormatDurationMs(duration)})";
            }
            if (_refreshState == ThreatRefreshState.Failed)
            {
                text += " · last refresh failed";
            }
            LastUpdatedText = text;
        }
        else
        {
            LastUpdatedText = "No threat snapshot saved yet.";
        }

        foreach (var name in new[]
        {
            nameof(IsDisconnected), nameof(IsWaitingForCore), nameof(HasError), nameof(ErrorMessage),
            nameof(HasControlError), nameof(ControlErrorMessage), nameof(IsRefreshing), nameof(CanRefresh),
            nameof(ShowNotLoaded), nameof(ShowLoadedContent), nameof(RefreshButtonText),
            nameof(RefreshStatusTitle), nameof(RefreshStatusDetail), nameof(LastUpdatedText), nameof(SlowQueryNote),
            nameof(HasSlowQueryNote),
            nameof(ThreatsTotalText), nameof(ActiveThreatsText), nameof(ExecutedThreatsText),
            nameof(DetectionsTotalText), nameof(FailedActionsText), nameof(ActiveThreatWarningVisible),
            nameof(ActiveThreatWarningText), nameof(FailedActionsWarningVisible), nameof(FailedActionsWarningText),
            nameof(HasThreats), nameof(ThreatsEmptyVisible), nameof(ThreatsCountText), nameof(HasMoreThreats),
            nameof(LoadMoreThreatsText), nameof(ThreatsLoadingVisible),
            nameof(HasDetections), nameof(DetectionsEmptyVisible), nameof(DetectionsCountText), nameof(HasMoreDetections),
            nameof(LoadMoreDetectionsText), nameof(DetectionsLoadingVisible), nameof(DetectionsFilterVisible),
            nameof(DetectionsFilterText),
        })
        {
            OnPropertyChanged(name);
        }
        RefreshCommand.NotifyCanExecuteChanged();
        ReconnectCommand.NotifyCanExecuteChanged();
        LoadMoreThreatsCommand.NotifyCanExecuteChanged();
        LoadMoreDetectionsCommand.NotifyCanExecuteChanged();
        ClearDetectionsFilterCommand.NotifyCanExecuteChanged();
    }

    private static ThreatRow ToThreatRow(ThreatRecord record)
    {
        var name = string.IsNullOrWhiteSpace(record.ThreatName) ? $"Unknown threat (#{record.ThreatId})" : record.ThreatName;
        var badges = new List<string>();
        badges.Add(record.IsActive ? "Active" : "Not active");
        if (record.DidThreatExecute) badges.Add("Executed");
        return new ThreatRow
        {
            ThreatId = record.ThreatId,
            ThreatName = name,
            SeverityText = $"Severity: {SeverityText(record.Severity)} ({record.SeverityId})",
            BadgesText = string.Join(" · ", badges),
            ThreatIdText = $"Threat ID: {record.ThreatId} · Category ID: {record.CategoryId}",
            DetectionCountText = $"Detections: {record.DetectionCount}",
            ResourceText = ResourceSummary(record.Resources),
        };
    }

    private static DetectionRow ToDetectionRow(ThreatDetectionRecord record)
    {
        var threatName = string.IsNullOrWhiteSpace(record.ThreatName)
            ? $"Unknown threat (ID {record.ThreatId})"
            : $"{record.ThreatName} (ID {record.ThreatId})";
        var extras = new List<string>
        {
            $"Source ID: {record.DetectionSourceTypeId}",
            $"Status ID: {record.ThreatStatusId}",
            $"Action ID: {record.CleaningActionId}",
        };
        if (!string.IsNullOrWhiteSpace(record.AmProductVersion))
        {
            extras.Add("Platform: " + record.AmProductVersion);
        }
        if (record.RemediationUnixMs is long remediation)
        {
            extras.Add("Remediation time: " + DefenderFormat.FormatUnixMs(remediation));
        }
        if (record.ThreatStatusErrorCode != 0)
        {
            extras.Add("Error code: " + record.ThreatStatusErrorCode);
        }
        return new DetectionRow
        {
            ThreatText = threatName,
            DetectionIdText = "Detection ID: " + record.DetectionId,
            DetectedText = record.InitialDetectionUnixMs is long detected
                ? "Detected: " + DefenderFormat.FormatUnixMs(detected)
                : "Detection time unknown",
            ActionText = $"Action: {CleaningActionLabel(record.CleaningActionId)} · Result: {ThreatStatusLabel(record.ThreatStatusId)}",
            ActionSuccessText = record.ActionSuccess ? "Defender reports the action succeeded" : "Defender reports the action did NOT succeed",
            ProcessText = string.IsNullOrWhiteSpace(record.ProcessName) ? string.Empty : "Process: " + record.ProcessName,
            HasProcess = !string.IsNullOrWhiteSpace(record.ProcessName),
            ResourceText = ResourceSummary(record.Resources),
            ExtraText = string.Join(" · ", extras),
            HasExtra = extras.Count > 0,
        };
    }

    private static string ResourceSummary(IReadOnlyList<string>? resources)
    {
        if (resources is null || resources.Count == 0)
        {
            return "No file resources reported";
        }
        return resources.Count == 1
            ? "Resource: " + resources[0]
            : $"Resource: {resources[0]} (+{resources.Count - 1} more)";
    }

    private static string SeverityText(ThreatSeverity severity) => severity switch
    {
        ThreatSeverity.Low => "Low",
        ThreatSeverity.Moderate => "Moderate",
        ThreatSeverity.High => "High",
        ThreatSeverity.Severe => "Severe",
        _ => "Unknown",
    };

    private static string CleaningActionLabel(long id) => id switch
    {
        1 => "Clean",
        2 => "Quarantine",
        3 => "Remove",
        4 => "Allow",
        5 => "User-defined",
        6 => "No action",
        7 => "Block",
        _ => $"Action ID {id}",
    };

    private static string ThreatStatusLabel(long id) => id switch
    {
        1 => "Detected",
        2 => "Cleaned",
        3 => "Quarantined",
        4 => "Removed",
        5 => "Allowed",
        6 => "Blocked",
        _ => $"Status ID {id}",
    };

    private static string FormatDurationMs(long ms)
    {
        if (ms < 1000) return $"{ms} ms";
        var seconds = ms / 1000.0;
        if (seconds < 60) return $"{seconds:0.0} s";
        var minutes = (int)(seconds / 60);
        var rest = (int)(seconds % 60);
        return $"{minutes} min {rest} s";
    }

    private static string DescribeError(IpcException ex) => ex.Code switch
    {
        IpcErrorCodes.Timeout => "The threat status request timed out. " + ex.Message,
        IpcErrorCodes.StorageUnavailable => "Threat storage is unavailable: " + ex.Message,
        IpcErrorCodes.CoreDisconnected => "The Core process is not connected: " + ex.Message,
        _ => ex.Message,
    };

    private static string DescribeControlError(IpcException ex) => ex.Code switch
    {
        IpcErrorCodes.Timeout => "Core did not respond in time. " + ex.Message,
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

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _client.StateChanged -= OnStateChanged;
        _client.ThreatsStatusChanged -= OnThreatsStatusEvent;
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
