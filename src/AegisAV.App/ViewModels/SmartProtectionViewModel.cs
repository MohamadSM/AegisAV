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

public sealed class HealthFactorRow
{
    public string Title { get; init; } = string.Empty;
    public string StatusText { get; init; } = string.Empty;
    public string ScoreText { get; init; } = string.Empty;
    public string Detail { get; init; } = string.Empty;
}

public sealed class RecommendationRow
{
    public string Title { get; init; } = string.Empty;
    public string Detail { get; init; } = string.Empty;
    public string KindText { get; init; } = string.Empty;
}

public sealed class UnresolvedThreatRow
{
    public string ThreatText { get; init; } = string.Empty;
    public string StatusText { get; init; } = string.Empty;
    public string SeverityText { get; init; } = string.Empty;
}

public sealed class SmartProtectionViewModel : INotifyPropertyChanged, IDisposable
{
    private readonly ICoreClient _client;
    private readonly DefenderStore _defenderStore;
    private readonly DispatcherQueue _dispatcher;
    private bool _disposed;

    private CoreConnectionState _connectionState;
    private string? _connectionMessage;
    private string _errorMessage = string.Empty;
    private string _controlErrorMessage = string.Empty;
    private bool _isLoadingHealth;
    private bool _isStartingUpdate;
    private bool _hasHealth;
    private string _healthScoreText = "—";
    private string _healthBandText = string.Empty;
    private string _healthGeneratedText = string.Empty;
    private bool _healthOverviewErrorVisible;
    private string _healthOverviewErrorText = string.Empty;
    private string _healthThreatsNoticeText = string.Empty;
    private bool _healthThreatsNoticeVisible;
    private string _unresolvedCountText = string.Empty;
    private bool _unresolvedEmptyVisible;

    private SignatureUpdateStatus _updateStatus = new();
    private string _updatePhaseText = "No signature update has been run in this session.";
    private string _beforeText = "Before: not captured";
    private string _afterText = "After: not captured";
    private string _verifiedText = string.Empty;
    private bool _lastErrorVisible;
    private string _lastErrorText = string.Empty;

    public SmartProtectionViewModel(ICoreClient client, DefenderStore defenderStore, DispatcherQueue dispatcher)
    {
        _client = client;
        _defenderStore = defenderStore;
        _dispatcher = dispatcher;
        _connectionState = client.State;
        _connectionMessage = client.LastError;

        RefreshHealthCommand = new AsyncRelayCommand(RefreshHealthAsync, () => CanRefreshHealth);
        ReconnectCommand = new AsyncRelayCommand(ReconnectAsync);
        OpenWindowsSecurityCommand = new RelayCommand(OpenWindowsSecurity);

        _client.StateChanged += OnStateChanged;
        _client.SmartUpdateStatusChanged += OnSmartUpdateStatusEvent;
        RefreshDerived();
        if (_connectionState == CoreConnectionState.Connected)
        {
            _ = RefreshAllAsync();
        }
    }

    public ObservableCollection<HealthFactorRow> Factors { get; } = new();
    public ObservableCollection<RecommendationRow> Recommendations { get; } = new();
    public ObservableCollection<UnresolvedThreatRow> UnresolvedThreats { get; } = new();
    public IAsyncRelayCommand RefreshHealthCommand { get; }
    public IAsyncRelayCommand ReconnectCommand { get; }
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

    // ----- Health -----
    public bool IsLoadingHealth => _isLoadingHealth;
    public bool HasHealth => _hasHealth;
    public bool CanRefreshHealth => _connectionState == CoreConnectionState.Connected && !_isLoadingHealth;
    public bool ShowPlaceholder => _connectionState == CoreConnectionState.Connected && !_hasHealth && !_isLoadingHealth;
    public bool ShowHealthContent => _connectionState == CoreConnectionState.Connected && _hasHealth;
    public string HealthScoreText { get => _healthScoreText; private set => SetProperty(ref _healthScoreText, value); }
    public string HealthBandText { get => _healthBandText; private set => SetProperty(ref _healthBandText, value); }
    public string HealthGeneratedText { get => _healthGeneratedText; private set => SetProperty(ref _healthGeneratedText, value); }
    public bool HealthOverviewErrorVisible { get => _healthOverviewErrorVisible; private set => SetProperty(ref _healthOverviewErrorVisible, value); }
    public string HealthOverviewErrorText { get => _healthOverviewErrorText; private set => SetProperty(ref _healthOverviewErrorText, value); }
    public bool HealthThreatsNoticeVisible { get => _healthThreatsNoticeVisible; private set => SetProperty(ref _healthThreatsNoticeVisible, value); }
    public string HealthThreatsNoticeText { get => _healthThreatsNoticeText; private set => SetProperty(ref _healthThreatsNoticeText, value); }
    public string UnresolvedCountText { get => _unresolvedCountText; private set => SetProperty(ref _unresolvedCountText, value); }
    public bool UnresolvedEmptyVisible { get => _unresolvedEmptyVisible; private set => SetProperty(ref _unresolvedEmptyVisible, value); }

    // ----- Signature update -----
    public bool UpdateInProgress => _updateStatus.Phase != SignatureUpdatePhase.Idle;
    public bool CanRequestUpdate => _connectionState == CoreConnectionState.Connected && !UpdateInProgress && !_isStartingUpdate;
    public string UpdatePhaseText { get => _updatePhaseText; private set => SetProperty(ref _updatePhaseText, value); }
    public string UpdateButtonText => _updateStatus.Phase switch
    {
        SignatureUpdatePhase.RequestingApproval => "Waiting for approval…",
        SignatureUpdatePhase.Updating => "Updating…",
        SignatureUpdatePhase.Verifying => "Verifying…",
        _ => "Update signatures",
    };
    public string BeforeText { get => _beforeText; private set => SetProperty(ref _beforeText, value); }
    public string AfterText { get => _afterText; private set => SetProperty(ref _afterText, value); }
    public string VerifiedText { get => _verifiedText; private set => SetProperty(ref _verifiedText, value); }
    public bool HasVerifiedText => !string.IsNullOrEmpty(_verifiedText);
    public bool LastErrorVisible { get => _lastErrorVisible; private set => SetProperty(ref _lastErrorVisible, value); }
    public string LastErrorText { get => _lastErrorText; private set => SetProperty(ref _lastErrorText, value); }

    // ----- Page actions -----

    public async Task OnPageLoadedAsync()
    {
        if (_connectionState != CoreConnectionState.Connected) return;
        await RefreshAllAsync();
    }

    /// <summary>Called by the page only after the user confirms the consent dialog.</summary>
    public async Task RequestUpdateAsync()
    {
        if (!CanRequestUpdate) return;
        _isStartingUpdate = true;
        ControlErrorMessage = string.Empty;
        RefreshDerived();
        try
        {
            var status = await _client.RequestSignatureUpdateAsync();
            ApplyUpdateStatus(status);
        }
        catch (IpcException ex) when (ex.Code == IpcErrorCodes.Busy)
        {
            await RefreshUpdateStatusAsync();
        }
        catch (IpcException ex)
        {
            ControlErrorMessage = DescribeControlError(ex);
        }
        catch (Exception ex)
        {
            ControlErrorMessage = "Unexpected error while requesting the signature update: " + ex.Message;
        }
        finally
        {
            _isStartingUpdate = false;
            RefreshDerived();
        }
    }

    private async Task RefreshAllAsync()
    {
        if (_connectionState != CoreConnectionState.Connected) return;
        await RefreshUpdateStatusAsync();
        await RefreshHealthAsync();
    }

    private async Task RefreshHealthAsync()
    {
        if (_connectionState != CoreConnectionState.Connected) return;
        if (_isLoadingHealth) return;
        _isLoadingHealth = true;
        RefreshDerived();
        try
        {
            var health = await _client.GetSmartHealthAsync();
            ApplyHealth(health);
            _errorMessage = string.Empty;
        }
        catch (IpcException ex)
        {
            _errorMessage = DescribeError(ex);
        }
        catch (Exception ex)
        {
            _errorMessage = "Unexpected error while assessing protection health: " + ex.Message;
        }
        finally
        {
            _isLoadingHealth = false;
            RefreshDerived();
        }
    }

    private async Task RefreshUpdateStatusAsync()
    {
        if (_connectionState != CoreConnectionState.Connected) return;
        try
        {
            var status = await _client.GetSmartUpdateStatusAsync();
            ApplyUpdateStatus(status);
        }
        catch (IpcException ex)
        {
            ControlErrorMessage = DescribeError(ex);
        }
        catch (Exception ex)
        {
            ControlErrorMessage = "Unexpected error while reading signature update status: " + ex.Message;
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

    private void ApplyHealth(SmartHealth health)
    {
        _hasHealth = true;
        HealthScoreText = $"{health.Score}/100";
        HealthBandText = health.Band switch
        {
            "healthy" => "Healthy",
            "attention" => "Needs attention",
            "at_risk" => "At risk",
            _ => "Unknown",
        };
        HealthGeneratedText = "Assessed: " + DefenderFormat.FormatUnixMs(health.GeneratedAtUnixMs)
            + $" · overview {(health.OverviewAvailable ? "available" : "unavailable")}"
            + $" · threat snapshot {(health.ThreatsSnapshotLoaded ? "loaded" : "not loaded")}";
        HealthOverviewErrorVisible = !health.OverviewAvailable;
        HealthOverviewErrorText = health.OverviewError is null
            ? string.Empty
            : "Defender status could not be read: " + health.OverviewError;
        HealthThreatsNoticeVisible = !health.ThreatsSnapshotLoaded;
        HealthThreatsNoticeText = "The Defender threat snapshot has not been loaded yet, so active-threat status is unknown. Open Threat Center and load threat data to complete this assessment.";

        Factors.Clear();
        foreach (var factor in health.Factors)
        {
            Factors.Add(new HealthFactorRow
            {
                Title = factor.Title,
                StatusText = factor.Status switch
                {
                    HealthFactorStatus.Pass => "Pass",
                    HealthFactorStatus.Warn => "Warning",
                    HealthFactorStatus.Fail => "Fail",
                    _ => "Unknown",
                },
                ScoreText = $"{factor.Earned}/{factor.Weight}",
                Detail = factor.Detail,
            });
        }

        Recommendations.Clear();
        foreach (var recommendation in health.Recommendations)
        {
            Recommendations.Add(new RecommendationRow
            {
                Title = recommendation.Title,
                Detail = recommendation.Detail,
                KindText = recommendation.Kind switch
                {
                    "open_windows_security" => "Windows Security",
                    "update_signatures" => "Signature update",
                    "start_quick_scan" => "Scan page",
                    "start_full_scan" => "Scan page",
                    "load_threat_data" => "Threat Center",
                    "none" => "No action",
                    _ => recommendation.Kind,
                },
            });
        }

        UnresolvedThreats.Clear();
        foreach (var threat in health.UnresolvedThreats)
        {
            var name = string.IsNullOrWhiteSpace(threat.ThreatName)
                ? $"Unknown threat (#{threat.ThreatId})"
                : threat.ThreatName;
            var status = new List<string>();
            if (threat.IsActive) status.Add("Active in Defender");
            if (threat.FailedDetections > 0) status.Add($"{threat.FailedDetections} detection(s) with an unsuccessful action");
            UnresolvedThreats.Add(new UnresolvedThreatRow
            {
                ThreatText = $"{name} (ID {threat.ThreatId})",
                StatusText = string.Join(" · ", status),
                SeverityText = $"Severity: {SeverityText(threat.Severity)} ({threat.SeverityId}) · {threat.Detections} detection(s) total",
            });
        }
        UnresolvedEmptyVisible = health.UnresolvedThreatsTotal == 0;
        UnresolvedCountText = health.UnresolvedThreatsTotal > 0
            ? $"Showing {health.UnresolvedThreats.Count} of {health.UnresolvedThreatsTotal} unresolved threat(s)"
            : "No unresolved threats in the saved snapshot.";
    }

    private void ApplyUpdateStatus(SignatureUpdateStatus status)
    {
        _updateStatus = status;
        UpdatePhaseText = string.IsNullOrWhiteSpace(status.Message)
            ? "No signature update has been run in this session."
            : status.Message;
        BeforeText = FormatSignatureInfo("Before", status.Before);
        AfterText = FormatSignatureInfo("After", status.After);
        VerifiedText = status.Phase != SignatureUpdatePhase.Idle
            ? "Verification runs after Defender finishes updating."
            : status.Verified switch
            {
                true => "Verified: Defender reports a changed signature version or update time.",
                false => "Not verified: Defender still reports the same signature version and update time (signatures may already have been current).",
                null when status.FinishedAtUnixMs is not null => "Verification unavailable: no before-state was captured or the verification query failed.",
                null => string.Empty,
            };
        LastErrorVisible = status.Phase == SignatureUpdatePhase.Idle && !string.IsNullOrWhiteSpace(status.LastError);
        LastErrorText = status.LastError ?? string.Empty;
    }

    private static string FormatSignatureInfo(string prefix, SignatureInfo? info)
    {
        if (info is null) return prefix + ": not captured";
        var version = string.IsNullOrWhiteSpace(info.Version) ? "unknown" : info.Version;
        var age = info.AgeDays is long days ? $"{days} day(s)" : "unknown age";
        var updated = string.IsNullOrWhiteSpace(info.LastUpdatedIso)
            ? string.Empty
            : $", updated {DefenderFormat.FormatLocalTimestamp(info.LastUpdatedIso)}";
        return $"{prefix}: version {version} ({age}{updated})";
    }

    private void OnSmartUpdateStatusEvent(object? sender, SmartUpdateStatusChangedEventArgs e)
    {
        if (!_dispatcher.HasThreadAccess)
        {
            _dispatcher.TryEnqueue(() => HandleSmartUpdateStatus(e.Status));
            return;
        }
        HandleSmartUpdateStatus(e.Status);
    }

    private void HandleSmartUpdateStatus(SignatureUpdateStatus status)
    {
        if (_disposed) return;
        var wasInProgress = UpdateInProgress;
        ApplyUpdateStatus(status);
        RefreshDerived();
        if (wasInProgress && status.Phase == SignatureUpdatePhase.Idle && _connectionState == CoreConnectionState.Connected)
        {
            _ = RefreshHealthAsync();
            _ = _defenderStore.RefreshAsync(forceRefresh: false);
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
            _ = RefreshAllAsync();
            return;
        }
        _hasHealth = false;
        Factors.Clear();
        Recommendations.Clear();
        UnresolvedThreats.Clear();
        _updateStatus = new SignatureUpdateStatus();
        ApplyUpdateStatus(_updateStatus);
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
            HealthBandText = _connectionState switch
            {
                CoreConnectionState.Starting => "Connecting to Core...",
                CoreConnectionState.Restarting => "Restarting Core...",
                CoreConnectionState.Disconnected => "Core is not connected",
                _ => "Connecting to Core...",
            };
            HealthScoreText = "—";
            HealthGeneratedText = string.Empty;
            HealthOverviewErrorVisible = false;
            HealthThreatsNoticeVisible = false;
            _hasHealth = false;
        }
        foreach (var name in new[]
        {
            nameof(IsDisconnected), nameof(IsWaitingForCore), nameof(HasError), nameof(ErrorMessage),
            nameof(HasControlError), nameof(ControlErrorMessage), nameof(IsLoadingHealth), nameof(HasHealth),
            nameof(CanRefreshHealth), nameof(ShowPlaceholder), nameof(ShowHealthContent),
            nameof(HealthScoreText), nameof(HealthBandText), nameof(HealthGeneratedText),
            nameof(HealthOverviewErrorVisible), nameof(HealthOverviewErrorText),
            nameof(HealthThreatsNoticeVisible), nameof(HealthThreatsNoticeText),
            nameof(UnresolvedCountText), nameof(UnresolvedEmptyVisible),
            nameof(UpdateInProgress), nameof(CanRequestUpdate), nameof(UpdatePhaseText), nameof(UpdateButtonText),
            nameof(BeforeText), nameof(AfterText), nameof(VerifiedText), nameof(HasVerifiedText),
            nameof(LastErrorVisible), nameof(LastErrorText),
        })
        {
            OnPropertyChanged(name);
        }
        RefreshHealthCommand.NotifyCanExecuteChanged();
        ReconnectCommand.NotifyCanExecuteChanged();
    }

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

    private static string SeverityText(ThreatSeverity severity) => severity switch
    {
        ThreatSeverity.Low => "Low",
        ThreatSeverity.Moderate => "Moderate",
        ThreatSeverity.High => "High",
        ThreatSeverity.Severe => "Severe",
        _ => "Unknown",
    };

    private static string DescribeError(IpcException ex) => ex.Code switch
    {
        IpcErrorCodes.Timeout => "The protection assessment timed out. " + ex.Message,
        IpcErrorCodes.DefenderUnavailable => "Windows Defender is unavailable: " + ex.Message,
        IpcErrorCodes.CoreDisconnected => "The Core process is not connected: " + ex.Message,
        _ => ex.Message,
    };

    private static string DescribeControlError(IpcException ex) => ex.Code switch
    {
        IpcErrorCodes.Timeout => "Core did not respond in time. " + ex.Message,
        IpcErrorCodes.CoreDisconnected => "The Core process is not connected: " + ex.Message,
        _ => ex.Message,
    };

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _client.StateChanged -= OnStateChanged;
        _client.SmartUpdateStatusChanged -= OnSmartUpdateStatusEvent;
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
