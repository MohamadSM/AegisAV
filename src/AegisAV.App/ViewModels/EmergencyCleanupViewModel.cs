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

public sealed class IncidentSignalRow
{
    public string Title { get; init; } = string.Empty;
    public string StatusText { get; init; } = string.Empty;
    public string Detail { get; init; } = string.Empty;
}

public sealed class CleanupStepRow
{
    public string OrderText { get; init; } = string.Empty;
    public string Title { get; init; } = string.Empty;
    public string Detail { get; init; } = string.Empty;
    public string KindText { get; init; } = string.Empty;
}

public sealed class EmergencyUnresolvedRow
{
    public string ThreatText { get; init; } = string.Empty;
    public string StatusText { get; init; } = string.Empty;
    public string SeverityText { get; init; } = string.Empty;
}

public sealed class EmergencyCleanupViewModel : INotifyPropertyChanged, IDisposable
{
    private readonly ICoreClient _client;
    private readonly DispatcherQueue _dispatcher;
    private bool _disposed;

    private CoreConnectionState _connectionState;
    private string? _connectionMessage;
    private string _errorMessage = string.Empty;
    private bool _isLoading;
    private bool _hasStatus;
    private string _levelText = "—";
    private string _titleText = "Checking protection signals...";
    private string _summaryText = string.Empty;
    private string _generatedText = string.Empty;
    private bool _highVolumeVisible;
    private string _highVolumeText = string.Empty;
    private string _unresolvedCountText = string.Empty;
    private bool _unresolvedEmptyVisible;

    public EmergencyCleanupViewModel(ICoreClient client, DispatcherQueue dispatcher)
    {
        _client = client;
        _dispatcher = dispatcher;
        _connectionState = client.State;
        _connectionMessage = client.LastError;
        RefreshCommand = new AsyncRelayCommand(RefreshAsync, () => CanRefresh);
        ReconnectCommand = new AsyncRelayCommand(ReconnectAsync);
        OpenWindowsSecurityCommand = new RelayCommand(OpenWindowsSecurity);
        _client.StateChanged += OnStateChanged;
        RefreshDerived();
    }

    public ObservableCollection<IncidentSignalRow> Signals { get; } = new();
    public ObservableCollection<CleanupStepRow> Steps { get; } = new();
    public ObservableCollection<EmergencyUnresolvedRow> UnresolvedThreats { get; } = new();
    public IAsyncRelayCommand RefreshCommand { get; }
    public IAsyncRelayCommand ReconnectCommand { get; }
    public IRelayCommand OpenWindowsSecurityCommand { get; }
    public event PropertyChangedEventHandler? PropertyChanged;

    public bool IsDisconnected => _connectionState == CoreConnectionState.Disconnected;
    public bool IsWaitingForCore => _connectionState is CoreConnectionState.Starting or CoreConnectionState.Restarting;
    public bool HasError => !string.IsNullOrEmpty(_errorMessage);
    public string ErrorMessage => _errorMessage;
    public bool IsLoading => _isLoading;
    public bool CanRefresh => _connectionState == CoreConnectionState.Connected && !_isLoading;
    public bool ShowContent => _connectionState == CoreConnectionState.Connected && _hasStatus;
    public bool ShowPlaceholder => _connectionState == CoreConnectionState.Connected && !_hasStatus && !_isLoading;
    public string LevelText { get => _levelText; private set => SetProperty(ref _levelText, value); }
    public string TitleText { get => _titleText; private set => SetProperty(ref _titleText, value); }
    public string SummaryText { get => _summaryText; private set => SetProperty(ref _summaryText, value); }
    public string GeneratedText { get => _generatedText; private set => SetProperty(ref _generatedText, value); }
    public bool HighVolumeVisible { get => _highVolumeVisible; private set => SetProperty(ref _highVolumeVisible, value); }
    public string HighVolumeText { get => _highVolumeText; private set => SetProperty(ref _highVolumeText, value); }
    public string UnresolvedCountText { get => _unresolvedCountText; private set => SetProperty(ref _unresolvedCountText, value); }
    public bool UnresolvedEmptyVisible { get => _unresolvedEmptyVisible; private set => SetProperty(ref _unresolvedEmptyVisible, value); }

    public async Task OnPageLoadedAsync()
    {
        if (_connectionState != CoreConnectionState.Connected) return;
        await RefreshAsync();
    }

    private async Task RefreshAsync()
    {
        if (_connectionState != CoreConnectionState.Connected) return;
        if (_isLoading) return;
        _isLoading = true;
        RefreshDerived();
        try
        {
            var status = await _client.GetEmergencyStatusAsync();
            ApplyStatus(status);
            _errorMessage = string.Empty;
        }
        catch (IpcException ex)
        {
            _errorMessage = DescribeError(ex);
        }
        catch (Exception ex)
        {
            _errorMessage = "Unexpected error while assessing the incident state: " + ex.Message;
        }
        finally
        {
            _isLoading = false;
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

    private void ApplyStatus(EmergencyStatus status)
    {
        _hasStatus = true;
        LevelText = status.Level switch
        {
            IncidentLevel.Normal => "Normal",
            IncidentLevel.Watch => "Watch",
            IncidentLevel.Elevated => "Elevated",
            IncidentLevel.Critical => "Critical",
            _ => "Unknown",
        };
        TitleText = status.Title;
        SummaryText = status.Summary;
        GeneratedText = "Assessed: " + DefenderFormat.FormatUnixMs(status.GeneratedAtUnixMs)
            + $" · Defender overview {(status.OverviewAvailable ? "available" : "unavailable")}"
            + $" · threat snapshot {(status.ThreatsSnapshotLoaded ? "loaded" : "not loaded")}";
        HighVolumeVisible = status.HighVolume;
        HighVolumeText = status.HighVolumeNote ?? string.Empty;

        Signals.Clear();
        foreach (var signal in status.Signals)
        {
            Signals.Add(new IncidentSignalRow
            {
                Title = signal.Title,
                StatusText = signal.Status switch
                {
                    "ok" => "OK",
                    "warning" => "Warning",
                    "critical" => "Critical",
                    _ => "Unknown",
                },
                Detail = signal.Detail,
            });
        }

        Steps.Clear();
        foreach (var step in status.Steps)
        {
            Steps.Add(new CleanupStepRow
            {
                OrderText = step.Order > 0 ? step.Order.ToString() : "•",
                Title = step.Title,
                Detail = step.Detail,
                KindText = step.ActionKind switch
                {
                    "open_windows_security" => "Windows Security",
                    "open_threat_center" => "Threat Center",
                    "update_signatures" => "Smart Protection",
                    "scan_page" => "Scan page",
                    "load_threat_data" => "Threat Center",
                    "none" => "No action",
                    _ => step.ActionKind,
                },
            });
        }

        UnresolvedThreats.Clear();
        foreach (var threat in status.UnresolvedThreats)
        {
            var name = string.IsNullOrWhiteSpace(threat.ThreatName)
                ? $"Unknown threat (#{threat.ThreatId})"
                : threat.ThreatName;
            var detail = new List<string>();
            if (threat.IsActive) detail.Add("Active in Defender");
            if (threat.FailedDetections > 0) detail.Add($"{threat.FailedDetections} detection(s) with unsuccessful action");
            UnresolvedThreats.Add(new EmergencyUnresolvedRow
            {
                ThreatText = $"{name} (ID {threat.ThreatId})",
                StatusText = string.Join(" · ", detail),
                SeverityText = $"Severity: {SeverityText(threat.Severity)} ({threat.SeverityId}) · {threat.Detections} detection(s)",
            });
        }
        UnresolvedCountText = status.UnresolvedThreatsTotal > 0
            ? $"Showing {status.UnresolvedThreats.Count} of {status.UnresolvedThreatsTotal} unresolved threat(s)"
            : "No unresolved threats.";
        UnresolvedEmptyVisible = status.UnresolvedThreatsTotal == 0;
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
            _ = RefreshAsync();
            return;
        }
        _hasStatus = false;
        Signals.Clear();
        Steps.Clear();
        UnresolvedThreats.Clear();
        TitleText = state == CoreConnectionState.Disconnected ? "Core is not connected" : "Connecting to Core...";
        SummaryText = string.Empty;
        LevelText = "—";
        GeneratedText = string.Empty;
        HighVolumeVisible = false;
        _errorMessage = state == CoreConnectionState.Disconnected && !string.IsNullOrWhiteSpace(_connectionMessage)
            ? _connectionMessage!
            : string.Empty;
        RefreshDerived();
    }

    private void RefreshDerived()
    {
        foreach (var name in new[]
        {
            nameof(IsDisconnected), nameof(IsWaitingForCore), nameof(HasError), nameof(ErrorMessage),
            nameof(IsLoading), nameof(CanRefresh), nameof(ShowContent), nameof(ShowPlaceholder),
            nameof(LevelText), nameof(TitleText), nameof(SummaryText), nameof(GeneratedText),
            nameof(HighVolumeVisible), nameof(HighVolumeText), nameof(UnresolvedCountText), nameof(UnresolvedEmptyVisible),
        })
        {
            OnPropertyChanged(name);
        }
        RefreshCommand.NotifyCanExecuteChanged();
        ReconnectCommand.NotifyCanExecuteChanged();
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
        IpcErrorCodes.Timeout => "The incident assessment timed out. " + ex.Message,
        IpcErrorCodes.DefenderUnavailable => "Windows Defender is unavailable: " + ex.Message,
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
            _errorMessage = string.Empty;
        }
        catch (Exception ex)
        {
            _errorMessage = "Could not open Windows Security: " + ex.Message;
        }
        RefreshDerived();
    }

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
