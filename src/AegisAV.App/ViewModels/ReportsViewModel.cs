using System.ComponentModel;
using System.Runtime.CompilerServices;
using AegisAV.App.Services;
using AegisAV.Contracts.Ipc;
using AegisAV.Contracts.Models;
using CommunityToolkit.Mvvm.Input;
using Microsoft.UI.Dispatching;

namespace AegisAV.App.ViewModels;

public sealed class ReportsViewModel : INotifyPropertyChanged, IDisposable
{
    private readonly ICoreClient _client;
    private readonly DispatcherQueue _dispatcher;
    private bool _disposed;

    private CoreConnectionState _connectionState;
    private string? _connectionMessage;
    private string _errorMessage = string.Empty;
    private string _statusMessage = string.Empty;
    private bool _isGenerating;
    private bool _isLoadingDiagnostics;
    private bool _hasDiagnostics;
    private string _diagnosticsText = string.Empty;
    private bool _hasReport;
    private string _reportContent = string.Empty;
    private string _reportInfo = string.Empty;
    private string _reportFormat = string.Empty;
    private string _suggestedFileName = "aegisav-report.md";
    private string _suggestedExtension = "md";

    public ReportsViewModel(ICoreClient client, DispatcherQueue dispatcher)
    {
        _client = client;
        _dispatcher = dispatcher;
        _connectionState = client.State;
        _connectionMessage = client.LastError;
        GenerateMarkdownCommand = new AsyncRelayCommand(() => GenerateAsync("markdown"), () => CanGenerate);
        GenerateJsonCommand = new AsyncRelayCommand(() => GenerateAsync("json"), () => CanGenerate);
        RefreshDiagnosticsCommand = new AsyncRelayCommand(LoadDiagnosticsAsync, () => CanRefreshDiagnostics);
        ReconnectCommand = new AsyncRelayCommand(ReconnectAsync);
        _client.StateChanged += OnStateChanged;
        RefreshDerived();
    }

    public IAsyncRelayCommand GenerateMarkdownCommand { get; }
    public IAsyncRelayCommand GenerateJsonCommand { get; }
    public IAsyncRelayCommand RefreshDiagnosticsCommand { get; }
    public IAsyncRelayCommand ReconnectCommand { get; }
    public event PropertyChangedEventHandler? PropertyChanged;

    public bool IsDisconnected => _connectionState == CoreConnectionState.Disconnected;
    public bool IsWaitingForCore => _connectionState is CoreConnectionState.Starting or CoreConnectionState.Restarting;
    public bool HasError => !string.IsNullOrEmpty(_errorMessage);
    public string ErrorMessage => _errorMessage;
    public bool HasStatus => !string.IsNullOrEmpty(_statusMessage);
    public string StatusMessage => _statusMessage;
    public bool IsGenerating => _isGenerating;
    public bool CanGenerate => _connectionState == CoreConnectionState.Connected && !_isGenerating;
    public bool IsLoadingDiagnostics => _isLoadingDiagnostics;
    public bool CanRefreshDiagnostics => _connectionState == CoreConnectionState.Connected && !_isLoadingDiagnostics;
    public bool HasDiagnostics => _hasDiagnostics;
    public string DiagnosticsText => _diagnosticsText;
    public bool HasReport => _hasReport;
    public string ReportContent => _reportContent;
    public string ReportInfo => _reportInfo;
    public string ReportFormat => _reportFormat;
    public string SuggestedFileName => _suggestedFileName;
    public string SuggestedExtension => _suggestedExtension;

    public async Task OnPageLoadedAsync()
    {
        if (_connectionState != CoreConnectionState.Connected) return;
        await LoadDiagnosticsAsync();
    }

    public void SetStatus(string message)
    {
        _statusMessage = message;
        _errorMessage = string.Empty;
        OnPropertyChanged(nameof(StatusMessage));
        OnPropertyChanged(nameof(HasStatus));
        OnPropertyChanged(nameof(ErrorMessage));
        OnPropertyChanged(nameof(HasError));
    }

    public void SetError(string message)
    {
        _errorMessage = message;
        _statusMessage = string.Empty;
        OnPropertyChanged(nameof(ErrorMessage));
        OnPropertyChanged(nameof(HasError));
        OnPropertyChanged(nameof(StatusMessage));
        OnPropertyChanged(nameof(HasStatus));
    }

    private async Task GenerateAsync(string format)
    {
        if (!CanGenerate) return;
        _isGenerating = true;
        _statusMessage = string.Empty;
        _errorMessage = string.Empty;
        RefreshDerived();
        try
        {
            var document = await _client.GenerateReportAsync(format);
            _reportContent = document.Content;
            _reportFormat = document.Format;
            _suggestedFileName = document.SuggestedFileName;
            _suggestedExtension = document.FileExtension;
            _reportInfo = $"{document.Format} · {document.Content.Length} characters · generated {DefenderFormat.FormatUnixMs(document.GeneratedAtUnixMs)}";
            _hasReport = true;
            OnPropertyChanged(nameof(ReportContent));
            OnPropertyChanged(nameof(ReportInfo));
            OnPropertyChanged(nameof(ReportFormat));
            OnPropertyChanged(nameof(SuggestedFileName));
            OnPropertyChanged(nameof(SuggestedExtension));
            OnPropertyChanged(nameof(HasReport));
        }
        catch (IpcException ex)
        {
            _errorMessage = DescribeError(ex);
        }
        catch (Exception ex)
        {
            _errorMessage = "Unexpected error while generating the report: " + ex.Message;
        }
        finally
        {
            _isGenerating = false;
            RefreshDerived();
        }
    }

    private async Task LoadDiagnosticsAsync()
    {
        if (_connectionState != CoreConnectionState.Connected) return;
        if (_isLoadingDiagnostics) return;
        _isLoadingDiagnostics = true;
        RefreshDerived();
        try
        {
            var diag = await _client.GetDiagnosticsAsync();
            var lines = new List<string>
            {
                $"Core: {diag.CoreVersion} · protocol {diag.ProtocolVersion} · PID {diag.Pid}",
                $"Uptime: {diag.UptimeMs} ms",
                "Local database: " + (diag.DatabaseSizeBytes is ulong size ? $"{size} bytes" : "unknown size"),
                $"Rows: scans {diag.ScanRuns} · threats {diag.ThreatRecords} · detections {diag.DetectionRecords} · actions {diag.ActionRecords} · active startup isolations {diag.ActiveStartupIsolations}",
                $"Threat snapshot: {(diag.ThreatsSnapshotLoaded ? "loaded" : "not loaded")} · last refresh: {diag.LastThreatRefreshState.ToString().ToLowerInvariant()}"
                    + (diag.LastThreatRefreshDurationMs is long duration ? $" ({duration} ms)" : string.Empty),
                "Collected: " + DefenderFormat.FormatUnixMs(diag.GeneratedAtUnixMs),
            };
            _diagnosticsText = string.Join("\n", lines);
            _hasDiagnostics = true;
            _errorMessage = string.Empty;
        }
        catch (IpcException ex)
        {
            _errorMessage = DescribeError(ex);
        }
        catch (Exception ex)
        {
            _errorMessage = "Unexpected error while reading diagnostics: " + ex.Message;
        }
        finally
        {
            _isLoadingDiagnostics = false;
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
            _ = LoadDiagnosticsAsync();
            return;
        }
        _errorMessage = state == CoreConnectionState.Disconnected && !string.IsNullOrWhiteSpace(_connectionMessage) ? _connectionMessage! : string.Empty;
        RefreshDerived();
    }

    private void RefreshDerived()
    {
        foreach (var name in new[]
        {
            nameof(IsDisconnected), nameof(IsWaitingForCore), nameof(HasError), nameof(ErrorMessage),
            nameof(HasStatus), nameof(StatusMessage), nameof(IsGenerating), nameof(CanGenerate),
            nameof(IsLoadingDiagnostics), nameof(CanRefreshDiagnostics), nameof(HasDiagnostics),
            nameof(DiagnosticsText), nameof(HasReport), nameof(ReportContent), nameof(ReportInfo),
            nameof(ReportFormat), nameof(SuggestedFileName), nameof(SuggestedExtension),
        }) OnPropertyChanged(name);
        GenerateMarkdownCommand.NotifyCanExecuteChanged();
        GenerateJsonCommand.NotifyCanExecuteChanged();
        RefreshDiagnosticsCommand.NotifyCanExecuteChanged();
        ReconnectCommand.NotifyCanExecuteChanged();
    }

    private static string DescribeError(IpcException ex) => ex.Code switch
    {
        IpcErrorCodes.Timeout => "The report request timed out. " + ex.Message,
        IpcErrorCodes.CoreDisconnected => "The Core process is not connected: " + ex.Message,
        IpcErrorCodes.StorageUnavailable => "Local storage is unavailable: " + ex.Message,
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
}
