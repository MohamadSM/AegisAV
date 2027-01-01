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

public sealed class AffectedFileRow
{
    public string Path { get; init; } = string.Empty;
    public string ExistsText { get; init; } = string.Empty;
    public string SizeText { get; init; } = string.Empty;
    public string AppText { get; init; } = string.Empty;
    public string ThreatText { get; init; } = string.Empty;
}

public sealed class RecoveryNoteRow
{
    public string Text { get; init; } = string.Empty;
}

public sealed class AffectedAppRow
{
    public string Name { get; init; } = string.Empty;
    public string DetailText { get; init; } = string.Empty;
    public string IntegrityText { get; init; } = string.Empty;
    public string ThreatText { get; init; } = string.Empty;
}

public sealed class ApplicationRecoveryViewModel : INotifyPropertyChanged, IDisposable
{
    private readonly ICoreClient _client;
    private readonly DispatcherQueue _dispatcher;
    private bool _disposed;

    private CoreConnectionState _connectionState;
    private string? _connectionMessage;
    private string _errorMessage = string.Empty;
    private bool _isLoading;
    private bool _hasOverview;
    private string _summaryText = string.Empty;
    private string _generatedText = string.Empty;
    private bool _registryWarningVisible;
    private string _registryWarningText = string.Empty;
    private bool _notLoadedVisible;
    private bool _filesEmptyVisible;
    private bool _appsEmptyVisible;
    private string _filesCountText = string.Empty;
    private string _appsCountText = string.Empty;

    public ApplicationRecoveryViewModel(ICoreClient client, DispatcherQueue dispatcher)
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

    public ObservableCollection<AffectedAppRow> AffectedApps { get; } = new();
    public ObservableCollection<AffectedFileRow> AffectedFiles { get; } = new();
    public ObservableCollection<RecoveryNoteRow> Notes { get; } = new();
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
    public bool ShowContent => _connectionState == CoreConnectionState.Connected && _hasOverview;
    public bool ShowPlaceholder => _connectionState == CoreConnectionState.Connected && !_hasOverview && !_isLoading;
    public string SummaryText { get => _summaryText; private set => SetProperty(ref _summaryText, value); }
    public string GeneratedText { get => _generatedText; private set => SetProperty(ref _generatedText, value); }
    public bool RegistryWarningVisible { get => _registryWarningVisible; private set => SetProperty(ref _registryWarningVisible, value); }
    public string RegistryWarningText { get => _registryWarningText; private set => SetProperty(ref _registryWarningText, value); }
    public bool NotLoadedVisible { get => _notLoadedVisible; private set => SetProperty(ref _notLoadedVisible, value); }
    public bool FilesEmptyVisible { get => _filesEmptyVisible; private set => SetProperty(ref _filesEmptyVisible, value); }
    public bool AppsEmptyVisible { get => _appsEmptyVisible; private set => SetProperty(ref _appsEmptyVisible, value); }
    public string FilesCountText { get => _filesCountText; private set => SetProperty(ref _filesCountText, value); }
    public string AppsCountText { get => _appsCountText; private set => SetProperty(ref _appsCountText, value); }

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
            var overview = await _client.GetRecoveryOverviewAsync();
            ApplyOverview(overview);
            _errorMessage = string.Empty;
        }
        catch (IpcException ex)
        {
            _errorMessage = DescribeError(ex);
        }
        catch (Exception ex)
        {
            _errorMessage = "Unexpected error while analyzing affected files: " + ex.Message;
        }
        finally
        {
            _isLoading = false;
            RefreshDerived();
        }
    }

    private async Task ReconnectAsync()
    {
        try { await _client.ReconnectAsync(); }
        catch (Exception ex) { _errorMessage = "Could not reconnect to Core: " + ex.Message; RefreshDerived(); }
    }

    private void ApplyOverview(RecoveryOverview overview)
    {
        _hasOverview = true;
        SummaryText = $"Installed applications scanned: {overview.InstalledAppsScanned} · Affected files: {overview.AffectedFilesTotal} · Mapped apps: {overview.AffectedApps.Count}";
        GeneratedText = "Analyzed: " + DefenderFormat.FormatUnixMs(overview.GeneratedAtUnixMs)
            + $" · threat snapshot {(overview.ThreatsSnapshotLoaded ? "loaded" : "not loaded")}"
            + $" · registry {(overview.RegistryReadOk ? "readable" : "unavailable")}";
        RegistryWarningVisible = !overview.RegistryReadOk;
        RegistryWarningText = overview.RegistryError is null ? "Installed application data could not be read." : "Installed application data could not be read: " + overview.RegistryError;
        NotLoadedVisible = !overview.ThreatsSnapshotLoaded;

        AffectedApps.Clear();
        foreach (var app in overview.AffectedApps)
        {
            var detail = new List<string>();
            if (!string.IsNullOrWhiteSpace(app.Publisher)) detail.Add(app.Publisher!);
            if (!string.IsNullOrWhiteSpace(app.Version)) detail.Add("v" + app.Version);
            if (!string.IsNullOrWhiteSpace(app.InstallLocation)) detail.Add(app.InstallLocation!);
            AffectedApps.Add(new AffectedAppRow
            {
                Name = app.Name,
                DetailText = string.Join(" · ", detail),
                IntegrityText = $"{app.FilesPresent} present · {app.FilesMissing} missing of {app.AffectedFileCount} affected file(s)",
                ThreatText = "Threats: " + string.Join(", ", app.ThreatNames),
            });
        }
        AppsEmptyVisible = AffectedApps.Count == 0;
        AppsCountText = AffectedApps.Count > 0 ? $"Showing {AffectedApps.Count} mapped application(s)" : "No affected applications mapped.";

        AffectedFiles.Clear();
        foreach (var file in overview.AffectedFiles)
        {
            AffectedFiles.Add(new AffectedFileRow
            {
                Path = file.Path,
                ExistsText = file.Exists ? "File present" : "File missing",
                SizeText = file.SizeBytes is ulong size ? $"Size: {size} bytes" : "Size: unavailable",
                AppText = file.AppName is null ? "App: not mapped" : "App: " + file.AppName,
                ThreatText = $"Threats: {string.Join(", ", file.ThreatNames)} (IDs {string.Join(", ", file.ThreatIds)})",
            });
        }
        FilesEmptyVisible = AffectedFiles.Count == 0;
        FilesCountText = overview.AffectedFilesTotal > 0
            ? $"Showing {AffectedFiles.Count} of {overview.AffectedFilesTotal} affected file(s)"
            : "No affected files in the saved snapshot.";

        Notes.Clear();
        foreach (var note in overview.Notes)
        {
            Notes.Add(new RecoveryNoteRow { Text = note });
        }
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
            _ = RefreshAsync();
            return;
        }
        _hasOverview = false;
        AffectedApps.Clear();
        AffectedFiles.Clear();
        Notes.Clear();
        _errorMessage = state == CoreConnectionState.Disconnected && !string.IsNullOrWhiteSpace(_connectionMessage) ? _connectionMessage! : string.Empty;
        RefreshDerived();
    }

    private void RefreshDerived()
    {
        foreach (var name in new[]
        {
            nameof(IsDisconnected), nameof(IsWaitingForCore), nameof(HasError), nameof(ErrorMessage),
            nameof(IsLoading), nameof(CanRefresh), nameof(ShowContent), nameof(ShowPlaceholder),
            nameof(SummaryText), nameof(GeneratedText), nameof(RegistryWarningVisible), nameof(RegistryWarningText),
            nameof(NotLoadedVisible), nameof(FilesEmptyVisible), nameof(AppsEmptyVisible),
            nameof(FilesCountText), nameof(AppsCountText),
        }) OnPropertyChanged(name);
        RefreshCommand.NotifyCanExecuteChanged();
        ReconnectCommand.NotifyCanExecuteChanged();
    }

    private static string DescribeError(IpcException ex) => ex.Code switch
    {
        IpcErrorCodes.Timeout => "The affected-file analysis timed out. " + ex.Message,
        IpcErrorCodes.CoreDisconnected => "The Core process is not connected: " + ex.Message,
        IpcErrorCodes.StorageUnavailable => "Threat snapshot storage is unavailable: " + ex.Message,
        _ => ex.Message,
    };

    private void OpenWindowsSecurity()
    {
        try
        {
            Process.Start(new ProcessStartInfo { FileName = "windowsdefender://threat", UseShellExecute = true });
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
