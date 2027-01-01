using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Runtime.CompilerServices;
using AegisAV.App.Services;
using AegisAV.Contracts.Ipc;
using AegisAV.Contracts.Models;
using CommunityToolkit.Mvvm.Input;
using Microsoft.UI.Dispatching;

namespace AegisAV.App.ViewModels;

public sealed class StartupEntryRow
{
    public string Id { get; init; } = string.Empty;
    public string Name { get; init; } = string.Empty;
    public string Command { get; init; } = string.Empty;
    public string LocationText { get; init; } = string.Empty;
    public string ScopeText { get; init; } = string.Empty;
    public string StateText { get; init; } = string.Empty;
    public bool CanDisable { get; init; }
    public bool CanRestore { get; init; }
}

public sealed class StartupIsolationViewModel : INotifyPropertyChanged, IDisposable
{
    private readonly ICoreClient _client;
    private readonly DispatcherQueue _dispatcher;
    private bool _disposed;
    private CoreConnectionState _connectionState;
    private string? _connectionMessage;
    private string _errorMessage = string.Empty;
    private string _controlErrorMessage = string.Empty;
    private bool _isLoading;
    private bool _isBusy;
    private string _countText = string.Empty;
    private string _limitationsNote = string.Empty;
    private bool _emptyVisible;
    private bool _hasInventory;

    public StartupIsolationViewModel(ICoreClient client, DispatcherQueue dispatcher)
    {
        _client = client;
        _dispatcher = dispatcher;
        _connectionState = client.State;
        _connectionMessage = client.LastError;
        RefreshCommand = new AsyncRelayCommand(RefreshAsync, () => CanRefresh);
        ReconnectCommand = new AsyncRelayCommand(ReconnectAsync);
        _client.StateChanged += OnStateChanged;
        RefreshDerived();
    }

    public ObservableCollection<StartupEntryRow> Entries { get; } = new();
    public IAsyncRelayCommand RefreshCommand { get; }
    public IAsyncRelayCommand ReconnectCommand { get; }
    public event PropertyChangedEventHandler? PropertyChanged;

    public bool IsDisconnected => _connectionState == CoreConnectionState.Disconnected;
    public bool IsWaitingForCore => _connectionState is CoreConnectionState.Starting or CoreConnectionState.Restarting;
    public bool HasError => !string.IsNullOrEmpty(_errorMessage);
    public string ErrorMessage => _errorMessage;
    public string ControlErrorMessage { get => _controlErrorMessage; private set { if (SetProperty(ref _controlErrorMessage, value)) OnPropertyChanged(nameof(HasControlError)); } }
    public bool HasControlError => !string.IsNullOrEmpty(_controlErrorMessage);
    public bool IsLoading => _isLoading;
    public bool CanRefresh => _connectionState == CoreConnectionState.Connected && !_isLoading && !_isBusy;
    public string CountText { get => _countText; private set => SetProperty(ref _countText, value); }
    public string LimitationsNote { get => _limitationsNote; private set => SetProperty(ref _limitationsNote, value); }
    public bool EmptyVisible { get => _emptyVisible; private set => SetProperty(ref _emptyVisible, value); }
    public bool ShowContent => _connectionState == CoreConnectionState.Connected && _hasInventory;
    public bool ShowPlaceholder => _connectionState == CoreConnectionState.Connected && !_hasInventory && !_isLoading;

    public async Task OnPageLoadedAsync()
    {
        if (_connectionState != CoreConnectionState.Connected) return;
        await RefreshAsync();
    }

    public async Task DisableAsync(string id)
    {
        if (_isBusy) return;
        _isBusy = true;
        ControlErrorMessage = string.Empty;
        RefreshDerived();
        try
        {
            var inventory = await _client.DisableStartupEntryAsync(id);
            ApplyInventory(inventory);
        }
        catch (IpcException ex)
        {
            ControlErrorMessage = DescribeError(ex);
        }
        catch (Exception ex)
        {
            ControlErrorMessage = "Unexpected error while disabling the startup entry: " + ex.Message;
        }
        finally
        {
            _isBusy = false;
            RefreshDerived();
        }
    }

    public async Task RestoreAsync(string id)
    {
        if (_isBusy) return;
        _isBusy = true;
        ControlErrorMessage = string.Empty;
        RefreshDerived();
        try
        {
            var inventory = await _client.RestoreStartupEntryAsync(id);
            ApplyInventory(inventory);
        }
        catch (IpcException ex)
        {
            ControlErrorMessage = DescribeError(ex);
        }
        catch (Exception ex)
        {
            ControlErrorMessage = "Unexpected error while restoring the startup entry: " + ex.Message;
        }
        finally
        {
            _isBusy = false;
            RefreshDerived();
        }
    }

    private async Task RefreshAsync()
    {
        if (_connectionState != CoreConnectionState.Connected) return;
        if (_isLoading) return;
        _isLoading = true;
        RefreshDerived();
        try
        {
            var inventory = await _client.GetStartupInventoryAsync();
            ApplyInventory(inventory);
            _errorMessage = string.Empty;
        }
        catch (IpcException ex)
        {
            _errorMessage = DescribeError(ex);
        }
        catch (Exception ex)
        {
            _errorMessage = "Unexpected error while reading startup entries: " + ex.Message;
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

    private void ApplyInventory(StartupInventory inventory)
    {
        _hasInventory = true;
        LimitationsNote = inventory.LimitationsNote;
        Entries.Clear();
        foreach (var entry in inventory.Entries)
        {
            Entries.Add(new StartupEntryRow
            {
                Id = entry.Id,
                Name = entry.Name,
                Command = entry.Command,
                LocationText = entry.Location switch
                {
                    "hkcu_run" => "HKCU Run key (user)",
                    "hklm_run" => "HKLM Run key (machine, read-only)",
                    "hklm_run_32" => "HKLM Run key 32-bit (machine, read-only)",
                    "user_startup_folder" => "User Startup folder",
                    "machine_startup_folder" => "All-users Startup folder (read-only)",
                    _ => entry.Location,
                },
                ScopeText = entry.Scope == "user" ? "User scope" : "Machine scope",
                StateText = entry.State == "isolated" ? "Isolated (restorable)" : "Active",
                CanDisable = entry.CanDisable,
                CanRestore = entry.CanRestore,
            });
        }
        var userCount = inventory.Entries.Count(e => e.Scope == "user");
        CountText = $"Showing {inventory.Entries.Count} startup entries ({userCount} user-level, {inventory.IsolatedCount} isolated by AegisAV)";
        EmptyVisible = inventory.Entries.Count == 0;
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
        _hasInventory = false;
        Entries.Clear();
        _errorMessage = state == CoreConnectionState.Disconnected && !string.IsNullOrWhiteSpace(_connectionMessage) ? _connectionMessage! : string.Empty;
        RefreshDerived();
    }

    private void RefreshDerived()
    {
        foreach (var name in new[]
        {
            nameof(IsDisconnected), nameof(IsWaitingForCore), nameof(HasError), nameof(ErrorMessage),
            nameof(HasControlError), nameof(ControlErrorMessage), nameof(IsLoading), nameof(CanRefresh),
            nameof(CountText), nameof(LimitationsNote), nameof(EmptyVisible), nameof(ShowContent), nameof(ShowPlaceholder),
        }) OnPropertyChanged(name);
        RefreshCommand.NotifyCanExecuteChanged();
        ReconnectCommand.NotifyCanExecuteChanged();
    }

    private static string DescribeError(IpcException ex) => ex.Code switch
    {
        IpcErrorCodes.Timeout => "The startup entries request timed out. " + ex.Message,
        IpcErrorCodes.CoreDisconnected => "The Core process is not connected: " + ex.Message,
        IpcErrorCodes.StorageUnavailable => "Startup isolation storage is unavailable: " + ex.Message,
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
