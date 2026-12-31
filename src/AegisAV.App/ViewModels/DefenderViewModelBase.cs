using System.ComponentModel;
using System.Runtime.CompilerServices;
using AegisAV.App.Services;
using AegisAV.Contracts.Models;
using CommunityToolkit.Mvvm.Input;
using Microsoft.UI.Dispatching;

namespace AegisAV.App.ViewModels;

public abstract class DefenderViewModelBase : INotifyPropertyChanged
{
    private readonly DispatcherQueue _dispatcher;

    protected DefenderViewModelBase(DefenderStore store, DispatcherQueue dispatcher)
    {
        Store = store;
        _dispatcher = dispatcher;
        RefreshCommand = new AsyncRelayCommand(RefreshAsync, () => CanRefresh);
        ReconnectCommand = new AsyncRelayCommand(ReconnectAsync);
        Store.Changed += OnStoreChanged;
    }

    protected DefenderStore Store { get; }
    public IAsyncRelayCommand RefreshCommand { get; }
    public IAsyncRelayCommand ReconnectCommand { get; }
    public event PropertyChangedEventHandler? PropertyChanged;

    public bool IsLoading => Store.IsLoading;
    public bool HasOverview => Store.Overview is not null;
    public bool HasError => Store.HasError;
    public string ErrorMessage => Store.ErrorMessage ?? string.Empty;
    public bool IsDisconnected => Store.ConnectionState == CoreConnectionState.Disconnected;
    public bool IsWaitingForCore => Store.ConnectionState is CoreConnectionState.Starting or CoreConnectionState.Restarting;
    public bool CanRefresh => Store.ConnectionState == CoreConnectionState.Connected && !Store.IsLoading;
    public string ConnectionStateText => Store.ConnectionState switch
    {
        CoreConnectionState.Connected => "Connected",
        CoreConnectionState.Starting => "Starting",
        CoreConnectionState.Restarting => "Restarting",
        _ => "Disconnected",
    };
    public string CoreDetailsText => Store.CoreDetailsText;

    protected DefenderOverview? Overview => Store.Overview;

    protected virtual void OnStoreUpdated()
    {
    }

    private async Task RefreshAsync() => await Store.RefreshAsync(forceRefresh: true);

    private async Task ReconnectAsync() => await Store.ReconnectAsync();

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
        OnPropertyChanged(nameof(IsLoading));
        OnPropertyChanged(nameof(HasOverview));
        OnPropertyChanged(nameof(HasError));
        OnPropertyChanged(nameof(ErrorMessage));
        OnPropertyChanged(nameof(IsDisconnected));
        OnPropertyChanged(nameof(IsWaitingForCore));
        OnPropertyChanged(nameof(CanRefresh));
        OnPropertyChanged(nameof(ConnectionStateText));
        OnPropertyChanged(nameof(CoreDetailsText));
        RefreshCommand.NotifyCanExecuteChanged();
        ReconnectCommand.NotifyCanExecuteChanged();
        OnStoreUpdated();
    }

    protected void OnPropertyChanged([CallerMemberName] string? propertyName = null) =>
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));

    protected bool SetProperty<T>(ref T field, T value, [CallerMemberName] string? propertyName = null)
    {
        if (EqualityComparer<T>.Default.Equals(field, value)) return false;
        field = value;
        OnPropertyChanged(propertyName);
        return true;
    }
}
