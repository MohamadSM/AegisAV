using System.ComponentModel;
using System.Runtime.CompilerServices;
using AegisAV.App.Services;
using AegisAV.Contracts.Ipc;
using AegisAV.Contracts.Models;

namespace AegisAV.App.ViewModels;

public sealed class SettingsViewModel : INotifyPropertyChanged
{
    private readonly ICoreClient _coreClient;
    private readonly ThemeService _themeService;

    private bool _hasError;
    private string _errorMessage = string.Empty;
    private AppTheme _currentTheme = AppTheme.System;

    public SettingsViewModel(ICoreClient coreClient, ThemeService themeService)
    {
        _coreClient = coreClient;
        _themeService = themeService;
    }

    public event PropertyChangedEventHandler? PropertyChanged;

    public AppTheme CurrentTheme => _currentTheme;
    public bool HasError { get => _hasError; private set => SetProperty(ref _hasError, value); }
    public string ErrorMessage { get => _errorMessage; private set => SetProperty(ref _errorMessage, value); }

    public async Task LoadAsync()
    {
        if (_coreClient.State != CoreConnectionState.Connected)
        {
            HasError = true;
            ErrorMessage = "Core is not connected. The theme can be changed for this session, but it cannot be saved right now.";
            return;
        }

        try
        {
            var settings = await _coreClient.GetSettingsAsync();
            _currentTheme = settings.Theme;
            _themeService.Apply(settings.Theme);
            HasError = false;
            ErrorMessage = string.Empty;
            OnPropertyChanged(nameof(CurrentTheme));
        }
        catch (IpcException ex)
        {
            HasError = true;
            ErrorMessage = "Could not load settings: " + ex.Message;
        }
        catch (Exception ex)
        {
            HasError = true;
            ErrorMessage = "Could not load settings: " + ex.Message;
        }
    }

    public async Task SelectThemeAsync(AppTheme theme)
    {
        _currentTheme = theme;
        _themeService.Apply(theme);
        OnPropertyChanged(nameof(CurrentTheme));

        if (_coreClient.State != CoreConnectionState.Connected)
        {
            HasError = true;
            ErrorMessage = "Theme applied for this session, but Core is not connected so the preference was not saved.";
            return;
        }

        try
        {
            await _coreClient.SetThemeAsync(theme);
            HasError = false;
            ErrorMessage = string.Empty;
        }
        catch (Exception ex)
        {
            HasError = true;
            ErrorMessage = "Theme applied for this session, but saving the preference failed: " + ex.Message;
        }
    }

    private bool SetProperty<T>(ref T field, T value, [CallerMemberName] string? propertyName = null)
    {
        if (EqualityComparer<T>.Default.Equals(field, value)) return false;
        field = value;
        OnPropertyChanged(propertyName);
        return true;
    }

    private void OnPropertyChanged([CallerMemberName] string? propertyName = null) =>
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));
}
