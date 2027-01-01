using AegisAV.App.ViewModels;
using AegisAV.Contracts.Models;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace AegisAV.App.Views;

public sealed partial class SettingsPage : Page
{
    private bool _initialized;
    private bool _updatingSelection;

    public SettingsPage(SettingsViewModel viewModel)
    {
        ViewModel = viewModel;
        InitializeComponent();
        Loaded += OnLoaded;
    }

    public SettingsViewModel ViewModel { get; }

    public Action<string>? NavigateRequested { get; set; }

    private void OpenReports_Click(object sender, RoutedEventArgs e) => NavigateRequested?.Invoke("reports");

    private void OpenActions_Click(object sender, RoutedEventArgs e) => NavigateRequested?.Invoke("actions");

    private async void OnLoaded(object sender, RoutedEventArgs e)
    {
        await ViewModel.LoadAsync();
        _updatingSelection = true;
        try
        {
            ThemeSelector.SelectedIndex = ViewModel.CurrentTheme switch
            {
                AppTheme.Light => 1,
                AppTheme.Dark => 2,
                _ => 0,
            };
        }
        finally
        {
            _updatingSelection = false;
            _initialized = true;
        }
    }

    private async void ThemeSelector_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!_initialized || _updatingSelection || ThemeSelector.SelectedIndex < 0)
        {
            return;
        }

        var theme = ThemeSelector.SelectedIndex switch
        {
            1 => AppTheme.Light,
            2 => AppTheme.Dark,
            _ => AppTheme.System,
        };
        await ViewModel.SelectThemeAsync(theme);
    }
}
