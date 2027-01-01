using AegisAV.App.ViewModels;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace AegisAV.App.Views;

public sealed partial class EmergencyCleanupPage : Page
{
    public EmergencyCleanupPage(EmergencyCleanupViewModel viewModel)
    {
        ViewModel = viewModel;
        InitializeComponent();
    }

    public EmergencyCleanupViewModel ViewModel { get; }

    /// <summary>Set by MainWindow to navigate to another page by tag.</summary>
    public Action<string>? NavigateRequested { get; set; }

    private async void Page_Loaded(object sender, RoutedEventArgs e)
    {
        try
        {
            await ViewModel.OnPageLoadedAsync();
        }
        catch (Exception ex)
        {
            System.Diagnostics.Debug.WriteLine($"EmergencyCleanupPage: load failed: {ex.Message}");
        }
    }

    private void OpenThreats_Click(object sender, RoutedEventArgs e) => NavigateRequested?.Invoke("threats");

    private void OpenScan_Click(object sender, RoutedEventArgs e) => NavigateRequested?.Invoke("scan");

    private void OpenSmart_Click(object sender, RoutedEventArgs e) => NavigateRequested?.Invoke("smart");
}
