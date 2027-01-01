using AegisAV.App.ViewModels;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace AegisAV.App.Views;

public sealed partial class ApplicationRecoveryPage : Page
{
    public ApplicationRecoveryPage(ApplicationRecoveryViewModel viewModel)
    {
        ViewModel = viewModel;
        InitializeComponent();
    }

    public ApplicationRecoveryViewModel ViewModel { get; }

    public Action<string>? NavigateRequested { get; set; }

    private async void Page_Loaded(object sender, RoutedEventArgs e)
    {
        try { await ViewModel.OnPageLoadedAsync(); }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine($"ApplicationRecoveryPage: load failed: {ex.Message}"); }
    }

    private void OpenThreats_Click(object sender, RoutedEventArgs e) => NavigateRequested?.Invoke("threats");

    private void OpenRecoverySmart_Click(object sender, RoutedEventArgs e) => NavigateRequested?.Invoke("smart");
}
