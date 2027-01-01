using AegisAV.App.ViewModels;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace AegisAV.App.Views;

public sealed partial class ThreatCenterPage : Page
{
    public ThreatCenterPage(ThreatCenterViewModel viewModel)
    {
        ViewModel = viewModel;
        InitializeComponent();
    }

    public ThreatCenterViewModel ViewModel { get; }

    private async void Page_Loaded(object sender, RoutedEventArgs e)
    {
        try
        {
            await ViewModel.OnPageLoadedAsync();
        }
        catch (Exception ex)
        {
            System.Diagnostics.Debug.WriteLine($"ThreatCenterPage: load failed: {ex.Message}");
        }
    }

    private void OnlyActive_Changed(object sender, RoutedEventArgs e)
    {
        ViewModel.OnlyActiveThreats = OnlyActiveCheckBox.IsChecked == true;
    }

    private async void ViewDetections_Click(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement { Tag: long threatId })
        {
            await ViewModel.ShowDetectionsForThreatAsync(threatId);
        }
    }
}
