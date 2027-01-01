using AegisAV.App.ViewModels;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace AegisAV.App.Views;

public sealed partial class HistoryPage : Page
{
    public HistoryPage(HistoryViewModel viewModel)
    {
        ViewModel = viewModel;
        InitializeComponent();
    }

    public HistoryViewModel ViewModel { get; }

    private async void Page_Loaded(object sender, RoutedEventArgs e)
    {
        try { await ViewModel.OnPageLoadedAsync(); }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine($"HistoryPage: load failed: {ex.Message}"); }
    }
}
