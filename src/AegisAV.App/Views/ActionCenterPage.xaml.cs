using AegisAV.App.ViewModels;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace AegisAV.App.Views;

public sealed partial class ActionCenterPage : Page
{
    public ActionCenterPage(ActionCenterViewModel viewModel)
    {
        ViewModel = viewModel;
        InitializeComponent();
    }

    public ActionCenterViewModel ViewModel { get; }

    private async void Page_Loaded(object sender, RoutedEventArgs e)
    {
        try
        {
            await ViewModel.OnPageLoadedAsync();
        }
        catch (Exception ex)
        {
            System.Diagnostics.Debug.WriteLine($"ActionCenterPage: load failed: {ex.Message}");
        }
    }
}
