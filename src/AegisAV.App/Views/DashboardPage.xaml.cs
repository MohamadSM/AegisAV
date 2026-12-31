using AegisAV.App.ViewModels;
using Microsoft.UI.Xaml.Controls;

namespace AegisAV.App.Views;

public sealed partial class DashboardPage : Page
{
    public DashboardPage(DashboardViewModel viewModel)
    {
        ViewModel = viewModel;
        InitializeComponent();
    }

    public DashboardViewModel ViewModel { get; }
}
