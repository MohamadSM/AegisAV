using AegisAV.App.ViewModels;
using Microsoft.UI.Xaml.Controls;

namespace AegisAV.App.Views;

public sealed partial class UpdatesPage : Page
{
    public UpdatesPage(UpdatesViewModel viewModel)
    {
        ViewModel = viewModel;
        InitializeComponent();
    }

    public UpdatesViewModel ViewModel { get; }
}
