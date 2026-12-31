using AegisAV.App.ViewModels;
using Microsoft.UI.Xaml.Controls;

namespace AegisAV.App.Views;

public sealed partial class ProtectionPage : Page
{
    public ProtectionPage(ProtectionViewModel viewModel)
    {
        ViewModel = viewModel;
        InitializeComponent();
    }

    public ProtectionViewModel ViewModel { get; }
}
