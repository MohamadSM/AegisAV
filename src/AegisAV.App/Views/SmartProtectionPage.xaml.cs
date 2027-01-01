using AegisAV.App.ViewModels;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace AegisAV.App.Views;

public sealed partial class SmartProtectionPage : Page
{
    public SmartProtectionPage(SmartProtectionViewModel viewModel)
    {
        ViewModel = viewModel;
        InitializeComponent();
    }

    public SmartProtectionViewModel ViewModel { get; }

    /// <summary>Set by MainWindow to navigate to another page by tag ("scan", "threats").</summary>
    public Action<string>? NavigateRequested { get; set; }

    private async void Page_Loaded(object sender, RoutedEventArgs e)
    {
        try
        {
            await ViewModel.OnPageLoadedAsync();
        }
        catch (Exception ex)
        {
            System.Diagnostics.Debug.WriteLine($"SmartProtectionPage: load failed: {ex.Message}");
        }
    }

    private void OpenScan_Click(object sender, RoutedEventArgs e) => NavigateRequested?.Invoke("scan");

    private void OpenThreats_Click(object sender, RoutedEventArgs e) => NavigateRequested?.Invoke("threats");

    private async void UpdateSignatures_Click(object sender, RoutedEventArgs e)
    {
        if (!ViewModel.CanRequestUpdate) return;
        var dialog = new ContentDialog
        {
            XamlRoot = XamlRoot,
            RequestedTheme = ActualTheme,
            Title = "Update Defender security intelligence?",
            Content = new TextBlock
            {
                Text = "AegisAV will ask Windows for administrator approval (UAC) and run Windows Defender's own signature update command (Update-MpSignature).\n\n" +
                       "Windows Defender downloads and applies security intelligence updates using its own configuration. AegisAV does not change Defender settings, update sources, or policies.\n\n" +
                       "When the command finishes, AegisAV re-reads Defender's signature version and update time and reports whether anything actually changed.",
                TextWrapping = TextWrapping.Wrap,
                MaxWidth = 460,
            },
            PrimaryButtonText = "Continue",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Close,
        };
        if (await dialog.ShowAsync() == ContentDialogResult.Primary)
        {
            await ViewModel.RequestUpdateAsync();
        }
    }
}
