using AegisAV.App.ViewModels;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace AegisAV.App.Views;

public sealed partial class ScanPage : Page
{
    public ScanPage(ScanViewModel viewModel)
    {
        ViewModel = viewModel;
        InitializeComponent();
        Unloaded += Page_Unloaded;
    }

    public ScanViewModel ViewModel { get; }

    private void Page_Unloaded(object sender, RoutedEventArgs e) => ViewModel.OnPageUnloaded();

    private async void Page_Loaded(object sender, RoutedEventArgs e)
    {
        try
        {
            await ViewModel.OnPageLoadedAsync();
        }
        catch (Exception ex)
        {
            System.Diagnostics.Debug.WriteLine($"ScanPage: load failed: {ex.Message}");
        }
    }

    private async void StartQuickButton_Click(object sender, RoutedEventArgs e)
    {
        if (!ViewModel.CanStartQuick) return;
        var confirmed = await ConfirmAsync(
            "Start Quick Scan?",
            "Windows Defender will run a Quick Scan, which checks common locations where malware commonly starts. Duration varies; this usually takes minutes.\n\n" +
            "Windows will show a UAC elevation prompt because Defender scan control requires administrator privileges. AegisAV does not run as administrator and stores no admin rights.\n\n" +
            "Defender performs the scan with its current settings. AegisAV changes no Defender settings and deletes nothing. The scan continues even if AegisAV is closed.",
            "Continue");
        if (confirmed)
        {
            await ViewModel.StartQuickAsync();
        }
    }

    private async void StartFullButton_Click(object sender, RoutedEventArgs e)
    {
        if (!ViewModel.CanStartFull) return;
        var confirmed = await ConfirmAsync(
            "Start Full Scan?",
            "Windows Defender will run a Full Scan, which checks all files and running programs. A full scan can take hours.\n\n" +
            "Windows will show a UAC elevation prompt because Defender scan control requires administrator privileges. AegisAV does not run as administrator and stores no admin rights.\n\n" +
            "Defender performs the scan with its current settings. AegisAV changes no Defender settings and deletes nothing. The scan continues even if AegisAV is closed.",
            "Continue");
        if (confirmed)
        {
            await ViewModel.StartFullAsync();
        }
    }

    private async void CancelButton_Click(object sender, RoutedEventArgs e)
    {
        if (!ViewModel.CanCancel) return;
        var confirmed = await ConfirmAsync(
            "Cancel the running scan?",
            "AegisAV will ask Windows for administrator approval (UAC) and request Defender to cancel the scan.\n\n" +
            "Cancellation is best-effort: the scan may finish before the request takes effect. No Defender settings are changed and nothing is deleted.",
            "Request cancellation");
        if (confirmed)
        {
            await ViewModel.CancelAsync();
        }
    }

    private async Task<bool> ConfirmAsync(string title, string message, string primaryText)
    {
        var dialog = new ContentDialog
        {
            XamlRoot = XamlRoot,
            RequestedTheme = ActualTheme,
            Title = title,
            Content = new TextBlock
            {
                Text = message,
                TextWrapping = TextWrapping.Wrap,
                MaxWidth = 460,
            },
            PrimaryButtonText = primaryText,
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Close,
        };
        return await dialog.ShowAsync() == ContentDialogResult.Primary;
    }
}
