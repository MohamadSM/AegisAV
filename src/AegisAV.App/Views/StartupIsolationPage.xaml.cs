using AegisAV.App.ViewModels;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace AegisAV.App.Views;

public sealed partial class StartupIsolationPage : Page
{
    public StartupIsolationPage(StartupIsolationViewModel viewModel)
    {
        ViewModel = viewModel;
        InitializeComponent();
    }

    public StartupIsolationViewModel ViewModel { get; }

    private async void Page_Loaded(object sender, RoutedEventArgs e)
    {
        try { await ViewModel.OnPageLoadedAsync(); }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine($"StartupIsolationPage: load failed: {ex.Message}"); }
    }

    private async void Disable_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not FrameworkElement { Tag: string id }) return;
        var row = ViewModel.Entries.FirstOrDefault(x => x.Id == id);
        if (row is null) return;
        var confirmed = await ConfirmAsync(
            "Disable this startup entry?",
            $"Entry: {row.Name}\nCommand: {row.Command}\n\n" +
            "AegisAV will isolate this user-level startup entry: a Run value is removed from HKCU Run with its exact data stored as a backup, or a Startup-folder file is moved into AegisAV's local backup folder.\n\n" +
            "Nothing is deleted and the change is reversible at any time with Restore. It affects future sign-ins only; already running programs are not stopped. No administrator approval is needed.",
            "Disable (isolate)");
        if (confirmed) await ViewModel.DisableAsync(id);
    }

    private async void Restore_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not FrameworkElement { Tag: string id }) return;
        var row = ViewModel.Entries.FirstOrDefault(x => x.Id == id);
        if (row is null) return;
        var confirmed = await ConfirmAsync(
            "Restore this startup entry?",
            $"Entry: {row.Name}\n\n" +
            "AegisAV will put the original Run value (or the backed-up Startup-folder file) back exactly as it was. If an entry with the same name already exists, AegisAV refuses to overwrite it.",
            "Restore exactly");
        if (confirmed) await ViewModel.RestoreAsync(id);
    }

    private async Task<bool> ConfirmAsync(string title, string message, string primaryText)
    {
        var dialog = new ContentDialog
        {
            XamlRoot = XamlRoot,
            RequestedTheme = ActualTheme,
            Title = title,
            Content = new TextBlock { Text = message, TextWrapping = TextWrapping.Wrap, MaxWidth = 460 },
            PrimaryButtonText = primaryText,
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Close,
        };
        return await dialog.ShowAsync() == ContentDialogResult.Primary;
    }
}
