using System.IO;
using AegisAV.App.ViewModels;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace AegisAV.App.Views;

public sealed partial class ReportsPage : Page
{
    public ReportsPage(ReportsViewModel viewModel)
    {
        ViewModel = viewModel;
        InitializeComponent();
    }

    public ReportsViewModel ViewModel { get; }

    private async void Page_Loaded(object sender, RoutedEventArgs e)
    {
        try { await ViewModel.OnPageLoadedAsync(); }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine($"ReportsPage: load failed: {ex.Message}"); }
    }

    private async void SaveReport_Click(object sender, RoutedEventArgs e)
    {
        if (!ViewModel.HasReport) return;
        try
        {
            var picker = new Windows.Storage.Pickers.FileSavePicker
            {
                SuggestedFileName = Path.GetFileNameWithoutExtension(ViewModel.SuggestedFileName),
            };
            var extension = ViewModel.SuggestedExtension == "json" ? "json" : "md";
            picker.FileTypeChoices.Add(
                extension == "json" ? "JSON report" : "Markdown report",
                new List<string> { "." + extension });
            var window = App.MainWindow;
            if (window is null)
            {
                ViewModel.SetError("Could not save the report: the main window is not available.");
                return;
            }
            var hwnd = WinRT.Interop.WindowNative.GetWindowHandle(window);
            WinRT.Interop.InitializeWithWindow.Initialize(picker, hwnd);
            var file = await picker.PickSaveFileAsync();
            if (file is not null)
            {
                await Windows.Storage.FileIO.WriteTextAsync(file, ViewModel.ReportContent);
                ViewModel.SetStatus("Report saved to " + file.Path);
            }
        }
        catch (Exception ex)
        {
            ViewModel.SetError("Could not save the report: " + ex.Message);
        }
    }

    private void CopyReport_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var package = new Windows.ApplicationModel.DataTransfer.DataPackage();
            package.SetText(ViewModel.ReportContent);
            Windows.ApplicationModel.DataTransfer.Clipboard.SetContent(package);
            ViewModel.SetStatus("Report copied to the clipboard.");
        }
        catch (Exception ex)
        {
            ViewModel.SetError("Could not copy the report: " + ex.Message);
        }
    }
}
