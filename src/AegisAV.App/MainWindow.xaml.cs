using AegisAV.App.Services;
using AegisAV.App.ViewModels;
using AegisAV.App.Views;
using Microsoft.UI.Composition.SystemBackdrops;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;

namespace AegisAV.App;

public sealed partial class MainWindow : Window
{
    private readonly ICoreClient _coreClient;
    private readonly DashboardPage _dashboardPage;
    private readonly ProtectionPage _protectionPage;
    private readonly ScanPage _scanPage;
    private readonly UpdatesPage _updatesPage;
    private readonly SettingsPage _settingsPage;
    private readonly ScanStore _scanStore;

    public MainWindow(ICoreClient coreClient)
    {
        _coreClient = coreClient;
        Title = "AegisAV";
        InitializeComponent();
        ConfigureWindow();

        var themeService = new ThemeService(RootGrid, AppWindow.TitleBar);
        var defenderStore = new DefenderStore(coreClient, DispatcherQueue);
        _scanStore = new ScanStore(coreClient, defenderStore, DispatcherQueue);
        var dashboardViewModel = new DashboardViewModel(defenderStore, DispatcherQueue);
        var protectionViewModel = new ProtectionViewModel(defenderStore, DispatcherQueue);
        var scanViewModel = new ScanViewModel(_scanStore, coreClient, DispatcherQueue);
        var updatesViewModel = new UpdatesViewModel(defenderStore, DispatcherQueue);
        var settingsViewModel = new SettingsViewModel(coreClient, themeService);
        _dashboardPage = new DashboardPage(dashboardViewModel);
        _protectionPage = new ProtectionPage(protectionViewModel);
        _scanPage = new ScanPage(scanViewModel);
        _updatesPage = new UpdatesPage(updatesViewModel);
        _settingsPage = new SettingsPage(settingsViewModel);

        NavView.SelectedItem = DashboardItem;
        ContentFrame.Content = _dashboardPage;

        RootGrid.Loaded += OnLoaded;
        Closed += (_, _) =>
        {
            _scanStore.Dispose();
            defenderStore.Dispose();
        };
    }

    private void ConfigureWindow()
    {
        if (MicaController.IsSupported())
        {
            SystemBackdrop = new MicaBackdrop();
        }
        else
        {
            BackdropFallback.Visibility = Visibility.Visible;
        }

        var titleBar = AppWindow.TitleBar;
        titleBar.ButtonBackgroundColor = Microsoft.UI.Colors.Transparent;
        titleBar.ButtonInactiveBackgroundColor = Microsoft.UI.Colors.Transparent;

        ExtendsContentIntoTitleBar = true;
        SetTitleBar(AppTitleBar);

        var workArea = DisplayArea.GetFromWindowId(AppWindow.Id, DisplayAreaFallback.Primary).WorkArea;
        var width = Math.Min(1100, workArea.Width - 80);
        var height = Math.Min(720, workArea.Height - 80);
        AppWindow.Resize(new Windows.Graphics.SizeInt32(width, height));
        AppWindow.Move(new Windows.Graphics.PointInt32(
            workArea.X + (workArea.Width - width) / 2,
            workArea.Y + (workArea.Height - height) / 2));
    }

    private async void OnLoaded(object sender, RoutedEventArgs e)
    {
        RootGrid.Loaded -= OnLoaded;
        try
        {
            await _coreClient.StartAsync();
        }
        catch (Exception ex)
        {
            System.Diagnostics.Debug.WriteLine($"MainWindow: failed to start Core: {ex.Message}");
        }
    }

    private void NavView_SelectionChanged(NavigationView sender, NavigationViewSelectionChangedEventArgs args)
    {
        if (args.SelectedItemContainer is not NavigationViewItem item)
        {
            return;
        }

        switch (item.Tag as string)
        {
            case "dashboard":
                ContentFrame.Content = _dashboardPage;
                break;
            case "protection":
                ContentFrame.Content = _protectionPage;
                break;
            case "scan":
                ContentFrame.Content = _scanPage;
                break;
            case "updates":
                ContentFrame.Content = _updatesPage;
                break;
            case "settings":
                ContentFrame.Content = _settingsPage;
                break;
        }
    }
}
