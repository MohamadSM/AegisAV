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
    private readonly ThreatCenterPage _threatCenterPage;
    private readonly SmartProtectionPage _smartProtectionPage;
    private readonly EmergencyCleanupPage _emergencyCleanupPage;
    private readonly ApplicationRecoveryPage _applicationRecoveryPage;
    private readonly StartupIsolationPage _startupIsolationPage;
    private readonly ActionCenterPage _actionCenterPage;
    private readonly HistoryPage _historyPage;
    private readonly ReportsPage _reportsPage;
    private readonly UpdatesPage _updatesPage;
    private readonly SettingsPage _settingsPage;
    private readonly ScanStore _scanStore;
    private readonly ThreatCenterViewModel _threatCenterViewModel;
    private readonly SmartProtectionViewModel _smartProtectionViewModel;
    private readonly EmergencyCleanupViewModel _emergencyCleanupViewModel;
    private readonly ApplicationRecoveryViewModel _applicationRecoveryViewModel;
    private readonly StartupIsolationViewModel _startupIsolationViewModel;
    private readonly ActionCenterViewModel _actionCenterViewModel;
    private readonly HistoryViewModel _historyViewModel;
    private readonly ReportsViewModel _reportsViewModel;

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
        _threatCenterViewModel = new ThreatCenterViewModel(coreClient, DispatcherQueue);
        _smartProtectionViewModel = new SmartProtectionViewModel(coreClient, defenderStore, DispatcherQueue);
        _emergencyCleanupViewModel = new EmergencyCleanupViewModel(coreClient, DispatcherQueue);
        _applicationRecoveryViewModel = new ApplicationRecoveryViewModel(coreClient, DispatcherQueue);
        _startupIsolationViewModel = new StartupIsolationViewModel(coreClient, DispatcherQueue);
        _actionCenterViewModel = new ActionCenterViewModel(coreClient, DispatcherQueue);
        _historyViewModel = new HistoryViewModel(coreClient, DispatcherQueue);
        _reportsViewModel = new ReportsViewModel(coreClient, DispatcherQueue);
        var updatesViewModel = new UpdatesViewModel(defenderStore, DispatcherQueue);
        var settingsViewModel = new SettingsViewModel(coreClient, themeService);
        _dashboardPage = new DashboardPage(dashboardViewModel);
        _protectionPage = new ProtectionPage(protectionViewModel);
        _scanPage = new ScanPage(scanViewModel);
        _threatCenterPage = new ThreatCenterPage(_threatCenterViewModel);
        _smartProtectionPage = new SmartProtectionPage(_smartProtectionViewModel);
        _smartProtectionPage.NavigateRequested = NavigateTo;
        _emergencyCleanupPage = new EmergencyCleanupPage(_emergencyCleanupViewModel);
        _emergencyCleanupPage.NavigateRequested = NavigateTo;
        _applicationRecoveryPage = new ApplicationRecoveryPage(_applicationRecoveryViewModel);
        _applicationRecoveryPage.NavigateRequested = NavigateTo;
        _startupIsolationPage = new StartupIsolationPage(_startupIsolationViewModel);
        _actionCenterPage = new ActionCenterPage(_actionCenterViewModel);
        _historyPage = new HistoryPage(_historyViewModel);
        _reportsPage = new ReportsPage(_reportsViewModel);
        _updatesPage = new UpdatesPage(updatesViewModel);
        _settingsPage = new SettingsPage(settingsViewModel);
        _settingsPage.NavigateRequested = NavigateTo;

        NavView.SelectedItem = DashboardItem;
        ContentFrame.Content = _dashboardPage;

        RootGrid.Loaded += OnLoaded;
        Closed += (_, _) =>
        {
            _scanStore.Dispose();
            _threatCenterViewModel.Dispose();
            _smartProtectionViewModel.Dispose();
            _emergencyCleanupViewModel.Dispose();
            _applicationRecoveryViewModel.Dispose();
            _startupIsolationViewModel.Dispose();
            _actionCenterViewModel.Dispose();
            _historyViewModel.Dispose();
            _reportsViewModel.Dispose();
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
            case "threats":
                ContentFrame.Content = _threatCenterPage;
                break;
            case "smart":
                ContentFrame.Content = _smartProtectionPage;
                break;
            case "emergency":
                ContentFrame.Content = _emergencyCleanupPage;
                break;
            case "recovery":
                ContentFrame.Content = _applicationRecoveryPage;
                break;
            case "startup":
                ContentFrame.Content = _startupIsolationPage;
                break;
            case "actions":
                ContentFrame.Content = _actionCenterPage;
                break;
            case "history":
                ContentFrame.Content = _historyPage;
                break;
            case "reports":
                ContentFrame.Content = _reportsPage;
                break;
            case "updates":
                ContentFrame.Content = _updatesPage;
                break;
            case "settings":
                ContentFrame.Content = _settingsPage;
                break;
        }
    }

    private void NavigateTo(string tag)
    {
        foreach (var item in NavView.MenuItems.OfType<NavigationViewItem>())
        {
            if (item.Tag as string == tag)
            {
                NavView.SelectedItem = item;
                return;
            }
        }
    }
}
