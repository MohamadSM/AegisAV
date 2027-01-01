using System.IO;
using AegisAV.App.Services;
using Microsoft.UI.Xaml;

namespace AegisAV.App;

public partial class App : Application
{
    private MainWindow? _window;
    private CoreClient? _coreClient;

    /// <summary>Main window handle source for pickers and interop (set on launch).</summary>
    public static Window? MainWindow { get; private set; }

    public App()
    {
        InitializeComponent();
    }

    protected override void OnLaunched(LaunchActivatedEventArgs args)
    {
        var options = new CoreClientOptions
        {
            CoreExecutablePath = Path.Combine(AppContext.BaseDirectory, "core", "aegis-core.exe"),
        };
        _coreClient = new CoreClient(options);
        _window = new MainWindow(_coreClient);
        MainWindow = _window;
        _window.Closed += OnWindowClosed;
        _window.Activate();
    }

    private void OnWindowClosed(object sender, WindowEventArgs args)
    {
        try
        {
            _coreClient?.StopAsync().Wait(TimeSpan.FromMilliseconds(2000));
        }
        catch
        {
            // The window is closing; there is no surface left to report errors to.
        }
    }
}
