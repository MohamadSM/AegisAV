using System.Diagnostics;
using AegisAV.App.Services;
using AegisAV.Contracts.Models;
using CommunityToolkit.Mvvm.Input;
using Microsoft.UI.Dispatching;

namespace AegisAV.App.ViewModels;

public sealed class ProtectionViewModel : DefenderViewModelBase
{
    private string _headlineTitle = "Connecting to Core...";
    private string _headlineDetail = "Waiting for the AegisAV Core process.";
    private string _lastCheckedText = "Last checked: —";
    private string _engineServiceText = "—";
    private string _antivirusEngineText = "—";
    private string _runningModeText = "—";
    private string _antispywareText = "—";
    private string _onAccessText = "—";
    private string _engineText = "Engine: —";
    private string _platformText = "Platform: —";
    private string _realTimeText = "—";
    private string _behaviorMonitorText = "—";
    private string _ioavText = "—";
    private string _nisText = "—";
    private string _cloudProtectionText = "—";
    private string _cloudProtectionRawText = "MAPSReporting = —";
    private string _cloudBlockLevelText = "—";
    private string _cloudBlockLevelRawText = "CloudBlockLevel = —";
    private string _sampleSubmissionText = "—";
    private string _sampleSubmissionRawText = "SubmitSamplesConsent = —";
    private string _puaProtectionText = "—";
    private string _puaProtectionRawText = "PUAProtection = —";
    private string _networkProtectionText = "—";
    private string _networkProtectionRawText = "EnableNetworkProtection = —";
    private string _preferencesStatusText = "Defender preferences have not been read yet.";
    private string _tamperText = "—";
    private string _tamperSourceText = "Source: —";
    private string _signatureVersionText = "—";
    private string _signatureUpdatedText = "Updated: —";
    private string _actionErrorMessage = string.Empty;

    public ProtectionViewModel(DefenderStore store, DispatcherQueue dispatcher) : base(store, dispatcher)
    {
        OpenWindowsSecurityCommand = new RelayCommand(OpenWindowsSecurity);
        OnStoreUpdated();
    }

    public IRelayCommand OpenWindowsSecurityCommand { get; }

    public string HeadlineTitle { get => _headlineTitle; private set => SetProperty(ref _headlineTitle, value); }
    public string HeadlineDetail { get => _headlineDetail; private set => SetProperty(ref _headlineDetail, value); }
    public string LastCheckedText { get => _lastCheckedText; private set => SetProperty(ref _lastCheckedText, value); }
    public string EngineServiceText { get => _engineServiceText; private set => SetProperty(ref _engineServiceText, value); }
    public string AntivirusEngineText { get => _antivirusEngineText; private set => SetProperty(ref _antivirusEngineText, value); }
    public string RunningModeText { get => _runningModeText; private set => SetProperty(ref _runningModeText, value); }
    public string AntispywareText { get => _antispywareText; private set => SetProperty(ref _antispywareText, value); }
    public string OnAccessText { get => _onAccessText; private set => SetProperty(ref _onAccessText, value); }
    public string EngineText { get => _engineText; private set => SetProperty(ref _engineText, value); }
    public string PlatformText { get => _platformText; private set => SetProperty(ref _platformText, value); }
    public string RealTimeText { get => _realTimeText; private set => SetProperty(ref _realTimeText, value); }
    public string BehaviorMonitorText { get => _behaviorMonitorText; private set => SetProperty(ref _behaviorMonitorText, value); }
    public string IoavText { get => _ioavText; private set => SetProperty(ref _ioavText, value); }
    public string NisText { get => _nisText; private set => SetProperty(ref _nisText, value); }
    public string CloudProtectionText { get => _cloudProtectionText; private set => SetProperty(ref _cloudProtectionText, value); }
    public string CloudProtectionRawText { get => _cloudProtectionRawText; private set => SetProperty(ref _cloudProtectionRawText, value); }
    public string CloudBlockLevelText { get => _cloudBlockLevelText; private set => SetProperty(ref _cloudBlockLevelText, value); }
    public string CloudBlockLevelRawText { get => _cloudBlockLevelRawText; private set => SetProperty(ref _cloudBlockLevelRawText, value); }
    public string SampleSubmissionText { get => _sampleSubmissionText; private set => SetProperty(ref _sampleSubmissionText, value); }
    public string SampleSubmissionRawText { get => _sampleSubmissionRawText; private set => SetProperty(ref _sampleSubmissionRawText, value); }
    public string PuaProtectionText { get => _puaProtectionText; private set => SetProperty(ref _puaProtectionText, value); }
    public string PuaProtectionRawText { get => _puaProtectionRawText; private set => SetProperty(ref _puaProtectionRawText, value); }
    public string NetworkProtectionText { get => _networkProtectionText; private set => SetProperty(ref _networkProtectionText, value); }
    public string NetworkProtectionRawText { get => _networkProtectionRawText; private set => SetProperty(ref _networkProtectionRawText, value); }
    public string PreferencesStatusText { get => _preferencesStatusText; private set => SetProperty(ref _preferencesStatusText, value); }
    public string TamperText { get => _tamperText; private set => SetProperty(ref _tamperText, value); }
    public string TamperSourceText { get => _tamperSourceText; private set => SetProperty(ref _tamperSourceText, value); }
    public string SignatureVersionText { get => _signatureVersionText; private set => SetProperty(ref _signatureVersionText, value); }
    public string SignatureUpdatedText { get => _signatureUpdatedText; private set => SetProperty(ref _signatureUpdatedText, value); }

    public string ActionErrorMessage
    {
        get => _actionErrorMessage;
        private set
        {
            if (SetProperty(ref _actionErrorMessage, value)) OnPropertyChanged(nameof(HasActionError));
        }
    }

    public bool HasActionError => !string.IsNullOrEmpty(_actionErrorMessage);

    protected override void OnStoreUpdated()
    {
        if (Overview is { } overview)
        {
            ApplyOverview(overview);
            return;
        }

        ClearData();

        if (IsWaitingForCore)
        {
            HeadlineTitle = Store.ConnectionState == CoreConnectionState.Restarting
                ? "Restarting Core..."
                : "Starting Core...";
            HeadlineDetail = string.IsNullOrWhiteSpace(Store.ConnectionMessage)
                ? "Waiting for the AegisAV Core process."
                : Store.ConnectionMessage;
        }
        else if (IsDisconnected)
        {
            HeadlineTitle = "Core is not connected";
            HeadlineDetail = "Start or reconnect the Core process to read Windows Defender protection status.";
        }
        else if (IsLoading)
        {
            HeadlineTitle = "Checking protection status...";
            HeadlineDetail = "Reading Windows Defender protection configuration.";
        }
        else if (HasError)
        {
            HeadlineTitle = "Protection status unavailable";
            HeadlineDetail = "AegisAV could not read the current Defender protection status.";
        }
    }

    private void ApplyOverview(DefenderOverview overview)
    {
        var status = overview.Status;
        var prefs = overview.Preferences;

        EngineServiceText = status.AmServiceEnabled ? "Running" : "Not running";
        AntivirusEngineText = status.AntivirusEnabled ? "Enabled" : "Disabled";
        RunningModeText = DefenderFormat.ValueOrUnknown(status.RunningMode);
        AntispywareText = DefenderFormat.OnOff(status.AntispywareEnabled);
        OnAccessText = DefenderFormat.OnOff(status.OnAccessProtectionEnabled);
        EngineText = "Engine: " + DefenderFormat.ValueOrUnknown(status.AmEngineVersion);
        PlatformText = "Platform: " + DefenderFormat.ValueOrUnknown(status.AmProductVersion);

        RealTimeText = DefenderFormat.OnOff(status.RealTimeProtectionEnabled);
        BehaviorMonitorText = DefenderFormat.OnOff(status.BehaviorMonitorEnabled);
        IoavText = DefenderFormat.OnOff(status.IoavProtectionEnabled);
        NisText = DefenderFormat.OnOff(status.NisEnabled);

        CloudProtectionText = DefenderFormat.DescribeMapsReporting(prefs?.MapsReporting);
        CloudProtectionRawText = DefenderFormat.RawPreference("MAPSReporting", prefs?.MapsReporting);
        CloudBlockLevelText = DefenderFormat.DescribeCloudBlockLevel(prefs?.CloudBlockLevel);
        CloudBlockLevelRawText = DefenderFormat.RawPreference("CloudBlockLevel", prefs?.CloudBlockLevel);
        SampleSubmissionText = DefenderFormat.DescribeSubmitSamplesConsent(prefs?.SubmitSamplesConsent);
        SampleSubmissionRawText = DefenderFormat.RawPreference("SubmitSamplesConsent", prefs?.SubmitSamplesConsent);
        PuaProtectionText = DefenderFormat.DescribePuaProtection(prefs?.PuaProtection);
        PuaProtectionRawText = DefenderFormat.RawPreference("PUAProtection", prefs?.PuaProtection);
        NetworkProtectionText = DefenderFormat.DescribeNetworkProtection(prefs?.EnableNetworkProtection);
        NetworkProtectionRawText = DefenderFormat.RawPreference("EnableNetworkProtection", prefs?.EnableNetworkProtection);
        PreferencesStatusText = prefs is null
            ? "Defender preferences could not be read (Get-MpPreference failed)."
            : "Read from Get-MpPreference (read-only).";

        TamperText = DefenderFormat.OnOff(status.IsTamperProtected);
        TamperSourceText = "Source: " + DefenderFormat.ValueOrUnknown(status.TamperProtectionSource);
        SignatureVersionText = DefenderFormat.ValueOrUnknown(status.AntivirusSignatureVersion);
        SignatureUpdatedText = "Updated: " + DefenderFormat.FormatLocalTimestamp(status.AntivirusSignatureLastUpdated);
        LastCheckedText = DefenderFormat.FormatCapture(overview);

        if (!status.AntivirusEnabled || !status.RealTimeProtectionEnabled)
        {
            HeadlineTitle = "Protection is not fully active";
            HeadlineDetail = "Windows Defender reports that the antivirus engine or real-time protection is not active.";
        }
        else if (!string.IsNullOrWhiteSpace(status.RunningMode) &&
                 !string.Equals(status.RunningMode, "Normal", StringComparison.OrdinalIgnoreCase))
        {
            HeadlineTitle = "Defender is not in normal mode";
            HeadlineDetail = $"Windows Defender reports running mode: {status.RunningMode}.";
        }
        else
        {
            HeadlineTitle = "Protection is active";
            HeadlineDetail = "Windows Defender reports real-time protection enabled.";
        }
    }

    private void ClearData()
    {
        LastCheckedText = "Last checked: —";
        EngineServiceText = "—";
        AntivirusEngineText = "—";
        RunningModeText = "—";
        AntispywareText = "—";
        OnAccessText = "—";
        EngineText = "Engine: —";
        PlatformText = "Platform: —";
        RealTimeText = "—";
        BehaviorMonitorText = "—";
        IoavText = "—";
        NisText = "—";
        CloudProtectionText = "—";
        CloudProtectionRawText = "MAPSReporting = —";
        CloudBlockLevelText = "—";
        CloudBlockLevelRawText = "CloudBlockLevel = —";
        SampleSubmissionText = "—";
        SampleSubmissionRawText = "SubmitSamplesConsent = —";
        PuaProtectionText = "—";
        PuaProtectionRawText = "PUAProtection = —";
        NetworkProtectionText = "—";
        NetworkProtectionRawText = "EnableNetworkProtection = —";
        PreferencesStatusText = "Defender preferences have not been read yet.";
        TamperText = "—";
        TamperSourceText = "Source: —";
        SignatureVersionText = "—";
        SignatureUpdatedText = "Updated: —";
    }

    private void OpenWindowsSecurity()
    {
        try
        {
            Process.Start(new ProcessStartInfo
            {
                FileName = "windowsdefender://threat",
                UseShellExecute = true,
            });
            ActionErrorMessage = string.Empty;
        }
        catch (Exception ex)
        {
            ActionErrorMessage = "Could not open Windows Security: " + ex.Message;
        }
    }
}
