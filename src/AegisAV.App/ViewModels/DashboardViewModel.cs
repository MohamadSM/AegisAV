using AegisAV.App.Services;
using AegisAV.Contracts.Models;
using Microsoft.UI.Dispatching;

namespace AegisAV.App.ViewModels;

public sealed class DashboardViewModel : DefenderViewModelBase
{
    private string _statusTitle = "Connecting to Core...";
    private string _statusDetail = "Waiting for the AegisAV Core process.";
    private string _lastCheckedText = "Last checked: —";
    private string _realTimeText = "—";
    private string _realTimeDetailText = "—";
    private string _cloudText = "—";
    private string _cloudDetailText = "—";
    private string _tamperText = "—";
    private string _tamperDetailText = "—";
    private string _signatureVersionText = "—";
    private string _signatureUpdatedText = "Updated: —";
    private string _signatureAgeText = "Age: —";
    private string _engineLineText = "Engine: —";
    private string _platformLineText = "Platform: —";
    private string _serviceLineText = "Service: —";
    private string _runningModeLineText = "Running mode: —";
    private string _outOfDateLineText = "Signatures out of date: —";
    private string _fullScanLineText = "Full scan required: —";
    private string _rebootLineText = "Restart required: —";
    private string _lastQuickScanLineText = "Last quick scan: —";
    private string _lastFullScanLineText = "Last full scan: —";

    public DashboardViewModel(DefenderStore store, DispatcherQueue dispatcher) : base(store, dispatcher)
    {
        OnStoreUpdated();
    }

    public string StatusTitle { get => _statusTitle; private set => SetProperty(ref _statusTitle, value); }
    public string StatusDetail { get => _statusDetail; private set => SetProperty(ref _statusDetail, value); }
    public string LastCheckedText { get => _lastCheckedText; private set => SetProperty(ref _lastCheckedText, value); }
    public string RealTimeText { get => _realTimeText; private set => SetProperty(ref _realTimeText, value); }
    public string RealTimeDetailText { get => _realTimeDetailText; private set => SetProperty(ref _realTimeDetailText, value); }
    public string CloudText { get => _cloudText; private set => SetProperty(ref _cloudText, value); }
    public string CloudDetailText { get => _cloudDetailText; private set => SetProperty(ref _cloudDetailText, value); }
    public string TamperText { get => _tamperText; private set => SetProperty(ref _tamperText, value); }
    public string TamperDetailText { get => _tamperDetailText; private set => SetProperty(ref _tamperDetailText, value); }
    public string SignatureVersionText { get => _signatureVersionText; private set => SetProperty(ref _signatureVersionText, value); }
    public string SignatureUpdatedText { get => _signatureUpdatedText; private set => SetProperty(ref _signatureUpdatedText, value); }
    public string SignatureAgeText { get => _signatureAgeText; private set => SetProperty(ref _signatureAgeText, value); }
    public string EngineLineText { get => _engineLineText; private set => SetProperty(ref _engineLineText, value); }
    public string PlatformLineText { get => _platformLineText; private set => SetProperty(ref _platformLineText, value); }
    public string ServiceLineText { get => _serviceLineText; private set => SetProperty(ref _serviceLineText, value); }
    public string RunningModeLineText { get => _runningModeLineText; private set => SetProperty(ref _runningModeLineText, value); }
    public string OutOfDateLineText { get => _outOfDateLineText; private set => SetProperty(ref _outOfDateLineText, value); }
    public string FullScanLineText { get => _fullScanLineText; private set => SetProperty(ref _fullScanLineText, value); }
    public string RebootLineText { get => _rebootLineText; private set => SetProperty(ref _rebootLineText, value); }
    public string LastQuickScanLineText { get => _lastQuickScanLineText; private set => SetProperty(ref _lastQuickScanLineText, value); }
    public string LastFullScanLineText { get => _lastFullScanLineText; private set => SetProperty(ref _lastFullScanLineText, value); }

    protected override void OnStoreUpdated()
    {
        if (Overview is { } overview)
        {
            ApplyOverview(overview);
            return;
        }

        ClearDefenderData();

        if (IsWaitingForCore)
        {
            StatusTitle = Store.ConnectionState == CoreConnectionState.Restarting
                ? "Restarting Core..."
                : "Starting Core...";
            StatusDetail = string.IsNullOrWhiteSpace(Store.ConnectionMessage)
                ? "Waiting for the AegisAV Core process."
                : Store.ConnectionMessage;
        }
        else if (IsDisconnected)
        {
            StatusTitle = "Core is not connected";
            StatusDetail = "Start or reconnect the Core process to read Windows Defender status.";
        }
        else if (IsLoading)
        {
            StatusTitle = "Checking your system...";
            StatusDetail = "Reading Windows Defender status from Core.";
        }
        else if (HasError)
        {
            StatusTitle = "Defender status unavailable";
            StatusDetail = "AegisAV could not read the current Defender status. No values are shown rather than stale or guessed data.";
        }
    }

    private void ApplyOverview(DefenderOverview overview)
    {
        var status = overview.Status;
        var preferences = overview.Preferences;

        RealTimeText = DefenderFormat.OnOff(status.RealTimeProtectionEnabled);
        RealTimeDetailText =
            $"Behavior monitoring: {DefenderFormat.OnOff(status.BehaviorMonitorEnabled)} · IOAV protection: {DefenderFormat.OnOff(status.IoavProtectionEnabled)} · Network inspection: {DefenderFormat.OnOff(status.NisEnabled)}";

        CloudText = DefenderFormat.DescribeMapsReporting(preferences?.MapsReporting);
        CloudDetailText = preferences is null
            ? "Defender preferences are unavailable."
            : $"Cloud block level: {DefenderFormat.DescribeCloudBlockLevel(preferences.CloudBlockLevel)} · Sample submission: {DefenderFormat.DescribeSubmitSamplesConsent(preferences.SubmitSamplesConsent)}";

        TamperText = DefenderFormat.OnOff(status.IsTamperProtected);
        TamperDetailText = string.IsNullOrWhiteSpace(status.TamperProtectionSource)
            ? "Reported by Windows Defender."
            : "Source: " + status.TamperProtectionSource;

        SignatureVersionText = DefenderFormat.ValueOrUnknown(status.AntivirusSignatureVersion);
        SignatureUpdatedText = "Updated: " + DefenderFormat.FormatLocalTimestamp(status.AntivirusSignatureLastUpdated);
        SignatureAgeText = status.AntivirusSignatureAge < 0
            ? "Age: unknown"
            : $"Age: {status.AntivirusSignatureAge} day(s)";
        EngineLineText = "Engine: " + DefenderFormat.ValueOrUnknown(status.AmEngineVersion);
        PlatformLineText = "Platform: " + DefenderFormat.ValueOrUnknown(status.AmProductVersion);
        ServiceLineText = "Service: " + DefenderFormat.ValueOrUnknown(status.AmServiceVersion);
        RunningModeLineText = "Running mode: " + DefenderFormat.ValueOrUnknown(status.RunningMode);
        OutOfDateLineText = "Signatures out of date: " + DefenderFormat.YesNo(status.DefenderSignaturesOutOfDate);
        FullScanLineText = "Full scan required: " + DefenderFormat.YesNo(status.FullScanRequired);
        RebootLineText = "Restart required: " + DefenderFormat.YesNo(status.RebootRequired);
        LastQuickScanLineText = DefenderFormat.ScanTimeLine("Last quick scan", status.QuickScanEndTime ?? status.QuickScanStartTime);
        LastFullScanLineText = DefenderFormat.ScanTimeLine("Last full scan", status.FullScanEndTime ?? status.FullScanStartTime);
        LastCheckedText = DefenderFormat.FormatCapture(overview);

        if (!status.AntivirusEnabled || !status.RealTimeProtectionEnabled)
        {
            StatusTitle = "Protection is partially off";
            StatusDetail = "Windows Defender reports that the antivirus engine or real-time protection is not active.";
        }
        else if (!string.IsNullOrWhiteSpace(status.RunningMode) &&
                 !string.Equals(status.RunningMode, "Normal", StringComparison.OrdinalIgnoreCase))
        {
            StatusTitle = "Defender is not in normal mode";
            StatusDetail = $"Windows Defender reports running mode: {status.RunningMode}.";
        }
        else if (status.DefenderSignaturesOutOfDate)
        {
            StatusTitle = "Security intelligence is out of date";
            StatusDetail = "Windows Defender reports outdated security intelligence.";
        }
        else if (status.RebootRequired)
        {
            StatusTitle = "A restart is required";
            StatusDetail = "Windows Defender reports that a restart is required to finish an operation.";
        }
        else
        {
            StatusTitle = "Your protection is up to date.";
            StatusDetail = "Windows Defender is active and reports current security intelligence.";
        }
    }

    private void ClearDefenderData()
    {
        LastCheckedText = "Last checked: —";
        RealTimeText = "—";
        RealTimeDetailText = "—";
        CloudText = "—";
        CloudDetailText = "—";
        TamperText = "—";
        TamperDetailText = "—";
        SignatureVersionText = "—";
        SignatureUpdatedText = "Updated: —";
        SignatureAgeText = "Age: —";
        EngineLineText = "Engine: —";
        PlatformLineText = "Platform: —";
        ServiceLineText = "Service: —";
        RunningModeLineText = "Running mode: —";
        OutOfDateLineText = "Signatures out of date: —";
        FullScanLineText = "Full scan required: —";
        RebootLineText = "Restart required: —";
        LastQuickScanLineText = "Last quick scan: —";
        LastFullScanLineText = "Last full scan: —";
    }
}
