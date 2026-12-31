using AegisAV.App.Services;
using AegisAV.Contracts.Models;
using Microsoft.UI.Dispatching;

namespace AegisAV.App.ViewModels;

public sealed class UpdatesViewModel : DefenderViewModelBase
{
    private string _headlineTitle = "Connecting to Core...";
    private string _headlineDetail = "Waiting for the AegisAV Core process.";
    private string _lastCheckedText = "Last checked: —";
    private string _signatureVersionText = "—";
    private string _signatureUpdatedText = "Updated: —";
    private string _signatureAgeText = "Age: —";
    private string _outOfDateText = "Out of date: —";
    private string _engineText = "Engine: —";
    private string _platformText = "Platform: —";
    private string _serviceText = "Service: —";
    private string _lastQuickScanText = "Last quick scan: —";
    private string _lastFullScanText = "Last full scan: —";
    private string _quickScanOverdueText = "Quick scan overdue: —";
    private string _fullScanOverdueText = "Full scan overdue: —";
    private string _fullScanRequiredText = "Full scan required: —";
    private string _rebootRequiredText = "Restart required: —";

    public UpdatesViewModel(DefenderStore store, DispatcherQueue dispatcher) : base(store, dispatcher)
    {
        OnStoreUpdated();
    }

    public string HeadlineTitle { get => _headlineTitle; private set => SetProperty(ref _headlineTitle, value); }
    public string HeadlineDetail { get => _headlineDetail; private set => SetProperty(ref _headlineDetail, value); }
    public string LastCheckedText { get => _lastCheckedText; private set => SetProperty(ref _lastCheckedText, value); }
    public string SignatureVersionText { get => _signatureVersionText; private set => SetProperty(ref _signatureVersionText, value); }
    public string SignatureUpdatedText { get => _signatureUpdatedText; private set => SetProperty(ref _signatureUpdatedText, value); }
    public string SignatureAgeText { get => _signatureAgeText; private set => SetProperty(ref _signatureAgeText, value); }
    public string OutOfDateText { get => _outOfDateText; private set => SetProperty(ref _outOfDateText, value); }
    public string EngineText { get => _engineText; private set => SetProperty(ref _engineText, value); }
    public string PlatformText { get => _platformText; private set => SetProperty(ref _platformText, value); }
    public string ServiceText { get => _serviceText; private set => SetProperty(ref _serviceText, value); }
    public string LastQuickScanText { get => _lastQuickScanText; private set => SetProperty(ref _lastQuickScanText, value); }
    public string LastFullScanText { get => _lastFullScanText; private set => SetProperty(ref _lastFullScanText, value); }
    public string QuickScanOverdueText { get => _quickScanOverdueText; private set => SetProperty(ref _quickScanOverdueText, value); }
    public string FullScanOverdueText { get => _fullScanOverdueText; private set => SetProperty(ref _fullScanOverdueText, value); }
    public string FullScanRequiredText { get => _fullScanRequiredText; private set => SetProperty(ref _fullScanRequiredText, value); }
    public string RebootRequiredText { get => _rebootRequiredText; private set => SetProperty(ref _rebootRequiredText, value); }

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
            HeadlineDetail = "Start or reconnect the Core process to read Windows Defender update status.";
        }
        else if (IsLoading)
        {
            HeadlineTitle = "Checking Defender update status...";
            HeadlineDetail = "Reading security intelligence and version information from Windows Defender.";
        }
        else if (HasError)
        {
            HeadlineTitle = "Defender update status unavailable";
            HeadlineDetail = "AegisAV could not read the current Defender update status.";
        }
    }

    private void ApplyOverview(DefenderOverview overview)
    {
        var status = overview.Status;

        SignatureVersionText = DefenderFormat.ValueOrUnknown(status.AntivirusSignatureVersion);
        SignatureUpdatedText = "Updated: " + DefenderFormat.FormatLocalTimestamp(status.AntivirusSignatureLastUpdated);
        SignatureAgeText = status.AntivirusSignatureAge < 0
            ? "Age: unknown"
            : $"Age: {status.AntivirusSignatureAge} day(s)";
        OutOfDateText = "Out of date: " + DefenderFormat.YesNo(status.DefenderSignaturesOutOfDate);
        EngineText = "Engine: " + DefenderFormat.ValueOrUnknown(status.AmEngineVersion);
        PlatformText = "Platform: " + DefenderFormat.ValueOrUnknown(status.AmProductVersion);
        ServiceText = "Service: " + DefenderFormat.ValueOrUnknown(status.AmServiceVersion);
        LastQuickScanText = DefenderFormat.ScanTimeLine("Last quick scan", status.QuickScanEndTime ?? status.QuickScanStartTime);
        LastFullScanText = DefenderFormat.ScanTimeLine("Last full scan", status.FullScanEndTime ?? status.FullScanStartTime);
        QuickScanOverdueText = "Quick scan overdue: " + DefenderFormat.YesNo(status.QuickScanOverdue);
        FullScanOverdueText = "Full scan overdue: " + DefenderFormat.YesNo(status.FullScanOverdue);
        FullScanRequiredText = "Full scan required: " + DefenderFormat.YesNo(status.FullScanRequired);
        RebootRequiredText = "Restart required: " + DefenderFormat.YesNo(status.RebootRequired);
        LastCheckedText = DefenderFormat.FormatCapture(overview);

        if (status.DefenderSignaturesOutOfDate)
        {
            HeadlineTitle = "Security intelligence is out of date";
            HeadlineDetail = "Windows Defender reports outdated security intelligence. Defender normally updates it automatically through its own update mechanism.";
        }
        else
        {
            HeadlineTitle = "Security intelligence is current";
            HeadlineDetail = "Windows Defender reports that security intelligence is not out of date.";
        }
    }

    private void ClearData()
    {
        LastCheckedText = "Last checked: —";
        SignatureVersionText = "—";
        SignatureUpdatedText = "Updated: —";
        SignatureAgeText = "Age: —";
        OutOfDateText = "Out of date: —";
        EngineText = "Engine: —";
        PlatformText = "Platform: —";
        ServiceText = "Service: —";
        LastQuickScanText = "Last quick scan: —";
        LastFullScanText = "Last full scan: —";
        QuickScanOverdueText = "Quick scan overdue: —";
        FullScanOverdueText = "Full scan overdue: —";
        FullScanRequiredText = "Full scan required: —";
        RebootRequiredText = "Restart required: —";
    }
}
