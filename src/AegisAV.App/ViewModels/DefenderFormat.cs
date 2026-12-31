using System.Globalization;
using AegisAV.Contracts.Models;

namespace AegisAV.App.ViewModels;

internal static class DefenderFormat
{
    public static string OnOff(bool? value) => value switch
    {
        true => "On",
        false => "Off",
        null => "Unknown",
    };

    public static string YesNo(bool? value) => value switch
    {
        true => "Yes",
        false => "No",
        null => "Unknown",
    };

    public static string ValueOrUnknown(string? value) =>
        string.IsNullOrWhiteSpace(value) ? "Unknown" : value;

    public static string FormatLocalTimestamp(string? isoTimestamp)
    {
        if (string.IsNullOrWhiteSpace(isoTimestamp)) return "unknown";
        if (DateTimeOffset.TryParse(
                isoTimestamp,
                CultureInfo.InvariantCulture,
                DateTimeStyles.RoundtripKind,
                out var parsed))
        {
            return parsed.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);
        }
        return isoTimestamp;
    }

    public static string FormatUnixMs(long unixMs) =>
        DateTimeOffset.FromUnixTimeMilliseconds(unixMs)
            .ToLocalTime()
            .ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);

    public static string FormatCapture(DefenderOverview overview)
    {
        var text = "Last checked: " + FormatUnixMs(overview.Status.CapturedAtUnixMs);
        return overview.FromCache ? text + " (cached)" : text;
    }

    public static string ScanTimeLine(string label, string? isoTimestamp) =>
        $"{label}: " + (string.IsNullOrWhiteSpace(isoTimestamp) ? "not reported" : FormatLocalTimestamp(isoTimestamp));

    public static string DescribeMapsReporting(long? value) => value switch
    {
        0L => "Off",
        1L => "Basic",
        2L => "Advanced",
        null => "Unavailable",
        _ => $"Unknown ({value})",
    };

    public static string DescribeSubmitSamplesConsent(long? value) => value switch
    {
        0L => "Always prompt",
        1L => "Send safe samples automatically",
        2L => "Never send",
        3L => "Send all samples automatically",
        null => "Unavailable",
        _ => $"Unknown ({value})",
    };

    public static string DescribeCloudBlockLevel(long? value) => value switch
    {
        0L => "Default",
        1L => "Moderate",
        2L => "High",
        4L => "High plus",
        6L => "Zero tolerance",
        null => "Unavailable",
        _ => $"Custom ({value})",
    };

    public static string DescribePuaProtection(long? value) => value switch
    {
        0L => "Off",
        1L => "On",
        2L => "Audit mode",
        null => "Unavailable",
        _ => $"Unknown ({value})",
    };

    public static string DescribeNetworkProtection(long? value) => value switch
    {
        0L => "Off",
        1L => "On",
        2L => "Audit mode",
        null => "Unavailable",
        _ => $"Unknown ({value})",
    };

    public static string RawPreference(string name, long? value) =>
        value is null ? $"{name} = unavailable" : $"{name} = {value}";
}
