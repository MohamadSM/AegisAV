namespace AegisAV.Contracts.Models;

// ----- Startup Isolation -----

public sealed record StartupEntry
{
    public string Id { get; init; } = string.Empty;
    public string Name { get; init; } = string.Empty;
    public string Command { get; init; } = string.Empty;
    public string Location { get; init; } = string.Empty;
    public string Scope { get; init; } = string.Empty;
    public string State { get; init; } = string.Empty;
    public bool CanDisable { get; init; }
    public bool CanRestore { get; init; }
}

public sealed record StartupInventory
{
    public long GeneratedAtUnixMs { get; init; }
    public IReadOnlyList<StartupEntry> Entries { get; init; } = Array.Empty<StartupEntry>();
    public long IsolatedCount { get; init; }
    public string LimitationsNote { get; init; } = string.Empty;
}

// ----- Application Recovery -----

public sealed record InstalledApp
{
    public string Name { get; init; } = string.Empty;
    public string? Publisher { get; init; }
    public string? Version { get; init; }
    public string? InstallLocation { get; init; }
    public string? UninstallString { get; init; }
    public string? RegistryScope { get; init; }
}

public sealed record AffectedFile
{
    public string Path { get; init; } = string.Empty;
    public bool Exists { get; init; }
    public ulong? SizeBytes { get; init; }
    public long? LastModifiedUnixMs { get; init; }
    public IReadOnlyList<long> ThreatIds { get; init; } = Array.Empty<long>();
    public IReadOnlyList<string> ThreatNames { get; init; } = Array.Empty<string>();
    public string? AppName { get; init; }
}

public sealed record AffectedApp
{
    public string Name { get; init; } = string.Empty;
    public string? Publisher { get; init; }
    public string? Version { get; init; }
    public string? InstallLocation { get; init; }
    public string? RegistryScope { get; init; }
    public long AffectedFileCount { get; init; }
    public long FilesPresent { get; init; }
    public long FilesMissing { get; init; }
    public IReadOnlyList<string> ThreatNames { get; init; } = Array.Empty<string>();
}

public sealed record RecoveryOverview
{
    public long GeneratedAtUnixMs { get; init; }
    public bool ThreatsSnapshotLoaded { get; init; }
    public long InstalledAppsScanned { get; init; }
    public bool RegistryReadOk { get; init; }
    public string? RegistryError { get; init; }
    public IReadOnlyList<AffectedFile> AffectedFiles { get; init; } = Array.Empty<AffectedFile>();
    public long AffectedFilesTotal { get; init; }
    public IReadOnlyList<AffectedApp> AffectedApps { get; init; } = Array.Empty<AffectedApp>();
    public IReadOnlyList<string> Notes { get; init; } = Array.Empty<string>();
}

// ----- Notifications / History -----

public sealed record NotificationItem
{
    public string Id { get; init; } = string.Empty;
    public string Kind { get; init; } = string.Empty;
    public string Severity { get; init; } = string.Empty;
    public string Title { get; init; } = string.Empty;
    public string Detail { get; init; } = string.Empty;
    public long TimestampUnixMs { get; init; }
    public long? ThreatId { get; init; }
    public string? FileVerification { get; init; }
    public string? VerificationDetail { get; init; }
}

public sealed record NotificationFeed
{
    public long GeneratedAtUnixMs { get; init; }
    public IReadOnlyList<NotificationItem> Items { get; init; } = Array.Empty<NotificationItem>();
    public long Total { get; init; }
    public long Offset { get; init; }
    public long Limit { get; init; }
    public bool HasMore { get; init; }
    public IReadOnlyList<string> Notes { get; init; } = Array.Empty<string>();
}

// ----- Diagnostics / Reports -----

public sealed record Diagnostics
{
    public long GeneratedAtUnixMs { get; init; }
    public string CoreVersion { get; init; } = string.Empty;
    public int ProtocolVersion { get; init; }
    public uint Pid { get; init; }
    public ulong UptimeMs { get; init; }
    public ulong? DatabaseSizeBytes { get; init; }
    public long ScanRuns { get; init; }
    public long ThreatRecords { get; init; }
    public long DetectionRecords { get; init; }
    public long ActionRecords { get; init; }
    public long ActiveStartupIsolations { get; init; }
    public bool ThreatsSnapshotLoaded { get; init; }
    public ThreatRefreshState LastThreatRefreshState { get; init; }
    public long? LastThreatRefreshDurationMs { get; init; }
}

public sealed record ReportDocument
{
    public long GeneratedAtUnixMs { get; init; }
    public string Format { get; init; } = string.Empty;
    public string FileExtension { get; init; } = string.Empty;
    public string SuggestedFileName { get; init; } = string.Empty;
    public string Content { get; init; } = string.Empty;
}
