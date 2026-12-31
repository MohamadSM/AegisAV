namespace AegisAV.Contracts.Ipc;

public static class IpcProtocol
{
    public const int Version = 3;

    public static class Methods
    {
        public const string SystemHealth = "system.health";
        public const string SystemShutdown = "system.shutdown";
        public const string DefenderGetOverview = "defender.get_overview";
        public const string SettingsGet = "settings.get";
        public const string SettingsSetTheme = "settings.set_theme";
        public const string ScanGetStatus = "scan.get_status";
        public const string ScanStart = "scan.start";
        public const string ScanCancel = "scan.cancel";
        public const string ScanGetHistory = "scan.get_history";
    }

    public static class Events
    {
        public const string CoreReady = "core.ready";
        public const string ScanStatus = "scan.status";
    }
}
