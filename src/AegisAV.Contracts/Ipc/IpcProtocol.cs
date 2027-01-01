namespace AegisAV.Contracts.Ipc;

public static class IpcProtocol
{
    public const int Version = 5;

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
        public const string ThreatsGetOverview = "threats.get_overview";
        public const string ThreatsRefresh = "threats.refresh";
        public const string ThreatsList = "threats.list";
        public const string ThreatsListDetections = "threats.list_detections";
        public const string ActionsList = "actions.list";
        public const string SmartGetHealth = "smart.get_health";
        public const string SmartGetUpdateStatus = "smart.get_update_status";
        public const string SmartUpdateSignatures = "smart.update_signatures";
    }

    public static class Events
    {
        public const string CoreReady = "core.ready";
        public const string ScanStatus = "scan.status";
        public const string ThreatsStatus = "threats.status";
        public const string SmartUpdateStatus = "smart.update_status";
    }
}
