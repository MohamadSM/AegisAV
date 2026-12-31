namespace AegisAV.Contracts.Models;

public sealed record CoreHealth
{
    public required string CoreVersion { get; init; }
    public required int ProtocolVersion { get; init; }
    public required int Pid { get; init; }
    public required long UptimeMs { get; init; }
}
