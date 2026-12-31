namespace AegisAV.Contracts.Models;

public sealed record CoreReadyEvent
{
    public required int ProtocolVersion { get; init; }
    public required string CoreVersion { get; init; }
}
