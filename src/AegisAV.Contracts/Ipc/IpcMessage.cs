using System.Text.Json;

namespace AegisAV.Contracts.Ipc;

/// <summary>Wire envelope for messages emitted by Core (responses and events).</summary>
public sealed record IpcMessage
{
    public string? Type { get; init; }
    public string? Event { get; init; }
    public JsonElement? Payload { get; init; }
    public long? Id { get; init; }
    public bool? Ok { get; init; }
    public JsonElement? Result { get; init; }
    public IpcError? Error { get; init; }
}
