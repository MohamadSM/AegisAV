namespace AegisAV.Contracts.Ipc;

public sealed record IpcError
{
    public required string Code { get; init; }
    public required string Message { get; init; }
    public bool Retryable { get; init; }
}
