namespace AegisAV.Contracts.Ipc;

public sealed record IpcRequest(long Id, string Method, object? Params);
