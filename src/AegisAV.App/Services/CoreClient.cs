using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Text.Json;
using AegisAV.Contracts.Ipc;
using AegisAV.Contracts.Models;
using AegisAV.Contracts.Requests;
using AegisAV.Contracts.Responses;

namespace AegisAV.App.Services;

public sealed class CoreClient : ICoreClient
{
    private sealed class PendingRequest
    {
        public TaskCompletionSource<IpcMessage> Completion { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);
    }

    private readonly CoreClientOptions _options;
    private readonly SemaphoreSlim _stateLock = new(1, 1);
    private readonly SemaphoreSlim _writeLock = new(1, 1);
    private readonly ConcurrentDictionary<long, PendingRequest> _pending = new();

    private Process? _process;
    private StreamWriter? _stdin;
    private CancellationTokenSource? _sessionCts;

    private long _nextRequestId;
    private int _restartAttempts;
    private int _healthFailures;
    private volatile CoreConnectionState _state = CoreConnectionState.Disconnected;
    private volatile string? _lastError;
    private volatile string? _coreVersion;
    private int _corePid;
    private volatile bool _stopping;
    private volatile bool _disposed;

    public CoreClient(CoreClientOptions options)
    {
        _options = options;
    }

    public CoreConnectionState State => _state;
    public string? LastError => _lastError;
    public string? CoreVersion => _coreVersion;
    public int? CorePid
    {
        get
        {
            var pid = _corePid;
            return pid == 0 ? null : pid;
        }
    }
    public event EventHandler<CoreConnectionStateChangedEventArgs>? StateChanged;
    public event EventHandler<ScanStatusChangedEventArgs>? ScanStatusChanged;
    public event EventHandler<ThreatsStatusChangedEventArgs>? ThreatsStatusChanged;
    public event EventHandler<SmartUpdateStatusChangedEventArgs>? SmartUpdateStatusChanged;

    public async Task StartAsync(CancellationToken cancellationToken = default)
    {
        await _stateLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_disposed) return;
            _stopping = false;
            _restartAttempts = 0;
            if (IsAlive(_process)) return;
            StartProcessLocked();
        }
        finally
        {
            _stateLock.Release();
        }
    }

    public async Task ReconnectAsync(CancellationToken cancellationToken = default)
    {
        await _stateLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_disposed) return;
            _stopping = false;
            _restartAttempts = 0;
            StartProcessLocked();
        }
        finally
        {
            _stateLock.Release();
        }
    }

    public async Task StopAsync()
    {
        _stopping = true;
        await _stateLock.WaitAsync().ConfigureAwait(false);
        try
        {
            var process = _process;
            if (IsAlive(process) && _state == CoreConnectionState.Connected)
            {
                try
                {
                    await SendRequestAsync<ShutdownResult>(
                        IpcProtocol.Methods.SystemShutdown,
                        new EmptyRequest(),
                        _options.ShutdownTimeout,
                        CancellationToken.None).ConfigureAwait(false);
                }
                catch (Exception ex)
                {
                    Debug.WriteLine($"CoreClient: shutdown request failed: {ex.Message}");
                }
            }

            if (IsAlive(process))
            {
                try
                {
                    using var exitCts = new CancellationTokenSource(_options.ShutdownTimeout);
                    await process!.WaitForExitAsync(exitCts.Token).ConfigureAwait(false);
                }
                catch
                {
                    // CleanupProcessLocked below terminates the process if it did not exit in time.
                }
            }

            CleanupProcessLocked();
            SetState(CoreConnectionState.Disconnected, null);
        }
        finally
        {
            _stateLock.Release();
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (_disposed) return;
        _disposed = true;
        await StopAsync().ConfigureAwait(false);
    }

    public Task<CoreHealth> GetHealthAsync(CancellationToken cancellationToken = default)
        => SendRequestAsync<CoreHealth>(
            IpcProtocol.Methods.SystemHealth,
            new EmptyRequest(),
            _options.DefaultRequestTimeout,
            cancellationToken);

    public Task<DefenderOverview> GetDefenderOverviewAsync(bool forceRefresh = false, CancellationToken cancellationToken = default)
        => SendRequestAsync<DefenderOverview>(
            IpcProtocol.Methods.DefenderGetOverview,
            new DefenderOverviewRequest { ForceRefresh = forceRefresh },
            _options.DefenderStatusTimeout,
            cancellationToken);

    public Task<UiSettings> GetSettingsAsync(CancellationToken cancellationToken = default)
        => SendRequestAsync<UiSettings>(
            IpcProtocol.Methods.SettingsGet,
            new EmptyRequest(),
            _options.DefaultRequestTimeout,
            cancellationToken);

    public async Task SetThemeAsync(AppTheme theme, CancellationToken cancellationToken = default)
    {
        await SendRequestAsync<UiSettings>(
            IpcProtocol.Methods.SettingsSetTheme,
            new SetThemeRequest { Theme = theme },
            _options.DefaultRequestTimeout,
            cancellationToken).ConfigureAwait(false);
    }

    public Task<ScanStatus> GetScanStatusAsync(CancellationToken cancellationToken = default)
        => SendRequestAsync<ScanStatus>(
            IpcProtocol.Methods.ScanGetStatus,
            new EmptyRequest(),
            _options.ScanStatusTimeout,
            cancellationToken);

    public Task<ScanAcceptedResult> StartScanAsync(ScanType scanType, CancellationToken cancellationToken = default)
        => SendRequestAsync<ScanAcceptedResult>(
            IpcProtocol.Methods.ScanStart,
            new ScanStartRequest { ScanType = scanType, Consent = true },
            _options.ScanControlTimeout,
            cancellationToken);

    public Task<ScanAcceptedResult> CancelScanAsync(CancellationToken cancellationToken = default)
        => SendRequestAsync<ScanAcceptedResult>(
            IpcProtocol.Methods.ScanCancel,
            new ScanCancelRequest { Consent = true },
            _options.ScanControlTimeout,
            cancellationToken);

    public Task<ScanHistoryResult> GetScanHistoryAsync(int? limit = null, long? beforeId = null, CancellationToken cancellationToken = default)
        => SendRequestAsync<ScanHistoryResult>(
            IpcProtocol.Methods.ScanGetHistory,
            new ScanHistoryRequest { Limit = limit, BeforeId = beforeId },
            _options.ScanHistoryTimeout,
            cancellationToken);

    public Task<ThreatOverview> GetThreatsOverviewAsync(CancellationToken cancellationToken = default)
        => SendRequestAsync<ThreatOverview>(
            IpcProtocol.Methods.ThreatsGetOverview,
            new EmptyRequest(),
            _options.ThreatsRequestTimeout,
            cancellationToken);

    public Task<ThreatsStatus> RefreshThreatsAsync(CancellationToken cancellationToken = default)
        => SendRequestAsync<ThreatsStatus>(
            IpcProtocol.Methods.ThreatsRefresh,
            new EmptyRequest(),
            _options.ThreatsRequestTimeout,
            cancellationToken);

    public Task<ThreatPage> GetThreatsAsync(int? limit = null, long? offset = null, bool? onlyActive = null, CancellationToken cancellationToken = default)
        => SendRequestAsync<ThreatPage>(
            IpcProtocol.Methods.ThreatsList,
            new ThreatListRequest { Limit = limit, Offset = offset, OnlyActive = onlyActive },
            _options.ThreatsRequestTimeout,
            cancellationToken);

    public Task<ThreatDetectionPage> GetThreatDetectionsAsync(int? limit = null, long? offset = null, long? threatId = null, CancellationToken cancellationToken = default)
        => SendRequestAsync<ThreatDetectionPage>(
            IpcProtocol.Methods.ThreatsListDetections,
            new ThreatDetectionsRequest { Limit = limit, Offset = offset, ThreatId = threatId },
            _options.ThreatsRequestTimeout,
            cancellationToken);

    public Task<ActionPage> GetActionsAsync(int? limit = null, long? offset = null, string? type = null, CancellationToken cancellationToken = default)
        => SendRequestAsync<ActionPage>(
            IpcProtocol.Methods.ActionsList,
            new ActionListRequest { Limit = limit, Offset = offset, Type = type },
            _options.DefaultRequestTimeout,
            cancellationToken);

    public Task<SmartHealth> GetSmartHealthAsync(CancellationToken cancellationToken = default)
        => SendRequestAsync<SmartHealth>(
            IpcProtocol.Methods.SmartGetHealth,
            new EmptyRequest(),
            _options.DefenderStatusTimeout,
            cancellationToken);

    public Task<SignatureUpdateStatus> GetSmartUpdateStatusAsync(CancellationToken cancellationToken = default)
        => SendRequestAsync<SignatureUpdateStatus>(
            IpcProtocol.Methods.SmartGetUpdateStatus,
            new EmptyRequest(),
            _options.DefaultRequestTimeout,
            cancellationToken);

    public Task<SignatureUpdateStatus> RequestSignatureUpdateAsync(CancellationToken cancellationToken = default)
        => SendRequestAsync<SignatureUpdateStatus>(
            IpcProtocol.Methods.SmartUpdateSignatures,
            new ScanCancelRequest { Consent = true },
            _options.ScanControlTimeout,
            cancellationToken);

    public Task<EmergencyStatus> GetEmergencyStatusAsync(CancellationToken cancellationToken = default)
        => SendRequestAsync<EmergencyStatus>(
            IpcProtocol.Methods.EmergencyGetStatus,
            new EmptyRequest(),
            _options.DefenderStatusTimeout,
            cancellationToken);

    public Task<StartupInventory> GetStartupInventoryAsync(CancellationToken cancellationToken = default)
        => SendRequestAsync<StartupInventory>(
            IpcProtocol.Methods.StartupList,
            new EmptyRequest(),
            _options.DefaultRequestTimeout,
            cancellationToken);

    public Task<StartupInventory> DisableStartupEntryAsync(string id, CancellationToken cancellationToken = default)
        => SendRequestAsync<StartupInventory>(
            IpcProtocol.Methods.StartupDisable,
            new StartupMutationRequest { Id = id, Consent = true },
            _options.DefaultRequestTimeout,
            cancellationToken);

    public Task<StartupInventory> RestoreStartupEntryAsync(string id, CancellationToken cancellationToken = default)
        => SendRequestAsync<StartupInventory>(
            IpcProtocol.Methods.StartupRestore,
            new StartupMutationRequest { Id = id, Consent = true },
            _options.DefaultRequestTimeout,
            cancellationToken);

    public Task<RecoveryOverview> GetRecoveryOverviewAsync(CancellationToken cancellationToken = default)
        => SendRequestAsync<RecoveryOverview>(
            IpcProtocol.Methods.RecoveryGetOverview,
            new EmptyRequest(),
            _options.RecoveryTimeout,
            cancellationToken);

    public Task<NotificationFeed> GetNotificationFeedAsync(int? limit = null, long? offset = null, CancellationToken cancellationToken = default)
        => SendRequestAsync<NotificationFeed>(
            IpcProtocol.Methods.NotificationsGetFeed,
            new NotificationFeedRequest { Limit = limit, Offset = offset },
            _options.DefaultRequestTimeout,
            cancellationToken);

    public Task<Diagnostics> GetDiagnosticsAsync(CancellationToken cancellationToken = default)
        => SendRequestAsync<Diagnostics>(
            IpcProtocol.Methods.SystemGetDiagnostics,
            new EmptyRequest(),
            _options.DefaultRequestTimeout,
            cancellationToken);

    public Task<ReportDocument> GenerateReportAsync(string format, CancellationToken cancellationToken = default)
        => SendRequestAsync<ReportDocument>(
            IpcProtocol.Methods.ReportsGenerate,
            new ReportGenerateRequest { Format = format },
            _options.ReportTimeout,
            cancellationToken);

    private bool StartProcessLocked()
    {
        CleanupProcessLocked();
        var restarting = _restartAttempts > 0;
        SetState(restarting ? CoreConnectionState.Restarting : CoreConnectionState.Starting, null);

        if (!File.Exists(_options.CoreExecutablePath))
        {
            SetState(
                CoreConnectionState.Disconnected,
                $"Core executable was not found at '{_options.CoreExecutablePath}'.");
            return false;
        }

        var startInfo = new ProcessStartInfo
        {
            FileName = _options.CoreExecutablePath,
            WorkingDirectory = Path.GetDirectoryName(_options.CoreExecutablePath) ?? AppContext.BaseDirectory,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardInputEncoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false),
            StandardOutputEncoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false),
            StandardErrorEncoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false),
        };
        startInfo.ArgumentList.Add("--stdio");

        Process process;
        try
        {
            var candidate = new Process { StartInfo = startInfo };
            if (!candidate.Start())
            {
                candidate.Dispose();
                SetState(CoreConnectionState.Disconnected, "Core process could not be started.");
                return false;
            }
            process = candidate;
        }
        catch (Exception ex)
        {
            SetState(CoreConnectionState.Disconnected, $"Unable to start Core: {ex.Message}");
            return false;
        }

        _process = process;
        _corePid = process.Id;
        _coreVersion = null;
        _stdin = process.StandardInput;
        _stdin.NewLine = "\n";
        _stdin.AutoFlush = false;
        _sessionCts = new CancellationTokenSource();
        var token = _sessionCts.Token;
        _healthFailures = 0;

        var stdout = process.StandardOutput;
        var stderr = process.StandardError;
        _ = Task.Run(() => ReadLoopAsync(process, stdout, token), CancellationToken.None);
        _ = Task.Run(() => StderrLoopAsync(stderr, token), CancellationToken.None);
        _ = Task.Run(() => HealthLoopAsync(token), CancellationToken.None);
        return true;
    }

    private void CleanupProcessLocked()
    {
        var process = _process;
        var cts = _sessionCts;
        var stdin = _stdin;
        _process = null;
        _sessionCts = null;
        _stdin = null;
        _corePid = 0;
        _coreVersion = null;

        try
        {
            cts?.Cancel();
        }
        catch
        {
            // CancellationTokenSource disposal race; nothing to recover.
        }
        cts?.Dispose();
        try
        {
            stdin?.Dispose();
        }
        catch
        {
            // Stream already closed.
        }

        if (process is not null)
        {
            try
            {
                if (!process.HasExited)
                {
                    process.Kill(entireProcessTree: true);
                }
            }
            catch
            {
                // Process already exited or could not be terminated.
            }
            try
            {
                process.Dispose();
            }
            catch
            {
                // Ignore disposal races.
            }
        }

        FailPendingRequests("Core connection was closed.");
    }

    private void FailPendingRequests(string message)
    {
        foreach (var key in _pending.Keys)
        {
            if (_pending.TryRemove(key, out var pending))
            {
                pending.Completion.TrySetException(
                    new IpcException(IpcErrorCodes.CoreDisconnected, message, retryable: true));
            }
        }
    }

    private void SetState(CoreConnectionState state, string? error)
    {
        _state = state;
        if (state == CoreConnectionState.Connected)
        {
            _lastError = null;
        }
        else if (error is not null)
        {
            _lastError = error;
        }

        StateChanged?.Invoke(this, new CoreConnectionStateChangedEventArgs
        {
            State = state,
            Message = error ?? _lastError,
        });
    }

    private async Task ReadLoopAsync(Process process, StreamReader reader, CancellationToken token)
    {
        try
        {
            while (!token.IsCancellationRequested)
            {
                string? line;
                try
                {
                    line = await reader.ReadLineAsync(token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch (ObjectDisposedException)
                {
                    break;
                }
                catch (IOException)
                {
                    break;
                }

                if (line is null) break;
                if (line.Length == 0) continue;

                IpcMessage? message;
                try
                {
                    message = JsonSerializer.Deserialize<IpcMessage>(line, JsonDefaults.Options);
                }
                catch (JsonException)
                {
                    Debug.WriteLine("CoreClient: ignored malformed message from Core.");
                    continue;
                }
                if (message is null) continue;

                if (string.Equals(message.Type, "event", StringComparison.Ordinal))
                {
                    HandleEvent(message);
                    continue;
                }

                if (message.Id is long id && _pending.TryRemove(id, out var pending))
                {
                    pending.Completion.TrySetResult(message);
                }
            }
        }
        catch (Exception ex)
        {
            Debug.WriteLine($"CoreClient: read loop error: {ex.Message}");
        }
        finally
        {
            if (!token.IsCancellationRequested)
            {
                await HandleProcessExitAsync(process).ConfigureAwait(false);
            }
        }
    }

    private void HandleEvent(IpcMessage message)
    {
        if (string.Equals(message.Event, IpcProtocol.Events.ScanStatus, StringComparison.Ordinal))
        {
            HandleScanStatusEvent(message);
            return;
        }
        if (string.Equals(message.Event, IpcProtocol.Events.ThreatsStatus, StringComparison.Ordinal))
        {
            HandleThreatsStatusEvent(message);
            return;
        }
        if (string.Equals(message.Event, IpcProtocol.Events.SmartUpdateStatus, StringComparison.Ordinal))
        {
            HandleSmartUpdateStatusEvent(message);
            return;
        }

        if (!string.Equals(message.Event, IpcProtocol.Events.CoreReady, StringComparison.Ordinal))
        {
            return;
        }

        CoreReadyEvent? ready = null;
        try
        {
            ready = message.Payload?.Deserialize<CoreReadyEvent>(JsonDefaults.Options);
        }
        catch (JsonException)
        {
            Debug.WriteLine("CoreClient: ignored invalid core.ready payload.");
        }
        if (ready is null) return;

        if (ready.ProtocolVersion != IpcProtocol.Version)
        {
            SetState(
                CoreConnectionState.Disconnected,
                $"Core protocol version {ready.ProtocolVersion} is not supported (expected {IpcProtocol.Version}).");
            return;
        }

        Interlocked.Exchange(ref _restartAttempts, 0);
        _healthFailures = 0;
        _coreVersion = ready.CoreVersion;
        SetState(CoreConnectionState.Connected, null);
    }

    private void HandleSmartUpdateStatusEvent(IpcMessage message)
    {
        SignatureUpdateStatus? status = null;
        try
        {
            status = message.Payload?.Deserialize<SignatureUpdateStatus>(JsonDefaults.Options);
        }
        catch (JsonException)
        {
            Debug.WriteLine("CoreClient: ignored invalid smart.update_status payload.");
        }
        if (status is null) return;
        SmartUpdateStatusChanged?.Invoke(this, new SmartUpdateStatusChangedEventArgs { Status = status });
    }

    private void HandleThreatsStatusEvent(IpcMessage message)
    {
        ThreatsStatus? status = null;
        try
        {
            status = message.Payload?.Deserialize<ThreatsStatus>(JsonDefaults.Options);
        }
        catch (JsonException)
        {
            Debug.WriteLine("CoreClient: ignored invalid threats.status payload.");
        }
        if (status is null) return;
        ThreatsStatusChanged?.Invoke(this, new ThreatsStatusChangedEventArgs { Status = status });
    }

    private void HandleScanStatusEvent(IpcMessage message)
    {
        ScanStatus? status = null;
        try
        {
            status = message.Payload?.Deserialize<ScanStatus>(JsonDefaults.Options);
        }
        catch (JsonException)
        {
            Debug.WriteLine("CoreClient: ignored invalid scan.status payload.");
        }
        if (status is null) return;
        ScanStatusChanged?.Invoke(this, new ScanStatusChangedEventArgs { Status = status });
    }

    private static async Task StderrLoopAsync(StreamReader reader, CancellationToken token)
    {
        try
        {
            while (!token.IsCancellationRequested)
            {
                var line = await reader.ReadLineAsync(token).ConfigureAwait(false);
                if (line is null) break;
                Debug.WriteLine($"aegis-core: {line}");
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (ObjectDisposedException)
        {
        }
        catch (IOException)
        {
        }
    }

    private async Task HealthLoopAsync(CancellationToken token)
    {
        while (!token.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(_options.HealthInterval, token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }

            if (_state != CoreConnectionState.Connected) continue;

            try
            {
                await SendRequestAsync<CoreHealth>(
                    IpcProtocol.Methods.SystemHealth,
                    new EmptyRequest(),
                    _options.HealthRequestTimeout,
                    token).ConfigureAwait(false);
                _healthFailures = 0;
            }
            catch (IpcException ex) when (ex.Code == IpcErrorCodes.RequestCancelled)
            {
                break;
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (Exception ex)
            {
                _healthFailures++;
                Debug.WriteLine($"CoreClient: health check failed ({_healthFailures}): {ex.Message}");
                if (_healthFailures >= 2)
                {
                    var process = _process;
                    if (IsAlive(process))
                    {
                        try
                        {
                            process!.Kill(entireProcessTree: true);
                        }
                        catch
                        {
                            // Exit handling below will observe the process state.
                        }
                    }
                    break;
                }
            }
        }
    }

    private async Task HandleProcessExitAsync(Process process)
    {
        await _stateLock.WaitAsync().ConfigureAwait(false);
        try
        {
            if (!ReferenceEquals(process, _process)) return;
            var stopping = _stopping || _disposed;
            CleanupProcessLocked();

            if (stopping)
            {
                SetState(CoreConnectionState.Disconnected, null);
                return;
            }

            if (_restartAttempts < _options.MaxRestartAttempts)
            {
                _restartAttempts++;
                var attempt = _restartAttempts;
                SetState(
                    CoreConnectionState.Restarting,
                    $"Core stopped unexpectedly. Restarting (attempt {attempt}/{_options.MaxRestartAttempts})...");
                _ = Task.Run(() => RestartAfterDelayAsync(attempt));
            }
            else
            {
                SetState(
                    CoreConnectionState.Disconnected,
                    $"Core stopped unexpectedly. Automatic restart failed after {_options.MaxRestartAttempts} attempts.");
            }
        }
        finally
        {
            _stateLock.Release();
        }
    }

    private async Task RestartAfterDelayAsync(int attempt)
    {
        var delay = TimeSpan.FromSeconds(Math.Pow(2, attempt - 1));
        try
        {
            await Task.Delay(delay).ConfigureAwait(false);
        }
        catch
        {
            return;
        }

        await _stateLock.WaitAsync().ConfigureAwait(false);
        try
        {
            if (_disposed || _stopping || _state != CoreConnectionState.Restarting) return;
            if (IsAlive(_process)) return;

            if (StartProcessLocked())
            {
                return;
            }

            if (_restartAttempts < _options.MaxRestartAttempts)
            {
                _restartAttempts++;
                var next = _restartAttempts;
                SetState(
                    CoreConnectionState.Restarting,
                    $"Core failed to start. Restarting (attempt {next}/{_options.MaxRestartAttempts})...");
                _ = Task.Run(() => RestartAfterDelayAsync(next));
            }
            else
            {
                SetState(
                    CoreConnectionState.Disconnected,
                    _lastError ?? "Core failed to start.");
            }
        }
        finally
        {
            _stateLock.Release();
        }
    }

    private async Task<JsonElement> SendRequestAsync(
        string method,
        object? parameters,
        TimeSpan timeout,
        CancellationToken cancellationToken)
    {
        var process = _process;
        var stdin = _stdin;
        if (!IsAlive(process) || stdin is null)
        {
            throw new IpcException(IpcErrorCodes.CoreDisconnected, "Core process is not running.", retryable: true);
        }

        var id = Interlocked.Increment(ref _nextRequestId);
        var pending = new PendingRequest();
        _pending[id] = pending;

        try
        {
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutCts.CancelAfter(timeout);
            using var registration = timeoutCts.Token.Register(() =>
            {
                if (!_pending.TryRemove(id, out var removed)) return;
                if (cancellationToken.IsCancellationRequested)
                {
                    removed.Completion.TrySetException(
                        new IpcException(IpcErrorCodes.RequestCancelled, "Request was cancelled."));
                }
                else
                {
                    removed.Completion.TrySetException(
                        new IpcException(
                            IpcErrorCodes.Timeout,
                            $"Core did not respond to '{method}' within {timeout.TotalSeconds:0.#} seconds.",
                            retryable: true));
                }
            });

            var line = JsonSerializer.Serialize(new IpcRequest(id, method, parameters), JsonDefaults.Options);
            try
            {
                await _writeLock.WaitAsync(timeoutCts.Token).ConfigureAwait(false);
                try
                {
                    await stdin.WriteLineAsync(line.AsMemory(), timeoutCts.Token).ConfigureAwait(false);
                    await stdin.FlushAsync(timeoutCts.Token).ConfigureAwait(false);
                }
                finally
                {
                    _writeLock.Release();
                }
            }
            catch (OperationCanceledException)
            {
                _pending.TryRemove(id, out _);
                if (cancellationToken.IsCancellationRequested)
                {
                    throw new IpcException(IpcErrorCodes.RequestCancelled, "Request was cancelled.");
                }
                throw new IpcException(
                    IpcErrorCodes.Timeout,
                    $"Core did not accept the '{method}' request within {timeout.TotalSeconds:0.#} seconds.",
                    retryable: true);
            }
            catch (Exception ex) when (ex is IOException or ObjectDisposedException or InvalidOperationException)
            {
                _pending.TryRemove(id, out _);
                throw new IpcException(IpcErrorCodes.CoreDisconnected, "Failed to send the request to Core.", retryable: true);
            }

            var message = await pending.Completion.Task.ConfigureAwait(false);
            if (message.Ok == true)
            {
                return message.Result ?? default;
            }

            var error = message.Error;
            throw new IpcException(
                error?.Code ?? IpcErrorCodes.InternalError,
                error?.Message ?? "Core returned an unspecified error.",
                error?.Retryable ?? false);
        }
        finally
        {
            _pending.TryRemove(id, out _);
        }
    }

    private async Task<T> SendRequestAsync<T>(
        string method,
        object? parameters,
        TimeSpan timeout,
        CancellationToken cancellationToken)
    {
        var result = await SendRequestAsync(method, parameters, timeout, cancellationToken).ConfigureAwait(false);
        try
        {
            return result.Deserialize<T>(JsonDefaults.Options)
                ?? throw new JsonException("Core returned an empty result.");
        }
        catch (JsonException ex)
        {
            throw new IpcException(
                IpcErrorCodes.InternalError,
                $"Core returned an invalid response: {ex.Message}",
                retryable: false);
        }
    }

    private static bool IsAlive(Process? process)
    {
        if (process is null) return false;
        try
        {
            return !process.HasExited;
        }
        catch
        {
            return false;
        }
    }
}
