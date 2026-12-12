using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Json;
using Pinhole;
using Pinhole.Turn;

sealed class ExtendedScenario(string role, string scenario, IPAddress services, string exchange, string turnKey)
{
    private readonly bool _host = role == "host";
    private readonly bool _routeChange = scenario == "route-change";
    private readonly bool _wrongTlsName = scenario == "turn-tls-wrong-name";
    private readonly TurnTransport? _turn = scenario switch
    {
        "turn-udp" => TurnTransport.Udp,
        "turn-tcp" => TurnTransport.Tcp,
        "turn-tls" or "turn-tls-wrong-name" => TurnTransport.Tls,
        _ => null,
    };
    private readonly Uri _relay = new($"https://{services}:8443/");
    private string _phase = "bind";
    private Stopwatch? _transition;
    private PinholeConnectionState? _failureState;
    private int _sendRejections;

    public static Task<int> RunAsync(string[] args) => args is ["host" or "dialer", _, _, _, _]
        ? new ExtendedScenario(args[0], args[1], IPAddress.Parse(args[2]), args[3], args[4]).RunAsync()
        : Task.FromResult(2);

    private async Task<int> RunAsync()
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        CancellationToken ct = deadline.Token;
        try
        {
            var turnEndpoint = new IPEndPoint(services, _turn == TurnTransport.Tls ? 5349 : 3478);
            await using var node = await PinholeNode.BindAsync(new PinholeOptions
            {
                StunServers = _routeChange ? [turnEndpoint] : [],
                Relays = _turn is { } transport
                    ? [new TurnServerConfig(turnEndpoint, "pinhole", File.ReadAllText(turnKey).Trim())
                    {
                        Transport = transport,
                        TlsServerName = _wrongTlsName ? "wrong.example" : null,
                    }]
                    : [],
                IrohRelayUrls = _turn is null ? [_relay] : [],
                DerpRelayUrls = [],
                RelaySignalingOnly = _routeChange,
                EnableDirectUdp = _routeChange,
                EnableTcpTransport = false,
                EnableInterfaceCandidates = false,
                EnableLanDiscovery = false,
                EnableNetworkWatch = _routeChange,
                EnablePortMapping = false,
                EnablePortPrediction = false,
                PublishIrohAddress = false,
                StunRefreshInterval = _routeChange ? TimeSpan.FromSeconds(1) : TimeSpan.Zero,
                Listen = _host,
                BindProbeBudget = TimeSpan.FromSeconds(5),
                ConnectTimeout = TimeSpan.FromSeconds(10),
                ReceiveBufferCapacity = 32,
            }, ct);

            ConnectionString ticket = ConnectionString.Parse(node.ConnectionString);
            if (_wrongTlsName)
            {
                if (ticket.Candidates.Any(c => c.Kind == CandidateKind.Relay))
                    throw new ScenarioFailure("TURN TLS allocated despite the wrong server name.");
                Emit(new { phase = "complete", role, result = "pass", relayCandidates = 0 });
                return 0;
            }
            if (_turn is not null && !ticket.Candidates.Any(c => c.Kind == CandidateKind.Relay && c.RelayServer?.Equals(turnEndpoint) == true))
                throw new ScenarioFailure("The configured TURN transport did not allocate a relay address.");
            if (_turn is null && !ticket.Candidates.Any(c => c.Kind == CandidateKind.IrohRelay && c.RelayUrl == _relay))
                throw new ScenarioFailure("The local iroh relay was not ready.");

            File.WriteAllText($"{exchange}.{role}", ticket.ToString());
            Emit(new { phase = "ready", role });

            _phase = "connect";
            await using PinholeConnection connection = _host
                ? await node.AcceptAsync(ct)
                : await node.ConnectAsync(File.ReadAllText(exchange + ".host"), ct);
            ConnectionString peer = ConnectionString.Parse(File.ReadAllText($"{exchange}.{(_host ? "dialer" : "host")}"));
            if (!connection.IsEncrypted || connection.PeerId != peer.PeerId || peer.StaticKey is null ||
                connection.RemoteStaticKey is not { } key || !key.AsSpan().SequenceEqual(peer.StaticKey))
                throw new ScenarioFailure("The peer identity was not authenticated.");

            CheckPath(connection, peer);
            Emit(new { phase = "connected", role, path = connection.Path.Kind.ToString() });
            try
            {
                if (_host)
                    await EchoAsync(connection, peer, ct);
                else
                    await DialAsync(connection, peer, ct);
            }
            catch
            {
                _failureState = connection.State;
                throw;
            }
            return 0;
        }
        catch (Exception error)
        {
            Emit(new { phase = _phase, role, result = "fail", error = error.GetType().Name,
                detail = (error as ScenarioFailure)?.Message, elapsedMs = _transition?.ElapsedMilliseconds,
                state = _failureState?.ToString(), sendRejections = _sendRejections });
            return 1;
        }
        finally
        {
            if (!_host) File.WriteAllText(exchange + ".done", "");
        }
    }

    private async Task EchoAsync(PinholeConnection connection, ConnectionString peer, CancellationToken ct)
    {
        _phase = "echo";
        IPEndPoint? initialRemote = null;
        Task done = WaitSignalAsync("done", ct);
        while (!done.IsCompleted)
        {
            Task<ReadOnlyMemory<byte>?> read = connection.ReceiveAsync(ct).AsTask();
            if (await Task.WhenAny(read, done) == done) break;
            if (await read is not { Length: >= 3 } payload) break;

            PinholePath path = CheckPath(connection, peer);
            if (payload.Span[0] == 0)
                initialRemote ??= path.Remote;
            if (_routeChange && payload.Span[0] == 1)
            {
                if (initialRemote is null || path.Remote is not { } current || current.Address.Equals(initialRemote.Address)) continue;
                Emit(new { phase = "rebound", role, before = initialRemote.ToString(), after = current.ToString() });
            }

            TrySend(connection, payload.Span, recovering: _turn is null && payload.Span[0] == 1);
        }
    }

    private async Task DialAsync(PinholeConnection connection, ConnectionString peer, CancellationToken ct)
    {
        int echoes;
        if (_turn is not null)
        {
            await WaitSignalAsync("start", ct);
            _phase = "data";
            for (byte round = 0; round < 3; round++)
                await ExchangeAsync(connection, 0, round, 256 << round, TimeSpan.FromSeconds(3), ct);
            echoes = 3;
        }
        else
        {
            _phase = "initial";
            await ExchangeAsync(connection, 0, 0, 256, TimeSpan.FromSeconds(5), ct);
            CheckPath(connection, peer);
            Emit(new { phase = "initial", role, path = connection.Path.Kind.ToString() });
            await WaitSignalAsync("changed", ct);
            _phase = "afterChange";
            _transition = Stopwatch.StartNew();
            await ExchangeAsync(connection, 1, 0, 256, TimeSpan.FromSeconds(15), ct);
            echoes = 2;
        }

        PinholePath path = CheckPath(connection, peer);
        string socket = _turn switch
        {
            TurnTransport.Udp => "Socket/UDP",
            TurnTransport.Tcp => "NetworkStream",
            TurnTransport.Tls => "SslStream",
            _ => _routeChange ? "SystemUdpSocket" : "ClientWebSocket",
        };
        Emit(new { phase = "complete", role, result = "pass", path = path.Kind.ToString(),
            protocol = _turn?.ToString() ?? (_routeChange ? "udp" : "iroh-wss/tcp"),
            socket, encrypted = connection.IsEncrypted, echoes,
            elapsedMs = _transition?.ElapsedMilliseconds, remote = path.Remote?.ToString(), sendRejections = _sendRejections });
    }

    private PinholePath CheckPath(PinholeConnection connection, ConnectionString peer)
    {
        PinholePath path = connection.Path;
        bool matches = _turn is not null
            ? path.Kind == PathKind.Relay && path.RelayUrl is null &&
                peer.Candidates.Any(c => c.Kind == CandidateKind.Relay && c.Address.Equals(path.Remote))
            : _routeChange
                ? path.Kind == PathKind.Direct && path.Transport == DirectTransport.Udp && path.Remote is not null
                : path.Kind == PathKind.Relay && path.RelayUrl == _relay;
        return matches ? path : throw new ScenarioFailure($"Unexpected {path.Kind}/{path.Transport} path.");
    }

    private async Task WaitSignalAsync(string signal, CancellationToken ct)
    {
        while (!File.Exists($"{exchange}.{signal}")) await Task.Delay(20, ct);
    }

    private async Task ExchangeAsync(PinholeConnection connection, byte stage, byte round, int size, TimeSpan timeout, CancellationToken ct)
    {
        byte[] message = RandomNumberGenerator.GetBytes(size);
        message[0] = stage;
        message[1] = round;
        Stopwatch elapsed = Stopwatch.StartNew();
        while (elapsed.Elapsed < timeout)
        {
            TrySend(connection, message, recovering: stage == 1);
            using var receive = CancellationTokenSource.CreateLinkedTokenSource(ct);
            receive.CancelAfter(TimeSpan.FromMilliseconds(200));
            try
            {
                while (true)
                {
                    ReadOnlyMemory<byte> reply = await connection.ReceiveAsync(receive.Token)
                        ?? throw new EndOfStreamException("The logical connection closed before an echo arrived.");
                    if (reply.Length < 2 || reply.Span[0] != stage || reply.Span[1] != round) continue;
                    if (!reply.Span.SequenceEqual(message)) throw new ScenarioFailure("Echo payload mismatch.");
                    return;
                }
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
            }
        }
        throw new TimeoutException("The logical connection did not echo within the scenario deadline.");
    }

    private void TrySend(PinholeConnection connection, ReadOnlySpan<byte> payload, bool recovering)
    {
        try
        {
            connection.Send(payload);
        }
        catch (Exception error) when (recovering && (error is SocketException || error is InvalidOperationException
            {
                Message: "connection is not open yet" or "connection is dead: no usable path (call RoamNowAsync to recover)" or "no usable path",
            }))
        {
            if (++_sendRejections == 1)
            {
                string detail = error is SocketException socket ? socket.SocketErrorCode.ToString() : error.Message;
                Emit(new { phase = "send-rejected", role, error = error.GetType().Name, detail,
                    state = connection.State.ToString(), elapsedMs = _transition?.ElapsedMilliseconds });
            }
        }
    }

    private static void Emit(object evidence) => Console.WriteLine(JsonSerializer.Serialize(evidence));
}
