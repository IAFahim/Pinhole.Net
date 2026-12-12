using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using Pinhole;

if (args is ["extended", .. var scenarioArgs])
    return await ExtendedScenario.RunAsync(scenarioArgs);

const int rounds = 3;
if (args is not ["host" or "dialer", "direct" or "relay", _, _, _, _])
{
    Console.Error.WriteLine("Expected role, route, local IP, services IP, exchange path, and TURN key path.");
    return 2;
}

string role = args[0];
bool host = role == "host";
bool direct = args[1] == "direct";
string exchange = args[4];
string phase = "bind";
using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(45));
CancellationToken ct = deadline.Token;
try
{
    IPAddress local = IPAddress.Parse(args[2]);
    IPAddress services = IPAddress.Parse(args[3]);
    var relayUrl = new Uri($"https://{services}:8443/");
    var turn = new IPEndPoint(services, 3478);
    var bindBudget = TimeSpan.FromSeconds(4);
    long bindStarted = Stopwatch.GetTimestamp();
    await using var node = await PinholeNode.BindAsync(new PinholeOptions
    {
        Bind = new IPEndPoint(local, 0),
        StunServers = direct ? [turn] : [],
        Relays = direct ? [] : [new TurnServerConfig(turn, "pinhole", File.ReadAllText(args[5]).Trim())],
        IrohRelayUrls = [relayUrl],
        DerpRelayUrls = [],
        RelaySignalingOnly = direct,
        EnableTcpTransport = false,
        EnableInterfaceCandidates = false,
        EnableLanDiscovery = false,
        EnableNetworkWatch = false,
        EnablePortMapping = false,
        EnablePortPrediction = false,
        PublishIrohAddress = false,
        Listen = host,
        BindProbeBudget = bindBudget,
        ConnectTimeout = TimeSpan.FromSeconds(10),
        ReceiveBufferCapacity = 8,
    }, ct);
    TimeSpan bindElapsed = Stopwatch.GetElapsedTime(bindStarted);
    if (!direct && (bindElapsed < bindBudget - TimeSpan.FromSeconds(1) ||
        bindElapsed > bindBudget + TimeSpan.FromSeconds(2)))
        throw new ScenarioFailure($"Blocked TURN bind took {bindElapsed.TotalMilliseconds:F0} ms with a {bindBudget.TotalMilliseconds:F0} ms budget.");

    ConnectionString own = ConnectionString.Parse(node.ConnectionString);
    IPEndPoint? mapped = Reflexive(own);
    if (direct && (mapped is null || mapped.Address.Equals(local)))
        throw new ScenarioFailure("STUN did not observe an IPv4 NAT mapping.");
    if (host && !own.Candidates.Any(c => c.Kind == CandidateKind.IrohRelay && c.RelayUrl == relayUrl))
        throw new ScenarioFailure("The listener did not register with the local HTTPS relay.");
    if (!direct && own.Candidates.Any(c => c.Kind == CandidateKind.Relay))
        throw new ScenarioFailure("UDP TURN unexpectedly allocated a relay address.");

    File.WriteAllText($"{exchange}.{role}", own.ToString());
    Emit(new { phase = "ready", role, local = local.ToString(), mapped = mapped?.ToString(), bindMs = (long)bindElapsed.TotalMilliseconds });

    phase = "connect";
    await using PinholeConnection connection = host
        ? await node.AcceptAsync(ct)
        : await node.ConnectAsync(File.ReadAllText($"{exchange}.host"), ct);
    ConnectionString peer = ConnectionString.Parse(File.ReadAllText($"{exchange}.{(host ? "dialer" : "host")}"));
    IPEndPoint? peerMapping = Reflexive(peer);

    phase = "exchange";
    if (direct)
    {
        CheckPath(connection, peer, direct, peerMapping, relayUrl);
        await CountDirectTrafficAsync(peerMapping!, ct);
        if (host)
            File.WriteAllText(exchange + ".counting", "");
        else
            while (!File.Exists(exchange + ".counting"))
                await Task.Delay(25, ct);
    }

    for (int round = 0; round < rounds; round++)
    {
        if (host)
        {
            ReadOnlyMemory<byte> payload = await ReceiveAsync(connection, ct);
            CheckPath(connection, peer, direct, peerMapping, relayUrl);
            connection.Send(payload.Span);
        }
        else
        {
            CheckPath(connection, peer, direct, peerMapping, relayUrl);
            byte[] payload = RandomNumberGenerator.GetBytes(64 << round);
            connection.Send(payload);
            ReadOnlyMemory<byte> reply = await ReceiveAsync(connection, ct);
            if (!reply.Span.SequenceEqual(payload))
                throw new ScenarioFailure("The encrypted echo returned different bytes.");
        }
    }

    PinholePath path = CheckPath(connection, peer, direct, peerMapping, relayUrl);
    if (host)
    {
        while (!File.Exists(exchange + ".verified"))
            await Task.Delay(25, ct);
    }
    else
    {
        File.WriteAllText(exchange + ".verified", "");
    }

    Emit(new
    {
        phase = "complete", role, result = "pass", socket = "SystemUdpSocket",
        path = path.Kind.ToString(), protocol = direct ? "udp" : "iroh-wss/tcp",
        encrypted = connection.IsEncrypted, echoes = rounds,
        remote = path.Remote?.ToString(), relay = path.RelayUrl?.AbsoluteUri,
    });
    return 0;
}
catch (Exception error)
{
    Emit(new { phase, role, result = "fail", error = error.GetType().Name, detail = (error as ScenarioFailure)?.Message });
    return 1;
}

static IPEndPoint? Reflexive(ConnectionString ticket) => ticket.Candidates
    .FirstOrDefault(c => c.Kind == CandidateKind.Reflexive && c.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
    ?.Address;

static async Task CountDirectTrafficAsync(IPEndPoint mapping, CancellationToken ct)
{
    using var nft = Process.Start(new ProcessStartInfo("nft", "-f -") { RedirectStandardInput = true })
        ?? throw new ScenarioFailure("Could not start nft.");
    await nft.StandardInput.WriteLineAsync($"add rule inet pinhole ingress ip saddr {mapping.Address} udp sport {mapping.Port} counter name direct_rx");
    await nft.StandardInput.WriteLineAsync($"add rule inet pinhole egress ip daddr {mapping.Address} udp dport {mapping.Port} counter name direct_tx");
    nft.StandardInput.Close();
    await nft.WaitForExitAsync(ct);
    if (nft.ExitCode != 0)
        throw new ScenarioFailure("Could not install counters for the peer's STUN mapping.");
}

static PinholePath CheckPath(PinholeConnection connection, ConnectionString peer, bool direct, IPEndPoint? mapping, Uri relay)
{
    if (!connection.IsEncrypted || connection.PeerId != peer.PeerId || peer.StaticKey is null ||
        connection.RemoteStaticKey is not { } actualKey || !actualKey.AsSpan().SequenceEqual(peer.StaticKey))
        throw new ScenarioFailure("The connection did not authenticate the invited peer.");

    PinholePath path = connection.Path;
    if (direct)
    {
        if (path.Kind != PathKind.Direct || path.Transport != DirectTransport.Udp || mapping is null ||
            !mapping.Equals(path.Remote))
            throw new ScenarioFailure($"Expected direct UDP to the STUN mapping {mapping}, got {path.Kind}/{path.Transport} {path.Remote}.");
    }
    else if (path.Kind != PathKind.Relay || path.RelayUrl != relay || path.Remote is not null)
    {
        throw new ScenarioFailure("Expected the configured iroh HTTPS relay route.");
    }

    return path;
}

static async Task<ReadOnlyMemory<byte>> ReceiveAsync(PinholeConnection connection, CancellationToken ct) =>
    await connection.ReceiveAsync(ct).AsTask().WaitAsync(TimeSpan.FromSeconds(5), ct)
    ?? throw new ScenarioFailure("The connection closed before the echo completed.");

static void Emit(object evidence) => Console.WriteLine(JsonSerializer.Serialize(evidence));

sealed class ScenarioFailure(string message) : Exception(message);
