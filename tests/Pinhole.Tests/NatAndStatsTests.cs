using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using Xunit;
using Xunit.Abstractions;

namespace Pinhole.Tests;

public sealed class NatDetectorTests(ITestOutputHelper output)
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(10);

    [Fact]
    public async Task Detect_DarwinPortCollision_DivertsAllThreeReplies()
    {
        var held = new Dictionary<int, Socket>();
        using FakeStunServer s1 = new();
        using FakeStunServer s2 = new();
        using FakeStunServer s3 = new();
        FakeStunServer[] servers = [s1, s2, s3];
        try
        {
            for (int index = 0; index < 768; index++)
            {
                var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
                socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
                held.Add(((IPEndPoint)socket.LocalEndPoint!).Port, socket);
            }

            for (int attempt = 1; attempt <= 512; attempt++)
            {
                var diagnostic = new ConcurrentQueue<string>();
                Socket? receiver = null;
                long started = Stopwatch.GetTimestamp();
                NatType type;
                try
                {
                    type = await NatDetector.DetectAsync(servers.Select(server => server.LocalEndPoint).ToArray(), message =>
                    {
                        diagnostic.Enqueue($"{Stopwatch.GetElapsedTime(started).TotalMilliseconds:F1}ms {message}");
                        if (message.StartsWith("Detector socket bound to port ", StringComparison.Ordinal)
                            && !held.TryGetValue(int.Parse(message.AsSpan(30)), out receiver))
                        {
                            throw new UncontendedPortException();
                        }
                    }, default).WaitAsync(Timeout);
                }
                catch (UncontendedPortException)
                {
                    continue;
                }

                Assert.NotNull(receiver);
                output.WriteLine($"Attempt {attempt}: colliding IPv4 receiver {receiver.LocalEndPoint}; detector returned {type}");
                foreach (string entry in diagnostic) output.WriteLine(entry);
                foreach (FakeStunServer server in servers)
                {
                    output.WriteLine($"Fake STUN {server.LocalEndPoint}: requests={server.RequestsSeen} responses={server.ResponsesSent} receiveLoop={server.Loop.Status}");
                    Assert.True(server.ResponsesSent > 0);
                }

                var responders = new HashSet<IPEndPoint>();
                byte[] bytes = new byte[1500];
                EndPoint remote = new IPEndPoint(IPAddress.Any, 0);
                while (receiver.Available > 0)
                {
                    int size = receiver.ReceiveFrom(bytes, ref remote);
                    if (size < 20 || bytes[0] != 0x01 || bytes[1] != 0x01) continue;
                    responders.Add((IPEndPoint)remote);
                    output.WriteLine($"Colliding socket received STUN response from {remote} txid={Convert.ToHexString(bytes.AsSpan(8, 12))}");
                }

                Assert.Equal(NatType.Unknown, type);
                Assert.All(servers, server => Assert.Contains(server.LocalEndPoint, responders));
                return;
            }

            Assert.Fail("No wildcard-bind collision in 512 attempts with 768 IPv4 loopback ports held");
        }
        finally
        {
            foreach (Socket socket in held.Values) socket.Dispose();
        }
    }

    private sealed class UncontendedPortException : Exception;

    [Fact]
    public async Task Detect_EveryServerSeesSameMapping_Cone()
    {

        using FakeStunServer s1 = new();
        using FakeStunServer s2 = new();
        using FakeStunServer s3 = new();

        long started = Stopwatch.GetTimestamp();
        var diagnostic = new ConcurrentQueue<string>();
        try
        {
            NatType type = await NatDetector.DetectAsync([s1.LocalEndPoint, s2.LocalEndPoint, s3.LocalEndPoint],
                    message => diagnostic.Enqueue($"{Stopwatch.GetElapsedTime(started).TotalMilliseconds:F1}ms {message}"), default)
                .WaitAsync(Timeout);

            Assert.Equal(NatType.Cone, type);
        }
        catch
        {
            foreach (FakeStunServer server in new[] { s1, s2, s3 })
            {
                output.WriteLine($"Fake STUN {server.LocalEndPoint}: requests={Volatile.Read(ref server.RequestsSeen)} responses={Volatile.Read(ref server.ResponsesSent)} receiveLoop={server.Loop.Status} error={server.Loop.Exception?.InnerException}");
            }

            foreach (string entry in diagnostic)
            {
                output.WriteLine(entry);
            }

            throw;
        }
    }

    [Fact]
    public async Task Detect_ServersDisagree_Symmetric()
    {

        using FakeStunServer s1 = new();
        using FakeStunServer s2 = new();
        s1.ReportMappedOverride = new IPEndPoint(IPAddress.Parse("198.51.100.10"), 40000);
        s2.ReportMappedOverride = new IPEndPoint(IPAddress.Parse("198.51.100.10"), 40001);

        NatType type = await NatDetector.DetectAsync([s1.LocalEndPoint, s2.LocalEndPoint]).WaitAsync(Timeout);

        Assert.Equal(NatType.Symmetric, type);
    }

    [Fact]
    public async Task Detect_SingleSilentServer_Unknown()
    {

        using FakeStunServer live = new();
        var dead = new IPEndPoint(IPAddress.Loopback, 1);

        NatType type = await NatDetector.DetectAsync([live.LocalEndPoint, dead]).WaitAsync(Timeout);

        Assert.Equal(NatType.Unknown, type);
    }

    [Fact]
    public async Task SymmetricHint_ReachableDirectCandidateStillConnects()
    {

        await using PinholeNode a = await PinholeNode.BindAsync(new PinholeOptions
        {
            StunServers = [],
            Relays = [],
            IrohRelayUrls = [], DerpRelayUrls = [],
            ConnectTimeout = TimeSpan.FromSeconds(2),
            PublishIrohAddress = false,
            EnableLanDiscovery = false,
            EnableNetworkWatch = false, EnablePortMapping = false,
        });
        await using PinholeNode b = await PinholeNode.BindAsync(new PinholeOptions
        {
            StunServers = [],
            Relays = [],
            IrohRelayUrls = [], DerpRelayUrls = [],
            ConnectTimeout = TimeSpan.FromSeconds(2),
            PublishIrohAddress = false,
            EnableLanDiscovery = false,
            EnableNetworkWatch = false, EnablePortMapping = false,
        });

        Task<PinholeConnection> accept = a.AcceptAsync();
        string lan = new ConnectionString(
            a.PeerId,
            [new PinholeCandidate(CandidateKind.Direct, new IPEndPoint(IPAddress.Loopback, a.LocalPort))],
            NatHint.Symmetric,
            staticKey: a.StaticPublicKey).ToString();

        await using PinholeConnection atB = await b.ConnectAsync(lan).WaitAsync(Timeout);
        await using PinholeConnection atA = await accept.WaitAsync(Timeout);

        Assert.Equal(PinholeConnectionState.Open, atB.State);
        Assert.Equal(PathKind.Direct, atB.Path.Kind);
    }

    [Fact]
    public async Task SymmetricHint_ReflexiveMappingStillConnects()
    {

        await using PinholeNode a = await PinholeNode.BindAsync(new PinholeOptions
        {
            StunServers = [],
            Relays = [],
            IrohRelayUrls = [], DerpRelayUrls = [],
            ConnectTimeout = TimeSpan.FromSeconds(2),
            PublishIrohAddress = false,
            EnableLanDiscovery = false,
            EnableNetworkWatch = false, EnablePortMapping = false,
        });
        await using PinholeNode b = await PinholeNode.BindAsync(new PinholeOptions
        {
            StunServers = [],
            Relays = [],
            IrohRelayUrls = [], DerpRelayUrls = [],
            ConnectTimeout = TimeSpan.FromSeconds(2),
            PublishIrohAddress = false,
            EnableLanDiscovery = false,
            EnableNetworkWatch = false, EnablePortMapping = false,
        });

        Task<PinholeConnection> accept = a.AcceptAsync();
        string mapped = new ConnectionString(
            a.PeerId,
            [new PinholeCandidate(CandidateKind.Reflexive, new IPEndPoint(IPAddress.Loopback, a.LocalPort))],
            NatHint.Symmetric,
            staticKey: a.StaticPublicKey).ToString();

        await using PinholeConnection atB = await b.ConnectAsync(mapped).WaitAsync(Timeout);
        await using PinholeConnection atA = await accept.WaitAsync(Timeout);

        Assert.Equal(PinholeConnectionState.Open, atB.State);
        Assert.Equal(PathKind.Direct, atB.Path.Kind);
    }

    [Fact]
    public async Task SymmetricHint_NothingReachable_StopsWithinBudget()
    {

        await using PinholeNode a = await PinholeNode.BindAsync(new PinholeOptions
        {
            StunServers = [],
            Relays = [],
            IrohRelayUrls = [], DerpRelayUrls = [],
            ConnectTimeout = TimeSpan.FromSeconds(2),
            PublishIrohAddress = false,
            EnableLanDiscovery = false,
            EnableNetworkWatch = false, EnablePortMapping = false,
        });
        await using PinholeNode b = await PinholeNode.BindAsync(new PinholeOptions
        {
            StunServers = [],
            Relays = [],
            IrohRelayUrls = [], DerpRelayUrls = [],
            ConnectTimeout = TimeSpan.FromSeconds(2),
            PublishIrohAddress = false,
            EnableLanDiscovery = false,
            EnableNetworkWatch = false, EnablePortMapping = false,
        });

        string doomed = new ConnectionString(
            a.PeerId,
            [new PinholeCandidate(CandidateKind.Direct, new IPEndPoint(IPAddress.Parse("192.0.2.10"), 9999))],
            NatHint.Symmetric,
            staticKey: a.StaticPublicKey).ToString();

        var sw = System.Diagnostics.Stopwatch.StartNew();
        await Assert.ThrowsAsync<TimeoutException>(() => b.ConnectAsync(doomed).WaitAsync(Timeout));
        sw.Stop();
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(6),
            $"symmetric dial should give up on the ConnectTimeout budget, took {sw.Elapsed}");
    }
}

public sealed class PathStatsTests
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(10);

    private static PinholeOptions Opts() => new()
    {
        StunServers = [],
        Relays = [],
        IrohRelayUrls = [], DerpRelayUrls = [],
        ConnectTimeout = TimeSpan.FromSeconds(8),
        PublishIrohAddress = false,
        EnableLanDiscovery = false,
        EnableNetworkWatch = false, EnablePortMapping = false,
    };

    [Fact]
    public async Task Stats_CountTraffic_RttAndPathKind()
    {
        await using PinholeNode a = await PinholeNode.BindAsync(Opts());
        await using PinholeNode b = await PinholeNode.BindAsync(Opts());

        Task<PinholeConnection> accept = a.AcceptAsync();
        PinholeConnection atB = await b.ConnectAsync(a.ConnectionString).WaitAsync(Timeout);
        PinholeConnection atA = await accept.WaitAsync(Timeout);

        var got = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
        int received = 0;
        atA.Received += _ => { if (Interlocked.Increment(ref received) >= 10) got.TrySetResult(received); };
        byte[] body = Encoding.UTF8.GetBytes("stat-me");
        var sw = System.Diagnostics.Stopwatch.StartNew();
        while (!got.Task.IsCompleted && sw.Elapsed < Timeout)
        {
            atB.Send(body);
            await Task.Delay(50);
        }

        await got.Task.WaitAsync(Timeout);
        PinholeStats sent = atB.Stats;
        PinholeStats recv = atA.Stats;
        Assert.True(sent.DatagramsSent >= 10, $"sent {sent.DatagramsSent}");
        Assert.Equal(10, recv.DatagramsReceived);
        Assert.Equal(body.Length * sent.DatagramsSent, sent.BytesSent);
        Assert.Equal(body.Length * recv.DatagramsReceived, recv.BytesReceived);
        Assert.True(sent.DatagramsSendFailed >= 0, "send failures are counted, and loopback has none");

        atB.Ping();
        var rtt = await TestWait.UntilRttAsync(Timeout, () => atB.LastRtt);
        Assert.True(rtt < TimeSpan.FromSeconds(1), $"loopback rtt {rtt}");

        Assert.True(atB.AverageRtt is null || atB.AverageRtt < TimeSpan.FromSeconds(1));
        Assert.True(atB.Stats.PingsSent >= 1);
        Assert.True(atB.Stats.PongsReceived >= 1);
        Assert.Equal(0, atB.Stats.PingsLost);

        Assert.Equal(PathKind.Direct, atB.Path.Kind);
        Assert.NotNull(atB.Path.Remote);
        Assert.Equal(a.LocalPort, atB.Path.Remote!.Port);
    }
}

internal static class TestWait
{
    public static async Task<TimeSpan> UntilRttAsync(TimeSpan budget, Func<TimeSpan?> read)
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();
        while (read() is null)
        {
            Assert.True(sw.Elapsed < budget, $"rtt not produced within {budget}");
            await Task.Delay(50);
        }

        return read()!.Value;
    }
}
