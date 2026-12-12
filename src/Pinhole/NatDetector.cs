using System.Net;
using System.Net.Sockets;
using System.Diagnostics.CodeAnalysis;

namespace Pinhole;

public enum NatType
{
    Unknown,

    Cone,

    Symmetric,
}

public static class NatDetector
{
    public static async Task<NatBehaviorReport> InspectAsync(IPEndPoint server, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(server);
        if (!StunBindingMessage.Usable(server)) throw new ArgumentException("A unicast STUN endpoint with a port is required", nameof(server));
        await using var node = await PinholeNode.BindAsync(new PinholeOptions
        {
            Bind = new(server.AddressFamily == AddressFamily.InterNetwork ? IPAddress.Any : IPAddress.IPv6Any, 0),
            StunServers = [], Relays = [], IrohRelayUrls = [], DerpRelayUrls = [], Listen = false, PublishIrohAddress = false,
            Encryption = PinholeEncryption.Disabled, EnableTcpTransport = false, EnableInterfaceCandidates = false,
            EnablePortMapping = false, EnableLanDiscovery = false, EnableNetworkWatch = false,
            EnablePathValidation = false, EnablePmtud = false, StunRefreshInterval = TimeSpan.Zero,
        }, ct).ConfigureAwait(false);
        return await NatBehaviorMeasurement.InspectAsync(node.Engine.DiagnosticLocalEndpoint, server,
            node.Engine.ProbeBindingAsync, ct).ConfigureAwait(false);
    }

    [SuppressMessage("ApiDesign", "RS0026", Justification = "These existing optional cancellation-token overloads must retain their published source and reflection contracts.")]
    public static async Task<NatType> DetectAsync(CancellationToken ct = default)
    {
        PinholeOptions defaults = await PinholeOptions.DefaultAsync(ct).ConfigureAwait(false);
        return await DetectAsync(defaults.ResolvedStun, ct).ConfigureAwait(false);
    }

    [SuppressMessage("ApiDesign", "RS0026", Justification = "These existing optional cancellation-token overloads must retain their published source and reflection contracts.")]
    public static Task<NatType> DetectAsync(IReadOnlyList<IPEndPoint> servers, CancellationToken ct = default) =>
        DetectAsync(servers, static family => new PeerSocket(0x4E, family), ct);

    internal static async Task<NatType> DetectAsync(IReadOnlyList<IPEndPoint> servers,
        Func<AddressFamily, PeerSocket> createSocket, CancellationToken ct)
    {
        if (servers.Count < 2)
        {
            return NatType.Unknown;
        }

        PeerSocket? ipv4 = null;
        PeerSocket? ipv6 = null;
        bool ipv4Unavailable = false;
        bool ipv6Unavailable = false;
        var seenV4 = new List<IPEndPoint>();
        var seenV6 = new List<IPEndPoint>();
        try
        {
            foreach (IPEndPoint server in servers)
            {
                ct.ThrowIfCancellationRequested();
                bool useIpv4 = server.AddressFamily == AddressFamily.InterNetwork || server.Address.IsIPv4MappedToIPv6;
                if (useIpv4 ? ipv4Unavailable : ipv6Unavailable) continue;

                PeerSocket socket;
                try
                {
                    socket = useIpv4
                        ? ipv4 ??= createSocket(AddressFamily.InterNetwork)
                        : ipv6 ??= createSocket(AddressFamily.InterNetworkV6);
                }
                catch (SocketException)
                {
                    ct.ThrowIfCancellationRequested();
                    if (useIpv4) ipv4Unavailable = true;
                    else ipv6Unavailable = true;
                    continue;
                }

                try
                {
                    using var probeCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    probeCts.CancelAfter(TimeSpan.FromSeconds(3));
                    IPEndPoint mapped = await socket.ProbeStunAsync(server, probeCts.Token).ConfigureAwait(false);
                    (useIpv4 ? seenV4 : seenV6).Add(mapped);
                }
                catch (Exception ex) when (ex is SocketException or TimeoutException or OperationCanceledException)
                {
                    ct.ThrowIfCancellationRequested();
                }
            }
        }
        finally
        {
            ipv6?.Dispose();
            ipv4?.Dispose();
        }

        NatType v4 = Classify(seenV4);
        NatType v6 = Classify(seenV6);
        if (v4 == NatType.Symmetric || v6 == NatType.Symmetric) return NatType.Symmetric;
        return v4 == NatType.Cone || v6 == NatType.Cone ? NatType.Cone : NatType.Unknown;
    }

    internal static NatType Classify(IReadOnlyList<IPEndPoint> observations)
    {
        var comparable = observations.GroupBy(ep => ep.AddressFamily).Where(group => group.Count() >= 2).ToArray();
        if (comparable.Length == 0) return NatType.Unknown;
        return comparable.Any(group => group.Distinct().Count() > 1) ? NatType.Symmetric : NatType.Cone;
    }
}
