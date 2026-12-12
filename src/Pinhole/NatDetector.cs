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
    public static async Task<NatType> DetectAsync(IReadOnlyList<IPEndPoint> servers, CancellationToken ct = default)
        => await DetectAsync(servers, null, ct).ConfigureAwait(false);

    internal static async Task<NatType> DetectAsync(IReadOnlyList<IPEndPoint> servers, Action<string>? diagnostic, CancellationToken ct)
    {
        if (servers.Count < 2)
        {
            return NatType.Unknown;
        }

        using var socket = new PeerSocket(0x4E, null, diagnostic);
        diagnostic?.Invoke($"Detector socket bound to port {socket.LocalPort}");
        var seen = new List<IPEndPoint>();
        foreach (IPEndPoint server in servers)
        {
            IPEndPoint mapped;
            try
            {

                using var probeCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                probeCts.CancelAfter(TimeSpan.FromSeconds(3));
                mapped = await socket.ProbeStunAsync(server, probeCts.Token).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is SocketException or TimeoutException or OperationCanceledException)
            {
                diagnostic?.Invoke($"Probe {server} ended with {ex.GetType().Name}: {ex.Message}");
                ct.ThrowIfCancellationRequested();
                continue;
            }

            seen.Add(mapped);
            diagnostic?.Invoke($"Probe {server} accepted mapping {mapped}");
        }

        return Classify(seen);
    }

    internal static NatType Classify(IReadOnlyList<IPEndPoint> observations)
    {
        var comparable = observations.GroupBy(ep => ep.AddressFamily).Where(group => group.Count() >= 2).ToArray();
        if (comparable.Length == 0) return NatType.Unknown;
        return comparable.Any(group => group.Distinct().Count() > 1) ? NatType.Symmetric : NatType.Cone;
    }
}
