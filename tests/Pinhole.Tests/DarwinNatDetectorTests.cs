using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using Xunit;
using Xunit.Abstractions;

namespace Pinhole.Tests;

[Collection(nameof(ProcessResourceCollection))]
public sealed class DarwinNatDetectorTests(ITestOutputHelper output)
{
    [MacOSFact]
    public async Task Detect_WithDarwinIpv4PortsHeld_AlwaysReportsCone()
    {
        bool stress = Environment.GetEnvironmentVariable("PINHOLE_DARWIN_NAT_STRESS") == "1";
        int portCount = stress ? 768 : 128;
        int attempts = stress ? 512 : 128;
        using FakeStunServer first = new();
        using FakeStunServer second = new();
        using FakeStunServer third = new();
        IPEndPoint[] servers = [first.LocalEndPoint, second.LocalEndPoint, third.LocalEndPoint];
        var held = new List<Socket>(portCount);
        try
        {
            for (int i = 0; i < portCount; i++)
            {
                var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
                held.Add(socket);
                socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            }

            using var nativeDeadline = new CancellationTokenSource(TimeSpan.FromMinutes(stress ? 4 : 1));
            for (int attempt = 1; attempt <= attempts; attempt++)
            {
                NatType type = await NatDetector.DetectAsync(servers, nativeDeadline.Token);
                if (type != NatType.Cone) output.WriteLine($"Attempt {attempt} of {attempts}: {type}");
                Assert.Equal(NatType.Cone, type);
            }
            output.WriteLine($"Native IPv4 bind: {attempts}/{attempts} Cone results with {portCount} ports held.");

            if (stress)
            {
                using var controlDeadline = new CancellationTokenSource(TimeSpan.FromMinutes(4));
                await VerifyDualStackCollisionAsync(servers, held, attempts, controlDeadline.Token);
            }
        }
        finally
        {
            foreach (Socket socket in held) socket.Dispose();
        }
    }

    private async Task VerifyDualStackCollisionAsync(IPEndPoint[] servers, List<Socket> held, int attempts, CancellationToken ct)
    {
        for (int attempt = 1; attempt <= attempts; attempt++)
        {
            NatType type = await NatDetector.DetectAsync(servers, static _ => new PeerSocket(0x4E), ct);
            if (type == NatType.Cone) continue;
            Assert.Equal(NatType.Unknown, type);
            Socket receiver = Assert.Single(held, socket => socket.Available > 0);
            var responders = new HashSet<IPEndPoint>();
            byte[] packet = new byte[512];
            EndPoint source = new IPEndPoint(IPAddress.Any, 0);
            while (receiver.Available > 0)
            {
                int size = receiver.ReceiveFrom(packet, ref source);
                if (size >= 20 && BinaryPrimitives.ReadUInt16BigEndian(packet) == 0x0101 &&
                    BinaryPrimitives.ReadUInt32BigEndian(packet.AsSpan(4)) == 0x2112A442)
                    responders.Add((IPEndPoint)source);
            }
            Assert.All(servers, server => Assert.Contains(server, responders));
            output.WriteLine($"Dual-stack bind: attempt {attempt} returned Unknown. {receiver.LocalEndPoint} received responses from all three STUN servers.");
            return;
        }
        Assert.Fail($"The dual-stack control did not reproduce a collision in {attempts} attempts.");
    }

    private sealed class MacOSFactAttribute : FactAttribute
    {
        public MacOSFactAttribute()
        {
            if (!OperatingSystem.IsMacOS()) Skip = "Requires Darwin UDP port allocation.";
        }
    }
}
