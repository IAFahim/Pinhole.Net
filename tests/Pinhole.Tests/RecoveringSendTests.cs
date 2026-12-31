using System.Collections.Concurrent;
using System.Net;
using System.Text;
using Pinhole.Sim;
using Xunit;
using Xunit.Abstractions;

namespace Pinhole.Tests;

public sealed class RecoveringSendTests(ITestOutputHelper output)
{
    private static IPEndPoint At(string address) => new(IPAddress.Parse(address), 0);

    private static async Task<(PinholeConnection Dialer, PinholeConnection Listener)> PairAsync(
        PinholeNode listener, PinholeNode dialer)
    {
        Task<PinholeConnection> accept = listener.AcceptAsync();
        PinholeConnection conn = await dialer.ConnectAsync(listener.ConnectionString).WaitAsync(TestBudget.Handshake);
        PinholeConnection atListener = await accept.WaitAsync(TestBudget.Handshake);
        Assert.Equal(PinholeConnectionState.Open, conn.State);
        await TestPoll.UntilAsync(TestBudget.Io, () => conn.Path.Kind == PathKind.Direct);
        return (conn, atListener);
    }

    private static async Task ExchangeAsync(PinholeConnection from, PinholeConnection to, string marker)
    {
        var got = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        void Receive(ReadOnlySpan<byte> bytes)
        {
            string text = Encoding.UTF8.GetString(bytes);
            if (text == marker) got.TrySetResult(text);
        }

        to.Received += Receive;
        try
        {
            from.Send(Encoding.UTF8.GetBytes(marker));
            Assert.Equal(marker, await got.Task.WaitAsync(TestBudget.Io));
        }
        finally
        {
            to.Received -= Receive;
        }
    }

    private static PinholeOptions RoamingOptions(VirtualLab lab, TimeSpan timeout)
    {
        int binds = 0;
        return lab.BaseOptions(o => o with { ConnectTimeout = timeout }) with
        {
            UdpSocketFactory = _ => Interlocked.Increment(ref binds) == 1
                ? lab.Net.CreateHost(new IPEndPoint(IPAddress.Parse("198.51.100.20"), 31001))
                : lab.Net.CreateHost(new IPEndPoint(IPAddress.Parse("2001:db8::20"), 31000 + binds)),
        };
    }

    private static (LinkRule Out, LinkRule In) MakeNewPathUnavailable(VirtualLab lab)
    {
        lab.Net.AddRule(LinkRule.Blackhole(Subnet.Parse(VirtualLab.Hosts4SecondRegion)));
        Subnet a = Subnet.Parse("192.0.2.10/32");
        Subnet b = Subnet.Parse("2001:db8::20/128");
        LinkRule outbound = LinkRule.Directional(b, a, dropAll: true);
        LinkRule inbound = LinkRule.Directional(a, b, dropAll: true);
        lab.Net.AddRule(outbound);
        lab.Net.AddRule(inbound);
        return (outbound, inbound);
    }

    [Fact]
    public async Task PreviouslyOpen_PathlessSendDropsAndSameConnectionResumes()
    {
        using VirtualLab lab = new(withV6Stun: true);
        await using PinholeNode a = await lab.BindNodeAsync(hostAddress: At("192.0.2.10"));
        await using PinholeNode b = await PinholeNode.BindAsync(RoamingOptions(lab, TimeSpan.FromSeconds(10)));
        (PinholeConnection conn, PinholeConnection atA) = await PairAsync(a, b);
        await ExchangeAsync(conn, atA, "before recovery");

        var received = new ConcurrentQueue<string>();
        atA.Received += bytes => received.Enqueue(Encoding.UTF8.GetString(bytes));
        (LinkRule outbound, LinkRule inbound) = MakeNewPathUnavailable(lab);
        Task recovering = b.Engine.SimulateInterfaceLossAsync();
        await TestPoll.UntilAsync(TestBudget.Io, () => conn.State == PinholeConnectionState.Punching
            && conn.Path.Kind == PathKind.None);
        Assert.Same(conn, b.Connections.Single(c => c.PeerId == a.PeerId));
        Assert.Equal(PinholeConnectionState.Punching, conn.State);
        Assert.Equal(PathKind.None, conn.Path.Kind);
        PinholeStats before = conn.Stats;
        Exception? sendError = Record.Exception(() => conn.Send("drop during recovery"u8));
        PinholeStats after = conn.Stats;
        output.WriteLine($"previously open; observed {conn.State}/{conn.Path.Kind}; Send result {sendError?.GetType().Name ?? "returned"}: {sendError?.Message}; datagrams {before.DatagramsSent}->{after.DatagramsSent}, bytes {before.BytesSent}->{after.BytesSent}");
        Assert.Equal(PinholeConnectionState.Punching, conn.State);
        Assert.Equal(PathKind.None, conn.Path.Kind);
        Assert.Equal(before.DatagramsSent, after.DatagramsSent);
        Assert.Equal(before.BytesSent, after.BytesSent);

        lab.Net.RemoveRule(outbound);
        lab.Net.RemoveRule(inbound);
        await recovering.WaitAsync(TestBudget.Io);
        await TestPoll.UntilAsync(TestBudget.Scenario, () => conn.State == PinholeConnectionState.Open
            && conn.Path.Kind == PathKind.Direct);
        Assert.Same(conn, b.Connections.Single(c => c.PeerId == a.PeerId));
        Assert.Same(atA, a.Connections.Single(c => c.PeerId == b.PeerId));
        await ExchangeAsync(conn, atA, "fresh after recovery");
        await ExchangeAsync(atA, conn, "fresh reverse");
        await Task.Delay(500);
        Assert.Equal(new[] { "fresh after recovery" }, received.ToArray());
        Assert.Equal(after.DatagramsSent + 1, conn.Stats.DatagramsSent);
        Assert.Equal(after.BytesSent + Encoding.UTF8.GetByteCount("fresh after recovery"), conn.Stats.BytesSent);
        output.WriteLine($"same two objects resumed; received [{string.Join(", ", received)}]; no dropped-marker replay");
        Assert.Null(sendError);
    }

    [Fact]
    public async Task NeverOpen_StillRejects()
    {
        using VirtualLab lab = new();
        await using PinholeNode a = await lab.BindNodeAsync(hostAddress: At("192.0.2.10"));
        await using PinholeNode b = await lab.BindNodeAsync(hostAddress: At("192.0.2.20"),
            tweak: o => o with { ConnectTimeout = TimeSpan.FromSeconds(5) });
        Subnet aSide = Subnet.Parse("192.0.2.10/32"), bSide = Subnet.Parse("192.0.2.20/32");
        lab.Net.AddRule(LinkRule.Directional(aSide, bSide, dropAll: true));
        lab.Net.AddRule(LinkRule.Directional(bSide, aSide, dropAll: true));
        Task<PinholeConnection> dial = b.ConnectAsync(a.ConnectionString);
        await TestPoll.UntilAsync(TestBudget.Io, () => b.Connections.Any(c =>
            c.State == PinholeConnectionState.Punching && c.Path.Kind == PathKind.None));
        PinholeConnection unopened = b.Connections.Single(c => c.PeerId == a.PeerId);
        Assert.False(dial.IsCompleted);
        Assert.Equal(PinholeConnectionState.Punching, unopened.State);
        Assert.Equal(PathKind.None, unopened.Path.Kind);
        var ex = Assert.Throws<InvalidOperationException>(() => unopened.Send("never open"u8));
        Assert.Equal("connection is not open yet", ex.Message);
        await Assert.ThrowsAsync<TimeoutException>(() => dial.WaitAsync(TestBudget.Handshake));
        output.WriteLine("never-open real pending connection retained rejection");
    }

    [Fact]
    public async Task PermanentPathLoss_StillRejects()
    {
        using VirtualLab lab = new(withV6Stun: true);
        await using PinholeNode a = await lab.BindNodeAsync(hostAddress: At("192.0.2.10"));
        await using PinholeNode b = await PinholeNode.BindAsync(RoamingOptions(lab, TimeSpan.FromSeconds(3)));
        (PinholeConnection conn, PinholeConnection atA) = await PairAsync(a, b);
        await ExchangeAsync(conn, atA, "before permanent loss");

        MakeNewPathUnavailable(lab);
        await b.Engine.SimulateInterfaceLossAsync().WaitAsync(TestBudget.Io);
        await TestPoll.UntilAsync(TestBudget.Scenario, () => conn.State == PinholeConnectionState.Dead);
        Assert.Equal(PathKind.None, conn.Path.Kind);
        var ex = Assert.Throws<InvalidOperationException>(() => conn.Send("dead"u8));
        Assert.Equal("connection is dead: no usable path (call RoamNowAsync to recover)", ex.Message);
        output.WriteLine("previously-open connection naturally became Dead; retained rejection");
    }

    [Fact]
    public async Task Closed_StillRejects()
    {
        using VirtualLab lab = new();
        await using PinholeNode a = await lab.BindNodeAsync(hostAddress: At("192.0.2.10"));
        await using PinholeNode b = await lab.BindNodeAsync(hostAddress: At("192.0.2.20"));
        (PinholeConnection conn, PinholeConnection atA) = await PairAsync(a, b);
        await ExchangeAsync(conn, atA, "before close");
        await conn.CloseAsync().WaitAsync(TestBudget.Io);
        Assert.Equal(PinholeConnectionState.Closed, conn.State);
        var ex = Assert.Throws<ObjectDisposedException>(() => conn.Send("closed"u8));
        Assert.Equal(nameof(PinholeConnection), ex.ObjectName);
        output.WriteLine("previously-open connection explicitly closed; retained rejection");
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task BlobRideOut_WaitsForActualSendOrCancellationDuringRecovery(bool cancel)
    {
        using VirtualLab lab = new(withV6Stun: true);
        await using PinholeNode a = await lab.BindNodeAsync(hostAddress: At("192.0.2.10"),
            tweak: o => o with { EnableTcpTransport = false });
        await using PinholeNode b = await PinholeNode.BindAsync(RoamingOptions(lab, TimeSpan.FromSeconds(10)) with
        {
            EnableTcpTransport = false
        });
        (PinholeConnection conn, PinholeConnection atA) = await PairAsync(a, b);
        await ExchangeAsync(conn, atA, "blob pre-recovery control");

        var received = new ConcurrentQueue<string>();
        var markerArrived = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        atA.Received += payload =>
        {
            string text = Encoding.UTF8.GetString(payload);
            received.Enqueue(text);
            if (text == "blob ride-out marker") markerArrived.TrySetResult();
        };
        (LinkRule outbound, LinkRule inbound) = MakeNewPathUnavailable(lab);
        Task recovering = b.Engine.SimulateInterfaceLossAsync();
        using var stop = new CancellationTokenSource();
        PinholeStats before = default;
        PinholeStats whilePathless = default;
        Task? sending = null;
        bool completedWhilePathless = false;
        Exception? cancellation = null;
        try
        {
            await TestPoll.UntilAsync(TestBudget.Io, () => conn.State == PinholeConnectionState.Punching
                && conn.Path.Kind == PathKind.None);
            before = conn.Stats;
            sending = Pinhole.Blobs.BlobWire.SendRidingOutPathlessnessAsync(conn,
                "blob ride-out marker"u8.ToArray(), stop.Token).AsTask();
            completedWhilePathless = sending.IsCompletedSuccessfully;
            whilePathless = conn.Stats;
            output.WriteLine($"cancel={cancel}; state={conn.State}/{conn.Path.Kind}; completed successfully while pathless={completedWhilePathless}; sent={before.DatagramsSent}->{whilePathless.DatagramsSent}; bytes={before.BytesSent}->{whilePathless.BytesSent}");
            Assert.Equal(PinholeConnectionState.Punching, conn.State);
            Assert.Equal(PathKind.None, conn.Path.Kind);
            Assert.Equal(before.DatagramsSent, whilePathless.DatagramsSent);
            Assert.Equal(before.BytesSent, whilePathless.BytesSent);
            if (cancel)
            {
                stop.Cancel();
                cancellation = await Record.ExceptionAsync(() => sending.WaitAsync(TestBudget.Io));
            }
        }
        finally
        {
            lab.Net.RemoveRule(outbound);
            lab.Net.RemoveRule(inbound);
            await recovering.WaitAsync(TestBudget.Io);
        }
        await TestPoll.UntilAsync(TestBudget.Scenario, () => conn.State == PinholeConnectionState.Open
            && conn.Path.Kind == PathKind.Direct);
        Assert.Same(conn, b.Connections.Single(c => c.PeerId == a.PeerId));
        Assert.Same(atA, a.Connections.Single(c => c.PeerId == b.PeerId));
        Assert.NotNull(sending);
        if (!cancel)
        {
            await sending.WaitAsync(TestBudget.Io);
        }
        await ExchangeAsync(conn, atA, "blob fresh control");
        output.WriteLine($"cancel={cancel}; resumed sent={conn.Stats.DatagramsSent}; received=[{string.Join(", ", received)}]; cancellation={cancellation?.GetType().Name ?? "none"}");
        if (cancel)
        {
            Assert.False(completedWhilePathless, "reliable Blob send reported success while the connection had no path");
            Assert.IsAssignableFrom<OperationCanceledException>(cancellation);
            Assert.Equal(before.DatagramsSent + 1, conn.Stats.DatagramsSent);
            Assert.Equal(before.BytesSent + Encoding.UTF8.GetByteCount("blob fresh control"), conn.Stats.BytesSent);
            Assert.Equal(new[] { "blob fresh control" }, received.ToArray());
        }
        else
        {
            Assert.False(completedWhilePathless, "reliable Blob send reported success while the connection had no path");
            await markerArrived.Task.WaitAsync(TestBudget.Io);
            Assert.Equal(before.DatagramsSent + 2, conn.Stats.DatagramsSent);
            Assert.Equal(before.BytesSent + Encoding.UTF8.GetByteCount("blob ride-out marker") +
                Encoding.UTF8.GetByteCount("blob fresh control"), conn.Stats.BytesSent);
            Assert.Equal(1, received.Count(text => text == "blob ride-out marker"));
            Assert.Equal(1, received.Count(text => text == "blob fresh control"));
        }
    }

    [Fact]
    public async Task ApplicationAttemptResult_OpenRecoveryAndClosedKeepPublicContract()
    {
        using VirtualLab lab = new(withV6Stun: true);
        await using PinholeNode a = await lab.BindNodeAsync(hostAddress: At("192.0.2.10"),
            tweak: o => o with { EnableTcpTransport = false });
        await using PinholeNode b = await PinholeNode.BindAsync(RoamingOptions(lab, TimeSpan.FromSeconds(10)) with
        {
            EnableTcpTransport = false
        });
        (PinholeConnection conn, PinholeConnection atA) = await PairAsync(a, b);

        var received = new ConcurrentQueue<string>();
        atA.Received += payload => received.Enqueue(Encoding.UTF8.GetString(payload));
        PinholeStats opened = conn.Stats;
        Assert.True(conn.TrySend("attempted-open"u8));
        await TestPoll.UntilAsync(TestBudget.Io, () => received.Contains("attempted-open"));
        Assert.Equal(opened.DatagramsSent + 1, conn.Stats.DatagramsSent);
        Assert.Equal(opened.BytesSent + Encoding.UTF8.GetByteCount("attempted-open"), conn.Stats.BytesSent);

        await Pinhole.Blobs.BlobWire.SendRidingOutPathlessnessAsync(conn, "blob-open"u8.ToArray(), CancellationToken.None);
        await TestPoll.UntilAsync(TestBudget.Io, () => received.Contains("blob-open"));
        PinholeStats before = conn.Stats;
        (LinkRule outbound, LinkRule inbound) = MakeNewPathUnavailable(lab);
        Task recovering = b.Engine.SimulateInterfaceLossAsync();
        try
        {
            await TestPoll.UntilAsync(TestBudget.Io, () => conn.State == PinholeConnectionState.Punching
                && conn.Path.Kind == PathKind.None);
            Assert.Null(Record.Exception(() => conn.Send("public-drop"u8)));
            Assert.False(conn.TrySend("internal-drop"u8));
            Assert.Throws<ArgumentOutOfRangeException>(() => conn.Send(Array.Empty<byte>()));
            Assert.Throws<ArgumentOutOfRangeException>(() => conn.TrySend(Array.Empty<byte>()));
            Assert.Equal(before.DatagramsSent, conn.Stats.DatagramsSent);
            Assert.Equal(before.BytesSent, conn.Stats.BytesSent);
            Assert.Equal(before.DatagramsSendFailed, conn.Stats.DatagramsSendFailed);
            output.WriteLine($"public and attempted-send drop returned normally; sent={before.DatagramsSent}->{conn.Stats.DatagramsSent}; failures={before.DatagramsSendFailed}->{conn.Stats.DatagramsSendFailed}");
        }
        finally
        {
            lab.Net.RemoveRule(outbound);
            lab.Net.RemoveRule(inbound);
            await recovering.WaitAsync(TestBudget.Io);
        }

        await TestPoll.UntilAsync(TestBudget.Scenario, () => conn.State == PinholeConnectionState.Open
            && conn.Path.Kind == PathKind.Direct);
        Assert.Same(conn, b.Connections.Single(c => c.PeerId == a.PeerId));
        Assert.Same(atA, a.Connections.Single(c => c.PeerId == b.PeerId));
        Assert.True(conn.TrySend("attempted-after"u8));
        await TestPoll.UntilAsync(TestBudget.Io, () => received.Contains("attempted-after"));
        await ExchangeAsync(conn, atA, "public-after");
        Assert.Equal(new[] { "attempted-open", "blob-open", "attempted-after", "public-after" }, received.ToArray());
        Assert.Equal(before.DatagramsSent + 2, conn.Stats.DatagramsSent);
        Assert.Equal(before.BytesSent + Encoding.UTF8.GetByteCount("attempted-after") +
            Encoding.UTF8.GetByteCount("public-after"), conn.Stats.BytesSent);

        await conn.CloseAsync().WaitAsync(TestBudget.Io);
        Assert.Equal(PinholeConnectionState.Closed, conn.State);
        Assert.Equal(nameof(PinholeConnection),
            Assert.Throws<ObjectDisposedException>(() => conn.TrySend("closed-attempt"u8)).ObjectName);
        Assert.Equal(nameof(PinholeConnection),
            Assert.Throws<ObjectDisposedException>(() => conn.Send("closed-public"u8)).ObjectName);
        output.WriteLine($"real open attempts, no public or internal dropped replay, fresh attempts and closed rejection: [{string.Join(", ", received)}]");
    }

    [Fact]
    public async Task ApplicationAttemptResult_NeverOpenStillRejects()
    {
        using VirtualLab lab = new();
        await using PinholeNode a = await lab.BindNodeAsync(hostAddress: At("192.0.2.10"),
            tweak: o => o with { EnableTcpTransport = false });
        await using PinholeNode b = await lab.BindNodeAsync(hostAddress: At("192.0.2.20"),
            tweak: o => o with { ConnectTimeout = TimeSpan.FromSeconds(5), EnableTcpTransport = false });
        Subnet aSide = Subnet.Parse("192.0.2.10/32"), bSide = Subnet.Parse("192.0.2.20/32");
        lab.Net.AddRule(LinkRule.Directional(aSide, bSide, dropAll: true));
        lab.Net.AddRule(LinkRule.Directional(bSide, aSide, dropAll: true));
        Task<PinholeConnection> dial = b.ConnectAsync(a.ConnectionString);
        await TestPoll.UntilAsync(TestBudget.Io, () => b.Connections.Any(c =>
            c.State == PinholeConnectionState.Punching && c.Path.Kind == PathKind.None));
        PinholeConnection unopened = b.Connections.Single(c => c.PeerId == a.PeerId);
        Assert.False(dial.IsCompleted);
        Assert.Equal("connection is not open yet",
            Assert.Throws<InvalidOperationException>(() => unopened.TrySend("never open attempt"u8)).Message);
        Assert.Equal("connection is not open yet",
            Assert.Throws<InvalidOperationException>(() => unopened.Send("never open public"u8)).Message);
        await Assert.ThrowsAsync<TimeoutException>(() => dial.WaitAsync(TestBudget.Handshake));
        output.WriteLine("never-open actual pending attempt and public send retained rejection");
    }

    [Fact]
    public async Task ApplicationAttemptResult_DeadStillRejects()
    {
        using VirtualLab lab = new(withV6Stun: true);
        await using PinholeNode a = await lab.BindNodeAsync(hostAddress: At("192.0.2.10"),
            tweak: o => o with { EnableTcpTransport = false });
        await using PinholeNode b = await PinholeNode.BindAsync(RoamingOptions(lab, TimeSpan.FromSeconds(3)) with
        {
            EnableTcpTransport = false
        });
        (PinholeConnection conn, PinholeConnection atA) = await PairAsync(a, b);
        await ExchangeAsync(conn, atA, "before permanent loss");

        MakeNewPathUnavailable(lab);
        await b.Engine.SimulateInterfaceLossAsync().WaitAsync(TestBudget.Io);
        await TestPoll.UntilAsync(TestBudget.Scenario, () => conn.State == PinholeConnectionState.Dead);
        Assert.Equal(PathKind.None, conn.Path.Kind);
        const string expected = "connection is dead: no usable path (call RoamNowAsync to recover)";
        Assert.Equal(expected,
            Assert.Throws<InvalidOperationException>(() => conn.TrySend("dead attempt"u8)).Message);
        Assert.Equal(expected,
            Assert.Throws<InvalidOperationException>(() => conn.Send("dead public"u8)).Message);
        output.WriteLine("previously-open actual connection became Dead; attempt and public send retained rejection");
    }
}
