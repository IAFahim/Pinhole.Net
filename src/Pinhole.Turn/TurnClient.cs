using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Channels;

namespace Pinhole.Turn;

public sealed class TurnRejectException(int code, string reason)
    : InvalidOperationException($"TURN {code} {reason}")
{
    public int Code { get; } = code;
}

public sealed class TurnClient : IAsyncDisposable
{
    private const uint Cookie = 0x2112A442;
    private const ushort MethodAllocate = 0x0003;
    private const ushort MethodRefresh = 0x0004;
    private const ushort MethodSendIndication = 0x0016;
    private const ushort MethodDataIndication = 0x0017;
    private const ushort MethodCreatePermission = 0x0008;
    private const ushort ClassError = 0x0110;
    private const int StaleNonceCode = 438;

    private const ushort AttrMappedAddress = 0x0001;
    private const ushort AttrUsername = 0x0006;
    private const ushort AttrMessageIntegrity = 0x0008;
    private const ushort AttrErrorCode = 0x0009;
    private const ushort AttrLifetime = 0x000D;
    private const ushort AttrXorPeerAddress = 0x0012;
    private const ushort AttrData = 0x0013;
    private const ushort AttrRealm = 0x0014;
    private const ushort AttrNonce = 0x0015;
    private const ushort AttrXorRelayedAddress = 0x0016;
    private const ushort AttrRequestedTransport = 0x0019;

    private static readonly TimeSpan TransactTimeout = TimeSpan.FromSeconds(8);
    private static readonly TimeSpan PermissionRefreshEvery = TimeSpan.FromSeconds(240);

    private readonly Socket _socket;
    private readonly Stream? _stream;
    private readonly Channel<byte[]>? _outgoing;
    private readonly string _username;
    private readonly string _credential;
    private readonly record struct TransactionId(ulong Prefix, uint Suffix)
    {
        public static TransactionId Read(ReadOnlySpan<byte> message) => new(
            BinaryPrimitives.ReadUInt64BigEndian(message[8..]), BinaryPrimitives.ReadUInt32BigEndian(message[16..]));
    }
    private sealed class PendingRequest(ushort method, byte[]? integrityKey)
    {
        public readonly ushort Method = method;
        public readonly byte[]? IntegrityKey = integrityKey;
        public readonly TaskCompletionSource<byte[]> Completion = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public int IntegrityFailures;
    }
    private readonly ConcurrentDictionary<TransactionId, PendingRequest> _pending = new();
    private readonly object _authGate = new();
    private readonly Dictionary<IPAddress, DateTimeOffset> _permitted = new();
    private readonly CancellationTokenSource _shutdown = new();
    private byte[] _integrityKey = Array.Empty<byte>();
    private string? _realm;
    private string? _nonce;
    private int _lifetime = 600;
    private DateTimeOffset _lastAllocate = DateTimeOffset.UtcNow;
    private int _refreshFailures;
    private int _disposed;
    private Task? _refreshLoopTask;

    private TurnClient(IPEndPoint server, string username, string credential, Socket socket, Stream? stream)
    {
        _username = username;
        _credential = credential;
        Server = server;
        Username = username;
        Credential = credential;
        _socket = socket;
        _stream = stream;
        LocalEndPoint = (IPEndPoint)socket.LocalEndPoint!;
        if (stream is null)
        {
            Thread recv = new(RecvLoop) { IsBackground = true, Name = "turn-recv" };
            recv.Start();
        }
        else
        {
            _outgoing = Channel.CreateBounded<byte[]>(new BoundedChannelOptions(64) { SingleReader = true });
            _ = ReadStreamAsync(stream);
            _ = WriteStreamAsync(stream, _outgoing.Reader);
        }
    }

    public IPEndPoint LocalEndPoint { get; }

    public IPEndPoint Server { get; }

    public string Username { get; }

    public string Credential { get; }

    public IPEndPoint? RelayedAddress { get; private set; }

    public bool IsAlive => Volatile.Read(ref _disposed) == 0;

    internal Task RefreshLoopCompletion => _refreshLoopTask ?? Task.CompletedTask;

    public event Action<IPEndPoint, byte[]>? Received;

    public static Task<TurnClient> AllocateAsync(IPEndPoint server, string username, string credential, CancellationToken ct = default) =>
        AllocateWithTransportAsync(server, username, credential, TurnTransport.Udp, null, ct);

    public static async Task<TurnClient> AllocateWithTransportAsync(IPEndPoint server, string username, string credential,
        TurnTransport transport, string? tlsServerName = null, CancellationToken ct = default)
    {
        (Socket socket, Stream? stream) = await OpenAsync(server, transport, tlsServerName, ct).ConfigureAwait(false);
        var client = new TurnClient(server, username, credential, socket, stream);
        try
        {
            await client.Allocate(ct).ConfigureAwait(false);
            client._lastAllocate = DateTimeOffset.UtcNow;
            client._refreshLoopTask = client.RefreshLoop();
            return client;
        }
        catch
        {
            client.CloseSocket();
            throw;
        }
    }

    private static async Task<(Socket, Stream?)> OpenAsync(IPEndPoint server, TurnTransport transport,
        string? tlsServerName, CancellationToken ct)
    {
        if (!Enum.IsDefined(transport)) throw new ArgumentOutOfRangeException(nameof(transport));
        bool udp = transport == TurnTransport.Udp;
        var socket = new Socket(server.AddressFamily, udp ? SocketType.Dgram : SocketType.Stream,
            udp ? ProtocolType.Udp : ProtocolType.Tcp);
        Stream? stream = null;
        try
        {
            if (udp)
            {
                socket.ReceiveTimeout = 200;
                if (OperatingSystem.IsWindows())
                {
                    const int sioUdpConnreset = -1744830452;
                    socket.IOControl(sioUdpConnreset, new byte[] { 0 }, null);
                }
                socket.Bind(new IPEndPoint(server.AddressFamily == AddressFamily.InterNetwork ? IPAddress.Any : IPAddress.IPv6Any, 0));
                socket.Connect(server);
                return (socket, null);
            }

            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
            deadline.CancelAfter(TransactTimeout);
            try
            {
                socket.NoDelay = true;
                await socket.ConnectAsync(server, deadline.Token).ConfigureAwait(false);
                stream = new NetworkStream(socket, ownsSocket: false);
                if (transport == TurnTransport.Tls)
                {
                    var tls = new SslStream(stream);
                    stream = tls;
                    var options = new SslClientAuthenticationOptions { TargetHost = tlsServerName ?? server.Address.ToString() };
                    await tls.AuthenticateAsClientAsync(options, deadline.Token).ConfigureAwait(false);
                }
                return (socket, stream);
            }
            catch (OperationCanceledException error) when (deadline.IsCancellationRequested && !ct.IsCancellationRequested)
            {
                throw new TimeoutException($"Opening the TURN {transport} connection timed out.", error);
            }
        }
        catch
        {
            socket.Dispose();
            stream?.Dispose();
            throw;
        }
    }

    public async Task CreatePermissionAsync(IPAddress peerIp, CancellationToken ct = default)
    {
        byte[] resp = await Transact(() =>
        {
            byte[] txid = NewTxid();
            return Request(MethodCreatePermission, txid,
                [Attr(AttrXorPeerAddress, XorAddress(peerIp, 0, txid)), Attr(AttrUsername, Utf8(_username)), Attr(AttrRealm, Utf8(_realm ?? "")), Attr(AttrNonce, Utf8(_nonce ?? ""))]);
        }, ct).ConfigureAwait(false);
        ThrowIfError(resp);
        lock (_permitted)
        {
            _permitted[peerIp] = DateTimeOffset.UtcNow;
        }
    }

    public async Task SendAsync(ReadOnlyMemory<byte> payload, IPEndPoint peer, CancellationToken ct = default)
    {
        bool needsPermit;
        lock (_permitted)
        {
            needsPermit = !_permitted.TryGetValue(peer.Address, out DateTimeOffset seen)
                || DateTimeOffset.UtcNow - seen >= PermissionRefreshEvery;
        }

        if (needsPermit)
        {
            await CreatePermissionAsync(peer.Address, ct).ConfigureAwait(false);
        }

        byte[] txid = NewTxid();
        byte[] msg = Message(MethodSendIndication, txid,
            Concat(Attr(AttrXorPeerAddress, XorAddress(peer.Address, peer.Port, txid)), Attr(AttrData, payload.Span)));
        SendIndication(msg);
    }

    public void Send(ReadOnlySpan<byte> payload, IPEndPoint peer)
    {
        byte[] txid = NewTxid();
        byte[] msg = Message(MethodSendIndication, txid,
            Concat(Attr(AttrXorPeerAddress, XorAddress(peer.Address, peer.Port, txid)), Attr(AttrData, payload)));
        SendIndication(msg);
    }

    private void SendIndication(byte[] msg)
    {
        try
        {
            SendFrame(msg);
        }
        catch (SocketException)
        {

        }
    }

    private void SendFrame(byte[] message)
    {
        if (_outgoing is null)
        {
            _socket.Send(message);
            return;
        }
        if (message.Length > 20 + ushort.MaxValue)
            throw new SocketException((int)SocketError.MessageSize);
        if (!_outgoing.Writer.TryWrite(message))
            throw new SocketException((int)(IsAlive ? SocketError.NoBufferSpaceAvailable : SocketError.NotConnected));
    }

    private async Task Allocate(CancellationToken ct)
    {
        byte[] first = Message(MethodAllocate, NewTxid(), Attr(AttrRequestedTransport, [17, 0, 0, 0]));
        byte[] resp = await SendAndAwait(first, ct).ConfigureAwait(false);
        foreach ((ushort type, byte[] value) in Attributes(resp))
        {
            if (type == AttrRealm)
            {
                _realm = Encoding.UTF8.GetString(value);
            }
            else if (type == AttrNonce)
            {
                _nonce = Encoding.UTF8.GetString(value);
            }
        }

        _integrityKey = MD5.HashData(Utf8($"{_username}:{_realm}:{_credential}"));

        resp = await Transact(() =>
        {
            byte[] txid = NewTxid();
            return Request(MethodAllocate, txid,
                [Attr(AttrRequestedTransport, [17, 0, 0, 0]), Attr(AttrUsername, Utf8(_username)), Attr(AttrRealm, Utf8(_realm ?? "")), Attr(AttrNonce, Utf8(_nonce ?? ""))]);
        }, ct).ConfigureAwait(false);
        ThrowIfError(resp);
        foreach ((ushort type, byte[] value) in Attributes(resp))
        {
            if (type is AttrXorRelayedAddress or AttrMappedAddress && value.Length >= 8)
            {
                RelayedAddress = DecodeAddress(value, resp.AsSpan(8, 12), type != AttrMappedAddress);
            }
            else if (type == AttrLifetime && value.Length >= 4)
            {
                _lifetime = (int)BinaryPrimitives.ReadUInt32BigEndian(value);
            }
        }

        if (RelayedAddress is null)
        {
            throw new InvalidOperationException("TURN allocate returned no relayed address");
        }
    }

    private async Task RefreshLoop()
    {
        while (!_shutdown.IsCancellationRequested)
        {
            try
            {
                int tickSeconds = Math.Clamp(_lifetime / 3, 5, 30);
                await Task.Delay(TimeSpan.FromSeconds(tickSeconds), _shutdown.Token).ConfigureAwait(false);

                DateTimeOffset now = DateTimeOffset.UtcNow;

                TimeSpan refreshDue = TimeSpan.FromSeconds(Math.Max(1, _lifetime - 2 * tickSeconds));
                if (now - _lastAllocate >= refreshDue)
                {
                    await RefreshAllocationAsync(_shutdown.Token).ConfigureAwait(false);
                }

                await RefreshStalePermissionsAsync(now, _shutdown.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return;
            }
            catch (Exception ex) when (ex is SocketException or InvalidOperationException or TimeoutException or ObjectDisposedException)
            {

            }
        }
    }

    private async Task RefreshAllocationAsync(CancellationToken ct)
    {
        try
        {
            byte[] resp = await Transact(() =>
            {
                byte[] txid = NewTxid();
                return Request(MethodRefresh, txid,
                    [Attr(AttrUsername, Utf8(_username)), Attr(AttrRealm, Utf8(_realm ?? "")), Attr(AttrNonce, Utf8(_nonce ?? ""))]);
            }, ct).ConfigureAwait(false);
            ThrowIfError(resp);
            foreach ((ushort type, byte[] value) in Attributes(resp))
            {
                if (type == AttrLifetime && value.Length >= 4)
                {
                    _lifetime = (int)BinaryPrimitives.ReadUInt32BigEndian(value);
                }
            }

            _lastAllocate = DateTimeOffset.UtcNow;
            _refreshFailures = 0;
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception)
        {

            if (Interlocked.Increment(ref _refreshFailures) >= 3)
            {
                CloseSocket();
            }
        }
    }

    private async Task RefreshStalePermissionsAsync(DateTimeOffset now, CancellationToken ct)
    {
        IPAddress[] stale;
        lock (_permitted)
        {
            stale = _permitted.Where(kv => now - kv.Value >= PermissionRefreshEvery).Select(kv => kv.Key).ToArray();
        }

        foreach (IPAddress peer in stale)
        {
            try
            {
                await CreatePermissionAsync(peer, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception)
            {
                lock (_permitted)
                {
                    _permitted.Remove(peer);
                }
            }
        }
    }

    private byte[] Request(ushort method, byte[] txid, byte[][] attrs)
    {
        byte[] body = Concat(attrs);
        byte[] msg = new byte[20 + body.Length + 24];
        Header(msg, method, body.Length + 24, txid);
        body.CopyTo(msg, 20);
        int miOff = 20 + body.Length;
        BinaryPrimitives.WriteUInt16BigEndian(msg.AsSpan(miOff), AttrMessageIntegrity);
        BinaryPrimitives.WriteUInt16BigEndian(msg.AsSpan(miOff + 2), 20);
        byte[] hmac = HMACSHA1.HashData(_integrityKey, msg.AsSpan(0, miOff));
        hmac.CopyTo(msg, miOff + 4);
        return msg;
    }

    private async Task<byte[]> Transact(Func<byte[]> build, CancellationToken ct)
    {
        byte[] resp = await SendAuthenticatedAsync(build, ct).ConfigureAwait(false);
        if (TryAdoptRotatedAuth(resp))
        {

            resp = await SendAuthenticatedAsync(build, ct).ConfigureAwait(false);
        }

        return resp;
    }

    private Task<byte[]> SendAuthenticatedAsync(Func<byte[]> build, CancellationToken ct)
    {
        byte[] message, key;
        lock (_authGate)
        {
            message = build();
            key = _integrityKey.ToArray();
        }
        return SendAndAwait(message, ct, key);
    }

    private bool TryAdoptRotatedAuth(byte[] resp)
    {
        if (!IsError(resp, StaleNonceCode))
        {
            return false;
        }

        string? nonce = null;
        string? realm = null;
        foreach ((ushort at, byte[] v) in Attributes(resp))
        {
            if (at == AttrNonce)
            {
                nonce = Encoding.UTF8.GetString(v);
            }
            else if (at == AttrRealm)
            {
                realm = Encoding.UTF8.GetString(v);
            }
        }

        if (nonce is null)
        {
            return false;
        }

        lock (_authGate)
        {
            _nonce = nonce;
            if (realm is not null && realm != _realm)
            {
                _realm = realm;
                _integrityKey = MD5.HashData(Utf8($"{_username}:{_realm}:{_credential}"));
            }
        }

        return true;
    }

    private async Task<byte[]> SendAndAwait(byte[] msg, CancellationToken ct, byte[]? integrityKey = null)
    {
        TransactionId id = TransactionId.Read(msg);
        var pending = new PendingRequest(BinaryPrimitives.ReadUInt16BigEndian(msg), integrityKey);
        if (!_pending.TryAdd(id, pending)) throw new InvalidOperationException("duplicate TURN transaction ID");
        try
        {
            SendFrame(msg);
            return await pending.Completion.Task.WaitAsync(TransactTimeout, ct).ConfigureAwait(false);
        }
        catch (TimeoutException ex) when (Volatile.Read(ref pending.IntegrityFailures) != 0)
        {
            throw new CryptographicException("TURN responses failed integrity verification", ex);
        }
        finally
        {
            _pending.TryRemove(id, out _);
        }
    }

    private void RecvLoop()
    {
        byte[] buf = new byte[2048];
        while (Volatile.Read(ref _disposed) == 0)
        {
            int n;
            try
            {
                n = _socket.Receive(buf);
            }
            catch (ObjectDisposedException)
            {
                return;
            }
            catch (SocketException) when (_shutdown.IsCancellationRequested)
            {
                return;
            }
            catch (SocketException)
            {

                Thread.Sleep(20);
                continue;
            }
            catch
            {
                return;
            }

            HandleMessage(buf, n);
        }
    }

    private async Task ReadStreamAsync(Stream stream)
    {
        byte[] frame = new byte[20 + ushort.MaxValue];
        try
        {
            while (!_shutdown.IsCancellationRequested)
            {
                await stream.ReadExactlyAsync(frame.AsMemory(0, 20), _shutdown.Token).ConfigureAwait(false);
                int length = BinaryPrimitives.ReadUInt16BigEndian(frame.AsSpan(2));
                if ((frame[0] & 0xc0) != 0 || (length & 3) != 0 || BinaryPrimitives.ReadUInt32BigEndian(frame.AsSpan(4)) != Cookie)
                    return;
                await stream.ReadExactlyAsync(frame.AsMemory(20, length), _shutdown.Token).ConfigureAwait(false);
                HandleMessage(frame, 20 + length);
            }
        }
        catch (Exception ex) when (ex is IOException or SocketException or OperationCanceledException or ObjectDisposedException)
        {
        }
        finally
        {
            CloseSocket();
        }
    }

    private async Task WriteStreamAsync(Stream stream, ChannelReader<byte[]> outgoing)
    {
        try
        {
            await foreach (byte[] message in outgoing.ReadAllAsync(_shutdown.Token).ConfigureAwait(false))
                await stream.WriteAsync(message, _shutdown.Token).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or SocketException or OperationCanceledException or ObjectDisposedException)
        {
        }
        finally
        {
            CloseSocket();
        }
    }

    private void HandleMessage(byte[] buf, int n)
    {
        if (n < 20 || BinaryPrimitives.ReadUInt32BigEndian(buf.AsSpan(4)) != Cookie
            || BinaryPrimitives.ReadUInt16BigEndian(buf.AsSpan(2)) != n - 20 || (n & 3) != 0)
            return;

        ushort type = BinaryPrimitives.ReadUInt16BigEndian(buf);
        if (type == MethodDataIndication)
        {
            IPEndPoint? from = null;
            byte[]? data = null;
            foreach ((ushort at, byte[] v) in Attributes(buf[..n]))
            {
                if (at == AttrXorPeerAddress && v.Length >= 8)
                    from = DecodeAddress(v, buf.AsSpan(8, 12), true);
                else if (at == AttrData)
                    data = v;
            }

            if (from is not null && data is not null)
            {
                try { Received?.Invoke(from, data); }
                catch (Exception) { }
            }
        }
        else
        {
            TransactionId id = TransactionId.Read(buf);
            if (_pending.TryGetValue(id, out PendingRequest? pending)
                && (type == (pending.Method | 0x0100) || type == (pending.Method | ClassError)))
            {
                byte[] response = buf[..n];
                if (TryAuthenticateResponse(response, pending, out byte[]? authenticated))
                    pending.Completion.TrySetResult(authenticated!);
            }
        }
    }

    private static bool TryAuthenticateResponse(byte[] response, PendingRequest pending, out byte[]? accepted)
    {
        accepted = null;
        int integrityOffset = -1;
        for (int pos = 20; pos < response.Length;)
        {
            if (response.Length - pos < 4) return false;
            int length = BinaryPrimitives.ReadUInt16BigEndian(response.AsSpan(pos + 2));
            int padded = (length + 3) & ~3;
            if (padded > response.Length - pos - 4) return false;
            if (integrityOffset < 0 && BinaryPrimitives.ReadUInt16BigEndian(response.AsSpan(pos)) == AttrMessageIntegrity)
            {
                if (length != 20) return false;
                integrityOffset = pos;
            }
            pos += 4 + padded;
        }

        if (integrityOffset >= 0 && pending.IntegrityKey is { } key)
        {

            byte[] covered = response[..integrityOffset];
            BinaryPrimitives.WriteUInt16BigEndian(covered.AsSpan(2), (ushort)(integrityOffset + 24 - 20));
            byte[] expected = HMACSHA1.HashData(key, covered);
            if (CryptographicOperations.FixedTimeEquals(expected, response.AsSpan(integrityOffset + 4, 20)))
            {
                accepted = response[..(integrityOffset + 24)];
                BinaryPrimitives.WriteUInt16BigEndian(accepted.AsSpan(2), (ushort)(accepted.Length - 20));
                return true;
            }
        }
        else if (integrityOffset < 0 && (IsError(response, 401) || pending.IntegrityKey is not null && IsError(response, 438))
            && Attributes(response).Any(a => a.Type == AttrRealm) && Attributes(response).Any(a => a.Type == AttrNonce))
        {

            accepted = response;
            return true;
        }
        Interlocked.Increment(ref pending.IntegrityFailures);
        return false;
    }

    private static bool IsError(byte[] resp, int code)
    {
        ushort type = BinaryPrimitives.ReadUInt16BigEndian(resp);
        if ((type & ClassError) != ClassError)
        {
            return false;
        }

        foreach ((ushort at, byte[] v) in Attributes(resp))
        {
            if (at == AttrErrorCode && v.Length >= 4 && v[2] * 100 + v[3] == code)
            {
                return true;
            }
        }

        return false;
    }

    private static void ThrowIfError(byte[] resp)
    {
        ushort type = BinaryPrimitives.ReadUInt16BigEndian(resp);
        if ((type & ClassError) != ClassError)
        {
            return;
        }

        int code = -1;
        string reason = "";
        foreach ((ushort at, byte[] v) in Attributes(resp))
        {
            if (at == AttrErrorCode && v.Length >= 4)
            {
                code = v[2] * 100 + v[3];
                reason = Encoding.UTF8.GetString(v, 4, v.Length - 4);
            }
        }

        if (code != StaleNonceCode && Attributes(resp).Any(a => a.Type == AttrMessageIntegrity))
            throw new TurnRejectException(code, reason);
        throw new InvalidOperationException($"TURN authentication challenge {code} {reason}");
    }

    private static byte[] Message(ushort type, byte[] txid, byte[] attrs)
    {
        byte[] msg = new byte[20 + attrs.Length];
        Header(msg, type, attrs.Length, txid);
        attrs.CopyTo(msg, 20);
        return msg;
    }

    private static void Header(byte[] msg, ushort type, int len, byte[] txid)
    {
        BinaryPrimitives.WriteUInt16BigEndian(msg, type);
        BinaryPrimitives.WriteUInt16BigEndian(msg.AsSpan(2), (ushort)len);
        BinaryPrimitives.WriteUInt32BigEndian(msg.AsSpan(4), Cookie);
        txid.CopyTo(msg, 8);
    }

    private static byte[] NewTxid() => RandomNumberGenerator.GetBytes(12);

    private static byte[] Utf8(string s) => Encoding.UTF8.GetBytes(s);

    private static byte[] Attr(ushort type, ReadOnlySpan<byte> value)
    {
        byte[] a = new byte[4 + ((value.Length + 3) & ~3)];
        BinaryPrimitives.WriteUInt16BigEndian(a, type);
        BinaryPrimitives.WriteUInt16BigEndian(a.AsSpan(2), (ushort)value.Length);
        value.CopyTo(a.AsSpan(4));
        return a;
    }

    private static byte[] Concat(params byte[][] parts)
    {
        int len = 0;
        foreach (byte[] p in parts)
        {
            len += p.Length;
        }

        byte[] r = new byte[len];
        int pos = 0;
        foreach (byte[] p in parts)
        {
            p.CopyTo(r, pos);
            pos += p.Length;
        }

        return r;
    }

    private static List<(ushort Type, byte[] Value)> Attributes(byte[] msg)
    {
        var list = new List<(ushort, byte[])>();
        int end = Math.Min(msg.Length, 20 + BinaryPrimitives.ReadUInt16BigEndian(msg.AsSpan(2)));
        int pos = 20;
        while (pos + 4 <= end)
        {
            ushort type = BinaryPrimitives.ReadUInt16BigEndian(msg.AsSpan(pos));
            int len = BinaryPrimitives.ReadUInt16BigEndian(msg.AsSpan(pos + 2));
            int vlen = Math.Min(len, end - pos - 4);
            if (vlen >= 0)
            {
                list.Add((type, msg.AsSpan(pos + 4, vlen).ToArray()));
            }

            pos += 4 + ((len + 3) & ~3);
        }

        return list;
    }

    private static byte[] XorAddress(IPAddress ip, int port, ReadOnlySpan<byte> txid)
    {
        byte[] raw = ip.GetAddressBytes();
        byte[] dst = new byte[4 + raw.Length];
        dst[1] = (byte)(raw.Length == 4 ? 0x01 : 0x02);
        BinaryPrimitives.WriteUInt16BigEndian(dst.AsSpan(2), (ushort)(port ^ (Cookie >> 16)));
        for (int i = 0; i < raw.Length; i++)
        {
            byte m = i switch
            {
                < 4 => (byte)(Cookie >> (24 - i * 8)),
                _ => txid[i - 4],
            };
            dst[4 + i] = (byte)(raw[i] ^ m);
        }

        return dst;
    }

    private static IPEndPoint? DecodeAddress(ReadOnlySpan<byte> value, ReadOnlySpan<byte> txid, bool xor)
    {
        byte family = value[1];
        ushort port = BinaryPrimitives.ReadUInt16BigEndian(value[2..]);
        if (xor)
        {
            port ^= (ushort)(Cookie >> 16);
        }

        if (family == 0x01 && value.Length >= 8)
        {
            Span<byte> raw = stackalloc byte[4];
            value.Slice(4, 4).CopyTo(raw);
            if (xor)
            {
                raw[0] ^= 0x21;
                raw[1] ^= 0x12;
                raw[2] ^= 0xA4;
                raw[3] ^= 0x42;
            }

            return new IPEndPoint(new IPAddress(raw), port);
        }

        if (family == 0x02 && value.Length >= 20)
        {
            Span<byte> raw = stackalloc byte[16];
            value.Slice(4, 16).CopyTo(raw);
            if (xor)
            {
                Span<byte> mask = stackalloc byte[16];
                BinaryPrimitives.WriteUInt32BigEndian(mask, Cookie);
                txid.CopyTo(mask[4..]);
                for (int i = 0; i < 16; i++)
                {
                    raw[i] ^= mask[i];
                }
            }

            return new IPEndPoint(new IPAddress(raw), port);
        }

        return null;
    }

    private void CloseSocket()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {

            _shutdown.Cancel();
            _socket.Dispose();
            if (_outgoing is not null)
            {
                _outgoing.Writer.TryComplete();
                _stream!.Dispose();
                foreach (PendingRequest pending in _pending.Values)
                    pending.Completion.TrySetException(new SocketException((int)SocketError.ConnectionReset));
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        _shutdown.Cancel();
        CloseSocket();
        await Task.CompletedTask;
    }
}
