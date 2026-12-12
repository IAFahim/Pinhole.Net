using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Pinhole.Turn;
using Xunit;

namespace Pinhole.Tests;

public sealed class TurnTlsTests
{
    [Fact]
    public async Task Allocate_RejectsUntrustedTlsCertificate()
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName("localhost");
        request.CertificateExtensions.Add(names.Build());
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();

        Task server = OfferCertificateAsync();
        try
        {
            await Assert.ThrowsAsync<AuthenticationException>(() => TurnClient.AllocateWithTransportAsync(
                (IPEndPoint)listener.LocalEndpoint, "user", "password", TurnTransport.Tls, "localhost", deadline.Token));
        }
        finally
        {
            await server;
        }

        async Task OfferCertificateAsync()
        {
            using TcpClient socket = await listener.AcceptTcpClientAsync(deadline.Token);
            using var tls = new SslStream(socket.GetStream());
            try
            {
                await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                {
                    ServerCertificate = certificate,
                }, deadline.Token);
            }
            catch (Exception error) when (error is AuthenticationException or IOException)
            {
            }
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Allocate_TlsHandshakeDistinguishesTimeoutAndCallerCancellation(bool cancel)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        using var caller = new CancellationTokenSource();
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();

        Task<TurnClient> allocation = TurnClient.AllocateWithTransportAsync(
            (IPEndPoint)listener.LocalEndpoint, "user", "password", TurnTransport.Tls, "localhost", caller.Token);
        using TcpClient socket = await listener.AcceptTcpClientAsync(deadline.Token);
        byte[] recordType = new byte[1];
        await socket.GetStream().ReadExactlyAsync(recordType, deadline.Token);
        Assert.Equal(22, recordType[0]);

        if (cancel)
        {
            caller.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => allocation);
        }
        else
        {
            await Assert.ThrowsAsync<TimeoutException>(() => allocation);
        }
    }
}
