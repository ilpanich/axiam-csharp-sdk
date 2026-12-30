using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Axiam.Sdk.Grpc;
using Axiam.Sdk.Reactor;
using Axiam.Sdk.Rest;
using Xunit;

namespace Axiam.Sdk.Tests;

/// <summary>A custom CA excuses an unknown root and nothing else: the certificate still has to be for a server.</summary>
public class ServerAuthPurposeTests
{
    private const string ServerAuth = "1.3.6.1.5.5.7.3.1";
    private const string ClientAuth = "1.3.6.1.5.5.7.3.2";

    private static (byte[] CaPem, X509Certificate2 Leaf) CaAndLeaf(string? purpose)
    {
        using ECDsa caKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var caRequest = new CertificateRequest("CN=Axiam Test CA", caKey, HashAlgorithmName.SHA256);
        caRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using X509Certificate2 ca = caRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(2));

        using ECDsa leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=leaf", leafKey, HashAlgorithmName.SHA256);
        var san = new SubjectAlternativeNameBuilder();
        san.AddIpAddress(IPAddress.Loopback);
        request.CertificateExtensions.Add(san.Build());
        if (purpose is not null)
        {
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new(purpose) }, false));
        }

        using X509Certificate2 signed = request.Create(
            ca, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1), RandomNumberGenerator.GetBytes(8));
        using X509Certificate2 withKey = signed.CopyWithPrivateKey(leafKey);
        return (
            Encoding.ASCII.GetBytes(ca.ExportCertificatePem()),
            X509CertificateLoader.LoadPkcs12(withKey.Export(X509ContentType.Pfx), null));
    }

    [Theory]
    [InlineData("rest-read", null, true)]
    [InlineData("rest-read", ServerAuth, true)]
    [InlineData("rest-read", ClientAuth, false)]
    [InlineData("rest-write", ServerAuth, true)]
    [InlineData("rest-write", ClientAuth, false)]
    [InlineData("grpc", ServerAuth, true)]
    [InlineData("grpc", ClientAuth, false)]
    [InlineData("amqp", null, true)]
    [InlineData("amqp", ServerAuth, true)]
    [InlineData("amqp", ClientAuth, false)]
    public async Task OnlyAServerCertificateIsAccepted(string transport, string? purpose, bool accepted)
    {
        (byte[] caPem, X509Certificate2 leaf) = CaAndLeaf(purpose);
        using (leaf)
        {
            using var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;
            var spoken = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            Task serving = ServeAsync(listener, leaf, spoken);
            var address = new Uri($"https://127.0.0.1:{port}/");
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));

            // The server only does the handshake, so every call fails; whether the client then spoke is the answer.
            await Assert.ThrowsAnyAsync<Exception>(async () =>
            {
                if (transport == "amqp")
                {
                    using X509Certificate2 ca = X509Certificate2.CreateFromPem(Encoding.ASCII.GetString(caPem));
                    var factory = ReactorConnections.CreateConnectionFactory($"amqps://127.0.0.1:{port}/", ca);
                    factory.AutomaticRecoveryEnabled = false;
                    await using var connection = await factory.CreateConnectionAsync(deadline.Token);
                }
                else if (transport == "grpc")
                {
                    using var channel = AxiamGrpcChannel.Create(address, caPem);
                    var stub = new Axiam.V1.AuthorizationService.AuthorizationServiceClient(channel);
                    await stub.CheckAccessAsync(new Axiam.V1.CheckAccessRequest(), cancellationToken: deadline.Token);
                }
                else
                {
                    using HttpClientHandler handler = AxiamHttpClientFactory.CreatePrimaryHandler(caPem);
                    using var client = new HttpClient(handler);
                    using var request = new HttpRequestMessage(transport == "rest-read" ? HttpMethod.Get : HttpMethod.Post, address);
                    await client.SendAsync(request, deadline.Token);
                }
            });

            Assert.Equal(accepted, await spoken.Task.WaitAsync(TimeSpan.FromSeconds(20)));
            await serving;
        }
    }

    private static async Task ServeAsync(TcpListener listener, X509Certificate2 certificate, TaskCompletionSource<bool> spoken)
    {
        using TcpClient tcp = await listener.AcceptTcpClientAsync();
        listener.Stop();
        bool received = false;
        try
        {
            using var ssl = new SslStream(tcp.GetStream());
            await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
            {
                ServerCertificate = certificate,
                EnabledSslProtocols = SslProtocols.Tls13,
                ApplicationProtocols = [SslApplicationProtocol.Http2, SslApplicationProtocol.Http11],
            });
            received = await ssl.ReadAsync(new byte[1]) == 1;
        }
        catch (Exception ex) when (ex is IOException or AuthenticationException)
        {
        }

        spoken.TrySetResult(received);
    }
}
