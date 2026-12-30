using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Axiam.Sdk.Amqp;
using Xunit;

namespace Axiam.Sdk.Tests;

/// <summary>CONTRACT.md &#167;8b rules 2 and 3 on the &#167;8 consumer: a private broker CA and a client certificate.</summary>
public class AmqpConsumerTlsTests
{
    private const string Tenant = "11111111-1111-1111-1111-111111111111";

    private static Task Start(
        AxiamAmqpConsumer consumer, string uri, X509Certificate2? brokerCa, X509Certificate2? clientCertificate,
        CancellationToken token = default) =>
        consumer.StartAsync(
            uri, "queue", AmqpEventType.AuthzRequest, Tenant, RandomNumberGenerator.GetBytes(32), (_, _) => Task.CompletedTask,
            logger: null, replaySkew: null, brokerCa, clientCertificate, token);

    private static X509Certificate2 SelfSigned(RSA key, string name)
    {
        var request = new CertificateRequest($"CN={name}", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task TheBrokerIsVerifiedAgainstTheSuppliedCa_AndTheClientCertificateIsPresented(bool trusted)
    {
        using var pki = Contract170PostQuantumKexTests.Pki.Mint();
        using X509Certificate2 pem = X509Certificate2.CreateFromPemFile(pki.CertFile, pki.KeyFile);
        using X509Certificate2 server = X509CertificateLoader.LoadPkcs12(pem.Export(X509ContentType.Pkcs12), null);
        using X509Certificate2 ca = X509CertificateLoader.LoadCertificate(pki.CaPem);
        using RSA clientKey = RSA.Create(2048);
        using X509Certificate2 client = SelfSigned(clientKey, "consumer");
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var seen = new TaskCompletionSource<string?>(TaskCreationOptions.RunContinuationsAsynchronously);
        Task serving = ServeAsync(listener, server, seen);

        await using var consumer = new AxiamAmqpConsumer();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        // The server is no broker: the connection fails after the handshake either way.
        await Assert.ThrowsAnyAsync<Exception>(() => Start(
            consumer, $"amqps://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}/", trusted ? ca : null, client, deadline.Token));

        string? presented = await seen.Task.WaitAsync(TimeSpan.FromSeconds(20));
        Assert.Equal(trusted ? client.Thumbprint : null, presented);
        await serving;
    }

    /// <summary>Reports the client certificate of a handshake the client completed, else <c>null</c>.</summary>
    private static async Task ServeAsync(TcpListener listener, X509Certificate2 certificate, TaskCompletionSource<string?> seen)
    {
        using TcpClient tcp = await listener.AcceptTcpClientAsync();
        listener.Stop(); // one connection: nothing to recover onto
        string? thumbprint = null;
        try
        {
            using var ssl = new SslStream(tcp.GetStream());
            await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
            {
                ServerCertificate = certificate,
                ClientCertificateRequired = true,
                EnabledSslProtocols = SslProtocols.Tls13,
                RemoteCertificateValidationCallback = (_, _, _, _) => true, // the test server takes any client
            });
            // TLS 1.3 ends for the server before the client has judged it: the protocol header says it did.
            byte[] header = new byte[8];
            await ssl.ReadExactlyAsync(header);
            thumbprint = (ssl.RemoteCertificate as X509Certificate2)?.Thumbprint;
        }
        catch (Exception ex) when (ex is IOException or AuthenticationException)
        {
        }

        seen.TrySetResult(thumbprint);
    }

    [Fact]
    public async Task AClientCertificateWithoutItsKeyIsRefused_AndSoIsAPlaintextUri()
    {
        using RSA key = RSA.Create(2048);
        using X509Certificate2 whole = SelfSigned(key, "consumer");
        using X509Certificate2 half = X509CertificateLoader.LoadCertificate(whole.RawData);
        await using var consumer = new AxiamAmqpConsumer();

        ArgumentException refused = await Assert.ThrowsAsync<ArgumentException>(
            () => Start(consumer, "amqps://broker.invalid:5671/", null, half));
        Assert.DoesNotContain("BEGIN", refused.Message, StringComparison.Ordinal);
        await Assert.ThrowsAsync<ArgumentException>(() => Start(consumer, "amqp://broker.invalid/", null, whole));
    }
}
