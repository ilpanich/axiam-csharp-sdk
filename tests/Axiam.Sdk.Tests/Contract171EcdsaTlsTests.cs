using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Axiam.Sdk.Rest;
using Xunit;

namespace Axiam.Sdk.Tests;

/// <summary>
/// CONTRACT.md contract 1.71 (&#167;34.15) clauses (d) and (e) over a real TLS connection: a PEM PKCS#8
/// ECDSA P-384 (MUST) and P-521 (SHOULD) client identity loads and is presented by the &#167;6.1 mTLS client,
/// and a P-384 / P-521 server chain trusted through the &#167;6 custom CA verifies.
/// </summary>
/// <remarks>
/// The keys and certificates under <c>Fixtures/ecdsa/</c> are <b>test-only</b>, generated with OpenSSL 3.0
/// (<c>openssl genpkey -algorithm ec -pkeyopt ec_paramgen_curve:P-384</c> / <c>P-521</c>, CAs signing with
/// SHA-384 / SHA-512, as the server's do). They protect nothing; they are committed so the test reads the
/// exact PEM form OpenSSL writes rather than one .NET minted for itself.
/// </remarks>
[Trait("Category", "Fast")]
public sealed class Contract171EcdsaTlsTests
{
    private static byte[] Fixture(string name) =>
        File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "Fixtures", "ecdsa", name));

    /// <summary>Clause (d): the PKCS#8 P-384 and P-521 identities load on both handler paths, with their key.</summary>
    [Theory]
    [InlineData("p384", 384)]
    [InlineData("p521", 521)]
    public void APkcs8EcdsaClientIdentityLoadsOnBothHandlerPaths(string curve, int keySize)
    {
        byte[] certPem = Fixture($"{curve}-client.cert.pem");
        byte[] keyPem = Fixture($"{curve}-client.key.pem");
        Assert.StartsWith("-----BEGIN PRIVATE KEY-----", Encoding.ASCII.GetString(keyPem), StringComparison.Ordinal); // PKCS#8

        using HttpClientHandler primary = AxiamHttpClientFactory.CreatePrimaryHandler(null, certPem, keyPem);
        var identity = Assert.IsType<X509Certificate2>(Assert.Single(primary.ClientCertificates));
        Assert.True(identity.HasPrivateKey);
        using (ECDsa? key = identity.GetECDsaPrivateKey())
        {
            Assert.NotNull(key);
            Assert.Equal(keySize, key!.KeySize);
        }

        using var factory = new SocketsHttpHandler();
        AxiamHttpClientFactory.ConfigureFactoryHandler(factory, certPem, keyPem);
        var offered = (X509Certificate2)factory.SslOptions.ClientCertificates![0]!;
        Assert.Equal(identity.Thumbprint, offered.Thumbprint);
        Assert.True(offered.HasPrivateKey);
    }

    /// <summary>
    /// Clauses (d) and (e) at the handshake: the server's P-384 / P-521 certificate verifies through the custom
    /// CA, and the server receives the client's P-384 / P-521 certificate, which it requires.
    /// </summary>
    [Theory]
    [InlineData("p384")]
    [InlineData("p521")]
    public async Task AnEcdsaClientIdentityIsPresentedAndAnEcdsaServerChainVerifies(string curve)
    {
        byte[] caPem = Fixture($"{curve}-ca.cert.pem");
        using X509Certificate2 serverCert = ServerCertificate(curve);
        using X509Certificate2 expectedClient = X509Certificate2.CreateFromPem(Encoding.ASCII.GetString(Fixture($"{curve}-client.cert.pem")));
        using var server = new MutualTlsServer(serverCert);

        using HttpClientHandler handler = AxiamHttpClientFactory.CreatePrimaryHandler(
            caPem, Fixture($"{curve}-client.cert.pem"), Fixture($"{curve}-client.key.pem"));
        using var client = new HttpClient(handler, disposeHandler: false) { Timeout = TimeSpan.FromSeconds(20) };

        using HttpResponseMessage response = await client.GetAsync(new Uri($"https://127.0.0.1:{server.Port}/mtls"));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(expectedClient.Thumbprint, await server.PresentedClientThumbprint.Task.WaitAsync(TimeSpan.FromSeconds(10)));
    }

    /// <summary>Clause (e), negative: the same server chain is refused without the custom CA (no bypass).</summary>
    [Theory]
    [InlineData("p384")]
    [InlineData("p521")]
    public async Task AnEcdsaServerChainIsRefusedWithoutTheCustomCa(string curve)
    {
        using X509Certificate2 serverCert = ServerCertificate(curve);
        using var server = new MutualTlsServer(serverCert);

        using HttpClientHandler handler = AxiamHttpClientFactory.CreatePrimaryHandler(
            null, Fixture($"{curve}-client.cert.pem"), Fixture($"{curve}-client.key.pem"));
        using var client = new HttpClient(handler, disposeHandler: false) { Timeout = TimeSpan.FromSeconds(20) };

        await Assert.ThrowsAsync<HttpRequestException>(() => client.GetAsync(new Uri($"https://127.0.0.1:{server.Port}/mtls")));
    }

    private static X509Certificate2 ServerCertificate(string curve)
    {
        using X509Certificate2 ephemeral = X509Certificate2.CreateFromPem(
            Encoding.ASCII.GetString(Fixture($"{curve}-server.cert.pem")),
            Encoding.ASCII.GetString(Fixture($"{curve}-server.key.pem")));
        return X509CertificateLoader.LoadPkcs12(ephemeral.Export(X509ContentType.Pkcs12), null);
    }

    /// <summary>A one-request HTTPS server that requires a client certificate and records the one it got.</summary>
    private sealed class MutualTlsServer : IDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly X509Certificate2 _certificate;

        public MutualTlsServer(X509Certificate2 certificate)
        {
            _certificate = certificate;
            _listener.Start();
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            _ = Task.Run(ServeAsync);
        }

        public int Port { get; }

        public TaskCompletionSource<string?> PresentedClientThumbprint { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        private async Task ServeAsync()
        {
            try
            {
                using TcpClient tcp = await _listener.AcceptTcpClientAsync().ConfigureAwait(false);
                using var ssl = new SslStream(tcp.GetStream(), leaveInnerStreamOpen: false);
                await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                {
                    ServerCertificate = _certificate,
                    ClientCertificateRequired = true,
                    // The test asserts on WHICH certificate arrived; chain policy is the server's business.
                    RemoteCertificateValidationCallback = (_, cert, _, _) => cert is not null,
                }).ConfigureAwait(false);
                PresentedClientThumbprint.TrySetResult(ssl.RemoteCertificate is X509Certificate2 c ? c.Thumbprint : ssl.RemoteCertificate?.GetCertHashString());

                var buffer = new byte[4096];
                var request = new StringBuilder();
                while (!request.ToString().Contains("\r\n\r\n", StringComparison.Ordinal))
                {
                    int read = await ssl.ReadAsync(buffer).ConfigureAwait(false);
                    if (read == 0)
                    {
                        return;
                    }

                    request.Append(Encoding.ASCII.GetString(buffer, 0, read));
                }

                await ssl.WriteAsync("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"u8.ToArray()).ConfigureAwait(false);
                await ssl.FlushAsync().ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is IOException or AuthenticationException or ObjectDisposedException or SocketException)
            {
                PresentedClientThumbprint.TrySetResult(null);
            }
        }

        public void Dispose() => _listener.Stop();
    }
}
