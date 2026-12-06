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
/// Every CA, server and client key and certificate is minted in-test on each run (no key material is
/// committed), signing with SHA-384 on P-384 and SHA-512 on P-521, as the server's CAs do.
/// </remarks>
[Trait("Category", "Fast")]
public sealed class Contract171EcdsaTlsTests
{
    /// <summary>One curve's CA, server leaf (with key, for the listener) and client identity as PEM.</summary>
    private sealed record Material(byte[] CaPem, X509Certificate2 Server, byte[] ClientCertPem, byte[] ClientKeyPem, string ClientThumbprint)
        : IDisposable
    {
        public void Dispose() => Server.Dispose();
    }

    private static (ECCurve Curve, HashAlgorithmName Hash) Params(int bits) => bits switch
    {
        384 => (ECCurve.NamedCurves.nistP384, HashAlgorithmName.SHA384),
        521 => (ECCurve.NamedCurves.nistP521, HashAlgorithmName.SHA512),
        _ => throw new ArgumentOutOfRangeException(nameof(bits)),
    };

    private static Material Mint(int bits)
    {
        (ECCurve curve, HashAlgorithmName hash) = Params(bits);
        DateTimeOffset notBefore = DateTimeOffset.UtcNow.AddDays(-1);
        DateTimeOffset notAfter = DateTimeOffset.UtcNow.AddDays(2);

        using ECDsa caKey = ECDsa.Create(curve);
        var caRequest = new CertificateRequest($"CN=Axiam Test P-{bits} CA", caKey, hash);
        caRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        caRequest.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        using X509Certificate2 ca = caRequest.CreateSelfSigned(notBefore, notAfter);

        X509Certificate2 Leaf(ECDsa key, string subject, string eku, Action<CertificateRequest>? extra)
        {
            var request = new CertificateRequest(subject, key, hash);
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid(eku) }, false));
            extra?.Invoke(request);
            return request.Create(ca, notBefore.AddMinutes(1), notAfter.AddMinutes(-1), RandomNumberGenerator.GetBytes(8));
        }

        using ECDsa serverKey = ECDsa.Create(curve);
        using X509Certificate2 serverCert = Leaf(serverKey, $"CN=Axiam Test P-{bits} server", "1.3.6.1.5.5.7.3.1", r =>
        {
            var san = new SubjectAlternativeNameBuilder();
            san.AddIpAddress(IPAddress.Loopback);
            r.CertificateExtensions.Add(san.Build());
        });
        using X509Certificate2 serverWithKey = serverCert.CopyWithPrivateKey(serverKey);
        X509Certificate2 server = X509CertificateLoader.LoadPkcs12(serverWithKey.Export(X509ContentType.Pkcs12), null);

        using ECDsa clientKey = ECDsa.Create(curve);
        using X509Certificate2 client = Leaf(clientKey, $"CN=Axiam Test P-{bits} client", "1.3.6.1.5.5.7.3.2", null);

        return new Material(
            Encoding.ASCII.GetBytes(ca.ExportCertificatePem()),
            server,
            Encoding.ASCII.GetBytes(client.ExportCertificatePem()),
            Encoding.ASCII.GetBytes(clientKey.ExportPkcs8PrivateKeyPem()),
            client.Thumbprint);
    }

    /// <summary>Clause (d): the PKCS#8 P-384 and P-521 identities load on both handler paths, with their key.</summary>
    [Theory]
    [InlineData(384)]
    [InlineData(521)]
    public void APkcs8EcdsaClientIdentityLoadsOnBothHandlerPaths(int bits)
    {
        using Material m = Mint(bits);
        Assert.StartsWith("-----BEGIN PRIVATE KEY-----", Encoding.ASCII.GetString(m.ClientKeyPem), StringComparison.Ordinal); // PKCS#8

        using HttpClientHandler primary = AxiamHttpClientFactory.CreatePrimaryHandler(null, m.ClientCertPem, m.ClientKeyPem);
        var identity = Assert.IsType<X509Certificate2>(Assert.Single(primary.ClientCertificates));
        Assert.Equal(m.ClientThumbprint, identity.Thumbprint);
        Assert.True(identity.HasPrivateKey);
        using (ECDsa? key = identity.GetECDsaPrivateKey())
        {
            Assert.NotNull(key);
            Assert.Equal(bits, key!.KeySize);
        }

        using var factory = new SocketsHttpHandler();
        AxiamHttpClientFactory.ConfigureFactoryHandler(factory, m.ClientCertPem, m.ClientKeyPem);
        var offered = (X509Certificate2)factory.SslOptions.ClientCertificates![0]!;
        Assert.Equal(m.ClientThumbprint, offered.Thumbprint);
        Assert.True(offered.HasPrivateKey);
    }

    /// <summary>
    /// Clauses (d) and (e) at the handshake: the server's P-384 / P-521 certificate verifies through the custom
    /// CA, and the server receives the client's P-384 / P-521 certificate, which it requires.
    /// </summary>
    [Theory]
    [InlineData(384)]
    [InlineData(521)]
    public async Task AnEcdsaClientIdentityIsPresentedAndAnEcdsaServerChainVerifies(int bits)
    {
        using Material m = Mint(bits);
        using var server = new MutualTlsServer(m.Server);

        using HttpClientHandler handler = AxiamHttpClientFactory.CreatePrimaryHandler(m.CaPem, m.ClientCertPem, m.ClientKeyPem);
        using var client = new HttpClient(handler, disposeHandler: false) { Timeout = TimeSpan.FromSeconds(20) };

        using HttpResponseMessage response = await client.GetAsync(new Uri($"https://127.0.0.1:{server.Port}/mtls"));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(m.ClientThumbprint, await server.PresentedClientThumbprint.Task.WaitAsync(TimeSpan.FromSeconds(10)));
    }

    /// <summary>Clause (e), negative: the same server chain is refused without the custom CA (no bypass).</summary>
    [Theory]
    [InlineData(384)]
    [InlineData(521)]
    public async Task AnEcdsaServerChainIsRefusedWithoutTheCustomCa(int bits)
    {
        using Material m = Mint(bits);
        using var server = new MutualTlsServer(m.Server);

        using HttpClientHandler handler = AxiamHttpClientFactory.CreatePrimaryHandler(null, m.ClientCertPem, m.ClientKeyPem);
        using var client = new HttpClient(handler, disposeHandler: false) { Timeout = TimeSpan.FromSeconds(20) };

        await Assert.ThrowsAsync<HttpRequestException>(() => client.GetAsync(new Uri($"https://127.0.0.1:{server.Port}/mtls")));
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
