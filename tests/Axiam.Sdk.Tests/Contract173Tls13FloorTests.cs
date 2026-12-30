using System.Net;
using System.Net.Http;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Axiam.Sdk.Amqp;
using Axiam.Sdk.Grpc;
using Axiam.Sdk.Options;
using Axiam.Sdk.Reactor;
using Axiam.Sdk.Rest;
using Axiam.V1;
using global::Grpc.Core;
using Xunit;
using Xunit.Abstractions;
using GoTlsServer = Axiam.Sdk.Tests.Contract170PostQuantumKexTests.GoTlsServer;
using Pki = Axiam.Sdk.Tests.Contract170PostQuantumKexTests.Pki;

namespace Axiam.Sdk.Tests;

/// <summary>
/// CONTRACT.md &#167;6.3 (contract 1.73, &#167;34.17 clause d): on every transport the SDK builds, a local server
/// capped at TLS 1.2 is refused and a TLS 1.3 server is accepted, trusted through the &#167;6 custom CA.
/// </summary>
/// <remarks>
/// The servers are the Go test server of <see cref="Contract170PostQuantumKexTests"/> (<c>-tls 1.2</c> for the
/// TLS 1.2-only one), with the same explicit skip when no Go toolchain is available. A refusal is asserted on the
/// server's own handshake error, so it is the protocol version that failed and not, say, the certificate.
/// </remarks>
[Collection("PostQuantumKex")]
public sealed class Contract173Tls13FloorTests
{
    private const string UnsupportedVersions = "unsupported versions";

    private readonly ITestOutputHelper _output;

    public Contract173Tls13FloorTests(ITestOutputHelper output) => _output = output;

    // ------------------------------------------------------------------ the floor, as configured

    [Fact]
    public void EveryHandlerTheSdkBuildsHasATls13Floor()
    {
        using HttpClientHandler primary = AxiamHttpClientFactory.CreatePrimaryHandler(null);
        Assert.Equal(SslProtocols.Tls13, primary.SslProtocols);

        using var factory = new SocketsHttpHandler();
        AxiamHttpClientFactory.ConfigureFactoryHandler(factory);
        Assert.Equal(SslProtocols.Tls13, factory.SslOptions.EnabledSslProtocols);

        Assert.Equal(SslProtocols.Tls13, ReactorConnections.CreateConnectionFactory("amqps://127.0.0.1:1/").Ssl.Version);
    }

    // ------------------------------------------------------------------ REST (every path of the primary handler)

    [Theory]
    [InlineData("1.3", "GET", "/pq")] // pooled path
    [InlineData("1.2", "GET", "/pq")]
    [InlineData("1.3", "POST", "/pq")] // never-retried write, on its own handler (WriteIsolatingHandler)
    [InlineData("1.2", "POST", "/pq")]
    [InlineData("1.3", "GET", "/oauth2/jwks")] // cookie-less /oauth2/* handler (JWKS and discovery fetches)
    [InlineData("1.2", "GET", "/oauth2/jwks")]
    public async Task Rest(string tls, string method, string path)
    {
        using Pki pki = Pki.Mint();
        using GoTlsServer? server = await GoTlsServer.StartAsync(pki, "x25519", "http", _output, tls);
        if (server is null)
        {
            return;
        }

        using var client = new AxiamClient(server.BaseUri, "tenant", new AxiamClientOptions
        {
            BaseUrl = server.BaseUri,
            TenantId = "tenant",
            CustomCaPem = pki.CaPem,
        });

        Exception? failure = null;
        try
        {
            using var request = new HttpRequestMessage(new HttpMethod(method), new Uri(server.BaseUri, path));
            using HttpResponseMessage response = await client.TransportHttpClient.SendAsync(request);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        }
        catch (HttpRequestException ex)
        {
            failure = ex;
        }

        await AssertAsync(server, tls, failure);
    }

    /// <summary>The <c>IHttpClientFactory</c> alt path: a caller's <see cref="SocketsHttpHandler"/> configured by the SDK.</summary>
    [Theory]
    [InlineData("1.3")]
    [InlineData("1.2")]
    public async Task RestFactoryHandler(string tls)
    {
        using Pki pki = Pki.Mint();
        using GoTlsServer? server = await GoTlsServer.StartAsync(pki, "x25519", "http", _output, tls);
        if (server is null)
        {
            return;
        }

        using X509Certificate2 ca = X509Certificate2.CreateFromPem(Encoding.ASCII.GetString(pki.CaPem));
        using var handler = new SocketsHttpHandler();
        handler.SslOptions.RemoteCertificateValidationCallback = (_, cert, chain, errors) =>
            AxiamHttpClientFactory.TrustThroughCustomCa(ca, cert as X509Certificate2, chain, errors);
        AxiamHttpClientFactory.ConfigureFactoryHandler(handler);
        using var client = new HttpClient(handler, disposeHandler: false);

        Exception? failure = null;
        try
        {
            using HttpResponseMessage response = await client.GetAsync(new Uri(server.BaseUri, "/pq"));
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        }
        catch (HttpRequestException ex)
        {
            failure = ex;
        }

        await AssertAsync(server, tls, failure);
    }

    // ------------------------------------------------------------------ gRPC

    [Theory]
    [InlineData("1.3")]
    [InlineData("1.2")]
    public async Task Grpc(string tls)
    {
        using Pki pki = Pki.Mint();
        using GoTlsServer? server = await GoTlsServer.StartAsync(pki, "x25519", "http", _output, tls);
        if (server is null)
        {
            return;
        }

        using global::Grpc.Net.Client.GrpcChannel channel = AxiamGrpcChannel.Create(server.BaseUri, pki.CaPem);
        var stub = new AuthorizationService.AuthorizationServiceClient(channel);

        // The server answers every call UNIMPLEMENTED once the handshake is through.
        RpcException ex = await Assert.ThrowsAsync<RpcException>(async () =>
            await stub.CheckAccessAsync(new CheckAccessRequest(), deadline: DateTime.UtcNow.AddSeconds(20)));
        bool accepted = ex.StatusCode == StatusCode.Unimplemented;

        await AssertAsync(server, tls, accepted ? null : ex);
    }

    // ------------------------------------------------------------------ AMQP

    [Theory]
    [InlineData("1.3")]
    [InlineData("1.2")]
    public async Task AmqpReactorConnectionFactory(string tls)
    {
        using Pki pki = Pki.Mint();
        using GoTlsServer? server = await GoTlsServer.StartAsync(pki, "x25519", "close", _output, tls);
        if (server is null)
        {
            return;
        }

        using X509Certificate2 ca = X509Certificate2.CreateFromPem(Encoding.ASCII.GetString(pki.CaPem));
        RabbitMQ.Client.ConnectionFactory factory = ReactorConnections.CreateConnectionFactory(
            $"amqps://127.0.0.1:{server.Port}/", ca);
        factory.RequestedConnectionTimeout = TimeSpan.FromSeconds(10);
        factory.AutomaticRecoveryEnabled = false;

        // Not a broker: the server closes every connection after the handshake, so the AMQP connection fails either
        // way. What is asserted is whether the TLS handshake under it completed.
        Exception ex = await Assert.ThrowsAnyAsync<Exception>(async () =>
        {
            await using RabbitMQ.Client.IConnection connection = await factory.CreateConnectionAsync();
        });

        await AssertAsync(server, tls, tls == "1.3" ? null : ex);
    }

    /// <summary>
    /// The &#167;8 consumer takes no custom CA, so only the refusal can be shown against a local server: the TLS 1.2-only
    /// server reports that the client offered no version it supports.
    /// </summary>
    [Fact]
    public async Task AmqpConsumerRefusesATls12OnlyServer()
    {
        using Pki pki = Pki.Mint();
        using GoTlsServer? server = await GoTlsServer.StartAsync(pki, "x25519", "close", _output, "1.2");
        if (server is null)
        {
            return;
        }

        await using var consumer = new AxiamAmqpConsumer();
        Exception ex = await Assert.ThrowsAnyAsync<Exception>(() => consumer.StartAsync(
            $"amqps://127.0.0.1:{server.Port}/",
            "queue",
            AmqpEventType.AuthzRequest,
            "11111111-1111-1111-1111-111111111111",
            new byte[32],
            (_, _) => Task.CompletedTask));

        await AssertAsync(server, "1.2", ex);
    }

    // ------------------------------------------------------------------ helpers

    private async Task AssertAsync(GoTlsServer server, string tls, Exception? failure)
    {
        string line = await server.WaitForHandshakeLineAsync();
        _output.WriteLine($"server TLS {tls}: {line} ({server.LastFailReason ?? "-"}); client failure: {failure?.GetType().Name ?? "none"}");
        if (tls == "1.3")
        {
            Assert.Equal("HANDSHAKE_OK", line);
            Assert.Null(failure);
        }
        else
        {
            Assert.Equal("HANDSHAKE_FAIL", line);
            Assert.Equal(0, server.HandshakesOk);
            Assert.NotNull(failure);
            Assert.Contains(UnsupportedVersions, server.LastFailReason ?? string.Empty, StringComparison.Ordinal);
        }
    }
}
