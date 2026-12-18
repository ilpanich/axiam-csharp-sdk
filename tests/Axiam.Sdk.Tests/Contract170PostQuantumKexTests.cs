using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Axiam.Sdk.Core;
using Axiam.Sdk.Grpc;
using Axiam.Sdk.Options;
using Axiam.Sdk.Reactor;
using Axiam.V1;
using global::Grpc.Core;
using Xunit;
using Xunit.Abstractions;

namespace Axiam.Sdk.Tests;

/// <summary>
/// CONTRACT.md &#167;6.2 (contract 1.70), post-quantum key exchange: the capability query and the three required
/// tests, against a local TLS 1.3 server that accepts exactly one key-exchange group.
/// </summary>
/// <remarks>
/// <para>
/// The server is the test-only Go program under <c>Fixtures/PqTlsServer</c>, built at test time (Go &#8805; 1.24 has
/// <c>tls.X25519MLKEM768</c>; .NET's own <see cref="SslStream"/> server cannot restrict its groups). Its certificate
/// and key are minted here on every run and written to a temporary directory; no key material is committed.
/// </para>
/// <para>
/// Test 1 is asserted <b>according to the capability query</b>: where it reports <c>true</c> the hybrid-only handshake
/// must succeed, where it reports <c>false</c> it must fail. The same test is therefore correct on a runtime whose
/// OpenSSL has ML-KEM (3.5+) and on one that does not (3.0, as on ubuntu-24.04).
/// </para>
/// <para>
/// When no Go toolchain is on <c>PATH</c>, only the server-backed parts are skipped, with an explicit message; the
/// SDK is never the reason for a skip. CI installs Go, so there they always run.
/// </para>
/// </remarks>
[Collection("PostQuantumKex")]
public sealed class Contract170PostQuantumKexTests
{
    private readonly ITestOutputHelper _output;

    public Contract170PostQuantumKexTests(ITestOutputHelper output) => _output = output;

    // ------------------------------------------------------------------ capability query (rule 4)

    [Fact]
    public void TheQueryIsDerivedFromTheClientHelloThePlatformStackWrites()
    {
        PostQuantumKexAvailability available = PostQuantumKex.PostQuantumKexAvailable;

        PostQuantumKex.ClientHelloGroups? hello = PostQuantumKex.OfferedGroups(new SslClientAuthenticationOptions
        {
            ApplicationProtocols = [SslApplicationProtocol.Http11],
        });

        Assert.NotNull(hello);
        Assert.Contains(PostQuantumKex.X25519, hello!.SupportedGroups); // X25519 is always offered (rule 1 fallback)
        Assert.Equal(PostQuantumKex.OffersHybridFirst(hello), available.Rest);
        Assert.Equal(hello.SupportedGroups[0] == PostQuantumKex.X25519MLKEM768, available.Rest);

        _output.WriteLine(
            $"OpenSSL {OpenSslVersionText()}; ClientHello supported_groups: " +
            string.Join(", ", hello.SupportedGroups.Select(g => $"0x{g:X4}")) +
            $"; PostQuantumKexAvailable = {available}");
    }

    [Fact]
    public void TheClientReportsTheRuntimeForItsOwnTransports_AndFalseForATransportItDidNotBuild()
    {
        PostQuantumKexAvailability runtime = PostQuantumKex.PostQuantumKexAvailable;

        using var own = new AxiamClient(new Uri("https://127.0.0.1:1/"), "tenant");
        Assert.Equal(runtime, own.PostQuantumKexAvailable);

        using var overridden = AxiamClient.CreateForTesting(
            new Uri("https://127.0.0.1:1/"), "tenant", null, new HttpClientHandler());
        Assert.False(overridden.PostQuantumKexAvailable.Rest);
        Assert.Equal(runtime.Grpc, overridden.PostQuantumKexAvailable.Grpc);
        Assert.Equal(runtime.Amqp, overridden.PostQuantumKexAvailable.Amqp);
    }

    [Theory]
    [InlineData(new ushort[] { 0x11EC, 0x001D, 0x0017 }, true, true)]
    [InlineData(new ushort[] { 0x001D, 0x11EC, 0x0017 }, true, false)] // offered, but not first
    [InlineData(new ushort[] { 0x11EC, 0x0017 }, true, false)] // no X25519 fallback
    [InlineData(new ushort[] { 0x001D, 0x0017, 0x0018 }, true, false)] // classical only
    [InlineData(new ushort[] { 0x11EC, 0x001D }, false, false)] // TLS 1.3 not offered
    public void TheParserReadsGroupOrderAndVersions(ushort[] groups, bool tls13, bool expected)
    {
        byte[] record = SyntheticClientHello(groups, tls13);
        PostQuantumKex.ClientHelloGroups? parsed = PostQuantumKex.ParseClientHello(record);
        Assert.NotNull(parsed);
        Assert.Equal(groups, parsed!.SupportedGroups);
        Assert.Equal(expected, PostQuantumKex.OffersHybridFirst(parsed));
    }

    [Fact]
    public void AMalformedRecordAnswersNull()
    {
        Assert.Null(PostQuantumKex.ParseClientHello([]));
        Assert.Null(PostQuantumKex.ParseClientHello([22, 3, 1, 0, 50, 1, 0]));
        Assert.Null(PostQuantumKex.ParseClientHello([23, 3, 3, 0, 0]));
    }

    // ------------------------------------------------------------------ required tests 1 and 2: REST

    [Theory]
    [InlineData("mlkem")]
    [InlineData("x25519")]
    public async Task RestHandshake(string group)
    {
        using Pki pki = Pki.Mint();
        using GoTlsServer? server = await GoTlsServer.StartAsync(pki, group, "http", _output);
        if (server is null)
        {
            return;
        }

        bool expectSuccess = group == "x25519" || PostQuantumKex.PostQuantumKexAvailable.Rest;
        using var client = new AxiamClient(server.BaseUri, "tenant", new AxiamClientOptions
        {
            BaseUrl = server.BaseUri,
            TenantId = "tenant",
            CustomCaPem = pki.CaPem,
        });

        Exception? failure = null;
        try
        {
            using HttpResponseMessage response = await client.TransportHttpClient.GetAsync(new Uri(server.BaseUri, "/pq"));
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            Assert.Equal("ok", await response.Content.ReadAsStringAsync());
        }
        catch (HttpRequestException ex)
        {
            failure = ex;
        }

        await AssertHandshakeAsync(server, expectSuccess, failure);
    }

    // ------------------------------------------------------------------ required tests 1 and 2: gRPC

    [Theory]
    [InlineData("mlkem")]
    [InlineData("x25519")]
    public async Task GrpcHandshake(string group)
    {
        using Pki pki = Pki.Mint();
        using GoTlsServer? server = await GoTlsServer.StartAsync(pki, group, "http", _output);
        if (server is null)
        {
            return;
        }

        bool expectSuccess = group == "x25519" || PostQuantumKex.PostQuantumKexAvailable.Grpc;
        using global::Grpc.Net.Client.GrpcChannel channel = AxiamGrpcChannel.Create(server.BaseUri, pki.CaPem);
        var stub = new AuthorizationService.AuthorizationServiceClient(channel);

        RpcException ex = await Assert.ThrowsAsync<RpcException>(async () =>
            await stub.CheckAccessAsync(new CheckAccessRequest(), deadline: DateTime.UtcNow.AddSeconds(20)));

        // The test server answers every gRPC call UNIMPLEMENTED once the handshake is through; a failed handshake
        // surfaces as a transport status (Grpc.Net.Client reports it as INTERNAL or UNAVAILABLE).
        if (expectSuccess)
        {
            Assert.Equal(StatusCode.Unimplemented, ex.StatusCode);
        }
        else
        {
            Assert.NotEqual(StatusCode.Unimplemented, ex.StatusCode);
        }

        await AssertHandshakeAsync(server, expectSuccess, expectSuccess ? null : ex);
    }

    // ------------------------------------------------------------------ required tests 1 and 2: AMQP

    [Theory]
    [InlineData("mlkem")]
    [InlineData("x25519")]
    public async Task AmqpHandshake(string group)
    {
        using Pki pki = Pki.Mint();
        using GoTlsServer? server = await GoTlsServer.StartAsync(pki, group, "close", _output);
        if (server is null)
        {
            return;
        }

        bool expectSuccess = group == "x25519" || PostQuantumKex.PostQuantumKexAvailable.Amqp;
        using X509Certificate2 ca = X509Certificate2.CreateFromPem(Encoding.ASCII.GetString(pki.CaPem));
        RabbitMQ.Client.ConnectionFactory factory = ReactorConnections.CreateConnectionFactory(
            $"amqps://127.0.0.1:{server.Port}/", ca);
        factory.RequestedConnectionTimeout = TimeSpan.FromSeconds(10);
        factory.AutomaticRecoveryEnabled = false;

        // The server is not a broker: it closes every connection right after the handshake, so the AMQP connection
        // fails either way. What the test reads is whether the TLS handshake under it completed.
        Exception ex = await Assert.ThrowsAnyAsync<Exception>(async () =>
        {
            await using RabbitMQ.Client.IConnection connection = await factory.CreateConnectionAsync();
        });

        await AssertHandshakeAsync(server, expectSuccess, expectSuccess ? null : ex);
    }

    // ------------------------------------------------------------------ required test 3: no global state

    [Fact]
    public async Task TheSdkChangesNoProcessGlobalTlsState()
    {
        GlobalTlsState before = GlobalTlsState.Capture();

        using Pki pki = Pki.Mint();
        _ = PostQuantumKex.PostQuantumKexAvailable;
        using var client = new AxiamClient(new Uri("https://127.0.0.1:1/"), "tenant", new AxiamClientOptions
        {
            BaseUrl = new Uri("https://127.0.0.1:1/"),
            TenantId = "tenant",
            CustomCaPem = pki.CaPem,
        });
        _ = client.PostQuantumKexAvailable;
        using (global::Grpc.Net.Client.GrpcChannel channel = AxiamGrpcChannel.Create(new Uri("https://127.0.0.1:1/"), pki.CaPem))
        {
        }

        _ = ReactorConnections.CreateConnectionFactory("amqps://127.0.0.1:1/");

        // Handshake 1 (the hybrid-only server), where a server can be started.
        using GoTlsServer? server = await GoTlsServer.StartAsync(pki, "mlkem", "http", _output);
        if (server is not null)
        {
            using var live = new AxiamClient(server.BaseUri, "tenant", new AxiamClientOptions
            {
                BaseUrl = server.BaseUri,
                TenantId = "tenant",
                CustomCaPem = pki.CaPem,
            });
            try
            {
                using HttpResponseMessage _ = await live.TransportHttpClient.GetAsync(new Uri(server.BaseUri, "/pq"));
            }
            catch (HttpRequestException)
            {
                // Expected where the runtime does not offer the group; test 1 asserts which.
            }

            await server.WaitForHandshakeLineAsync();
        }

        Assert.Equal(before, GlobalTlsState.Capture());
    }

    // ------------------------------------------------------------------ helpers

    private async Task AssertHandshakeAsync(GoTlsServer server, bool expectSuccess, Exception? failure)
    {
        string line = await server.WaitForHandshakeLineAsync();
        _output.WriteLine($"server: {line}; expected success: {expectSuccess}; client failure: {failure?.GetType().Name ?? "none"}");
        if (expectSuccess)
        {
            Assert.Equal("HANDSHAKE_OK", line);
            Assert.Null(failure);
        }
        else
        {
            Assert.Equal("HANDSHAKE_FAIL", line);
            Assert.Equal(0, server.HandshakesOk);
            Assert.NotNull(failure);
        }
    }

    private static string OpenSslVersionText()
    {
        if (!OperatingSystem.IsLinux())
        {
            return "n/a";
        }

        try
        {
            long v = SafeEvpPKeyHandle.OpenSslVersion;
            return $"{(v >> 28) & 0xF}.{(v >> 20) & 0xFF}.{(v >> 4) & 0xFF}";
        }
        catch (Exception ex) when (ex is PlatformNotSupportedException or DllNotFoundException or EntryPointNotFoundException or TypeInitializationException)
        {
            return "n/a";
        }
    }

    private static byte[] SyntheticClientHello(ushort[] groups, bool tls13)
    {
        var ext = new List<byte>();

        void U16(List<byte> b, int v)
        {
            b.Add((byte)(v >> 8));
            b.Add((byte)v);
        }

        // supported_groups
        U16(ext, 0x000A);
        U16(ext, 2 + (groups.Length * 2));
        U16(ext, groups.Length * 2);
        foreach (ushort g in groups)
        {
            U16(ext, g);
        }

        // supported_versions
        U16(ext, 0x002B);
        U16(ext, 3);
        ext.Add(2);
        U16(ext, tls13 ? 0x0304 : 0x0303);

        var body = new List<byte>();
        U16(body, 0x0303);
        body.AddRange(new byte[32]);
        body.Add(0); // session id
        U16(body, 2);
        U16(body, 0x1301);
        body.Add(1);
        body.Add(0);
        U16(body, ext.Count);
        body.AddRange(ext);

        var hs = new List<byte> { 1, (byte)(body.Count >> 16), (byte)(body.Count >> 8), (byte)body.Count };
        hs.AddRange(body);

        var record = new List<byte> { 22, 3, 1 };
        U16(record, hs.Count);
        record.AddRange(hs);
        return record.ToArray();
    }

    /// <summary>Process-global TLS state a .NET library could be tempted to change (CONTRACT.md &#167;6.2 rule 3).</summary>
    private sealed record GlobalTlsState(
        SecurityProtocolType SecurityProtocol,
        bool HasServerCertificateValidationCallback,
        bool CheckCertificateRevocationList,
        string? OpenSslConf,
        string? OpenSslModules,
        string? ClrOpenSslVersionOverride)
    {
        public static GlobalTlsState Capture()
        {
#pragma warning disable SYSLIB0014 // ServicePointManager is obsolete; reading it is the point.
            return new GlobalTlsState(
                ServicePointManager.SecurityProtocol,
                ServicePointManager.ServerCertificateValidationCallback is not null,
                ServicePointManager.CheckCertificateRevocationList,
                Environment.GetEnvironmentVariable("OPENSSL_CONF"),
                Environment.GetEnvironmentVariable("OPENSSL_MODULES"),
                Environment.GetEnvironmentVariable("CLR_OPENSSL_VERSION_OVERRIDE"));
#pragma warning restore SYSLIB0014
        }
    }

    /// <summary>A CA and a server leaf for 127.0.0.1, minted per test; written to a temp directory for the Go server.</summary>
    internal sealed class Pki : IDisposable
    {
        private Pki(string directory, byte[] caPem)
        {
            Directory = directory;
            CaPem = caPem;
        }

        public string Directory { get; }

        public byte[] CaPem { get; }

        public string CertFile => Path.Combine(Directory, "server.pem");

        public string KeyFile => Path.Combine(Directory, "server.key");

        public static Pki Mint()
        {
            DateTimeOffset notBefore = DateTimeOffset.UtcNow.AddDays(-1);
            DateTimeOffset notAfter = DateTimeOffset.UtcNow.AddDays(2);

            using ECDsa caKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var caRequest = new CertificateRequest("CN=Axiam PQ Test CA", caKey, HashAlgorithmName.SHA256);
            caRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            caRequest.CertificateExtensions.Add(new X509KeyUsageExtension(
                X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
            using X509Certificate2 ca = caRequest.CreateSelfSigned(notBefore, notAfter);

            using ECDsa serverKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var request = new CertificateRequest("CN=127.0.0.1", serverKey, HashAlgorithmName.SHA256);
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
                new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, false));
            var san = new SubjectAlternativeNameBuilder();
            san.AddIpAddress(IPAddress.Loopback);
            request.CertificateExtensions.Add(san.Build());
            using X509Certificate2 leaf = request.Create(
                ca, notBefore.AddMinutes(1), notAfter.AddMinutes(-1), RandomNumberGenerator.GetBytes(8));

            string dir = Path.Combine(Path.GetTempPath(), "axiam-pq-" + Guid.NewGuid().ToString("N"));
            System.IO.Directory.CreateDirectory(dir);
            var pki = new Pki(dir, Encoding.ASCII.GetBytes(ca.ExportCertificatePem()));
            File.WriteAllText(pki.CertFile, leaf.ExportCertificatePem());
            File.WriteAllText(pki.KeyFile, serverKey.ExportPkcs8PrivateKeyPem());
            return pki;
        }

        public void Dispose()
        {
            try
            {
                System.IO.Directory.Delete(Directory, recursive: true);
            }
            catch (IOException)
            {
            }
        }
    }

    /// <summary>The Go single-group TLS 1.3 server (Fixtures/PqTlsServer/main.go), built once per test run.</summary>
    internal sealed class GoTlsServer : IDisposable
    {
        private static readonly Lazy<Task<string?>> s_binary = new(BuildAsync);
        private static string? s_buildFailure;

        private readonly Process _process;
        private readonly ConcurrentQueue<string> _handshakes = new();
        private readonly SemaphoreSlim _handshakeSignal = new(0);
        private int _handshakesOk;
        private string? _lastFailReason;

        private GoTlsServer(Process process) => _process = process;

        public int Port { get; private set; }

        public Uri BaseUri => new($"https://127.0.0.1:{Port}/");

        public int HandshakesOk => Volatile.Read(ref _handshakesOk);

        /// <summary>The error of the most recent failed handshake, as the server reported it.</summary>
        public string? LastFailReason => Volatile.Read(ref _lastFailReason);

        /// <summary>
        /// Starts the server, or returns <c>null</c> (after logging an explicit skip) when Go is unavailable. A
        /// <c>tls</c> of <c>"1.2"</c> starts a TLS 1.2-only server (X25519 ECDHE; the group argument is ignored).
        /// </summary>
        public static async Task<GoTlsServer?> StartAsync(Pki pki, string group, string mode, ITestOutputHelper output, string tls = "1.3")
        {
            string? binary = await s_binary.Value;
            if (binary is null)
            {
                // CI sets this, so a broken Go setup there fails instead of skipping.
                Assert.True(
                    Environment.GetEnvironmentVariable("AXIAM_REQUIRE_PQ_TEST_SERVER") != "1",
                    $"AXIAM_REQUIRE_PQ_TEST_SERVER=1 but the Go TLS test server could not be built: {s_buildFailure}");
                output.WriteLine(
                    "SKIPPED (server-backed part only): no Go >= 1.24 toolchain could build Fixtures/PqTlsServer " +
                    $"({s_buildFailure}). The capability-query tests above still ran.");
                return null;
            }

            var psi = new ProcessStartInfo(binary)
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
            };
            psi.ArgumentList.Add("-cert");
            psi.ArgumentList.Add(pki.CertFile);
            psi.ArgumentList.Add("-key");
            psi.ArgumentList.Add(pki.KeyFile);
            psi.ArgumentList.Add("-group");
            psi.ArgumentList.Add(group);
            psi.ArgumentList.Add("-mode");
            psi.ArgumentList.Add(mode);
            psi.ArgumentList.Add("-tls");
            psi.ArgumentList.Add(tls);

            var process = Process.Start(psi) ?? throw new InvalidOperationException("could not start the Go TLS server");
            var server = new GoTlsServer(process);
            var listening = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
            var stderr = new StringBuilder();
            process.ErrorDataReceived += (_, e) =>
            {
                if (e.Data is not null)
                {
                    lock (stderr)
                    {
                        stderr.AppendLine(e.Data);
                    }
                }
            };
            process.OutputDataReceived += (_, e) =>
            {
                if (e.Data is null)
                {
                    listening.TrySetException(new InvalidOperationException($"the Go TLS server exited: {stderr}"));
                    return;
                }

                if (e.Data.StartsWith("LISTEN ", StringComparison.Ordinal))
                {
                    listening.TrySetResult(int.Parse(e.Data["LISTEN ".Length..], System.Globalization.CultureInfo.InvariantCulture));
                }
                else if (e.Data.StartsWith("FAIL_REASON ", StringComparison.Ordinal))
                {
                    // Printed before its HANDSHAKE_FAIL line on the same ordered stream.
                    Volatile.Write(ref server._lastFailReason, e.Data["FAIL_REASON ".Length..]);
                }
                else if (e.Data.StartsWith("HANDSHAKE_", StringComparison.Ordinal))
                {
                    if (e.Data == "HANDSHAKE_OK")
                    {
                        Interlocked.Increment(ref server._handshakesOk);
                    }

                    server._handshakes.Enqueue(e.Data);
                    server._handshakeSignal.Release();
                }
            };
            process.BeginOutputReadLine();
            process.BeginErrorReadLine();

            server.Port = await listening.Task.WaitAsync(TimeSpan.FromSeconds(30));
            return server;
        }

        /// <summary>The first handshake outcome the server reported (<c>HANDSHAKE_OK</c> or <c>HANDSHAKE_FAIL</c>).</summary>
        public async Task<string> WaitForHandshakeLineAsync()
        {
            Assert.True(
                await _handshakeSignal.WaitAsync(TimeSpan.FromSeconds(20)),
                "the server reported no handshake at all");
            Assert.True(_handshakes.TryDequeue(out string? line));
            return line!;
        }

        public void Dispose()
        {
            try
            {
                if (!_process.HasExited)
                {
                    _process.Kill(entireProcessTree: true);
                    _process.WaitForExit(5000);
                }
            }
            catch (InvalidOperationException)
            {
            }

            _process.Dispose();
            _handshakeSignal.Dispose();
        }

        private static async Task<string?> BuildAsync()
        {
            string source = Path.Combine(AppContext.BaseDirectory, "Fixtures", "PqTlsServer", "main.go");
            string output = Path.Combine(Path.GetTempPath(), "axiam-pq-server-" + Guid.NewGuid().ToString("N"));
            if (OperatingSystem.IsWindows())
            {
                output += ".exe";
            }

            var psi = new ProcessStartInfo("go")
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
            };
            psi.ArgumentList.Add("build");
            psi.ArgumentList.Add("-o");
            psi.ArgumentList.Add(output);
            psi.ArgumentList.Add(source);
            psi.Environment["GOTOOLCHAIN"] = "local"; // never download a toolchain at test time
            psi.Environment["CGO_ENABLED"] = "0";
            psi.Environment["GOFLAGS"] = string.Empty;

            try
            {
                using Process build = Process.Start(psi)!;
                Task<string> stderr = build.StandardError.ReadToEndAsync();
                Task<string> stdout = build.StandardOutput.ReadToEndAsync();
                await build.WaitForExitAsync().WaitAsync(TimeSpan.FromMinutes(3));
                if (build.ExitCode != 0)
                {
                    s_buildFailure = $"go build exited {build.ExitCode}: {(await stderr).Trim()} {(await stdout).Trim()}";
                    return null;
                }

                AppDomain.CurrentDomain.ProcessExit += (_, _) =>
                {
                    try
                    {
                        File.Delete(output);
                    }
                    catch (IOException)
                    {
                    }
                    catch (UnauthorizedAccessException)
                    {
                    }
                };
                return output;
            }
            catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or TimeoutException)
            {
                s_buildFailure = $"go not runnable: {ex.Message}";
                return null;
            }
        }
    }
}
