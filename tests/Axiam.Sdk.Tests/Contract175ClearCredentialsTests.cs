using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Axiam.Sdk.Core;
using Axiam.Sdk.Grpc;
using Axiam.Sdk.Options;
using Axiam.Sdk.Tests.Fixtures;
using Xunit;

namespace Axiam.Sdk.Tests;

/// <summary>
/// CONTRACT.md &#167;9 rule 9 and &#167;18.1 rule 3 (contract 1.75): after logout, whatever the server answers,
/// and after close, the client holds none of the session's credentials, and an authenticated call fails
/// without a wire call. Against a real socket, so that the real cookie jar parses real Set-Cookie headers.
/// </summary>
[Trait("Category", "Fast")]
public class Contract175ClearCredentialsTests
{
    private const string Tenant = "11111111-1111-1111-1111-111111111111";
    private const string RefreshPath = "/api/v1/auth/refresh";
    private const string CheckPath = "/api/v1/authz/check";
    private const string LogoutPath = "/api/v1/auth/logout";

    internal static string Jwt(string jti)
    {
        static string B64(byte[] bytes) => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(new
        {
            jti,
            tenant_id = Tenant,
            org_id = "22222222-2222-2222-2222-222222222222",
            sub = "33333333-3333-3333-3333-333333333333",
            exp = DateTimeOffset.UtcNow.AddMinutes(15).ToUnixTimeSeconds(),
        });
        return $"{B64(Encoding.UTF8.GetBytes("{}"))}.{B64(payload)}.unsigned";
    }

    internal static ServerReply LoginReply() => new(
        200,
        "{}",
        $"Set-Cookie: axiam_access={Jwt("s1")}; Path=/; HttpOnly",
        $"Set-Cookie: axiam_refresh=refresh-1; Path={RefreshPath}; HttpOnly",
        "Set-Cookie: axiam_csrf=csrf-1; Path=/",
        "X-CSRF-Token: csrf-1");

    private static DroppingServer Server(Func<WireRequest, ServerReply?>? logout = null) => new()
    {
        Responder = request => request.Path switch
        {
            "/api/v1/auth/login" => LoginReply(),
            CheckPath => new ServerReply(200, "{\"allowed\":true}"),
            LogoutPath => logout?.Invoke(request) ?? new ServerReply(204, string.Empty),
            _ => null,
        },
    };

    private static AxiamClient Client(Uri baseUri, TimeSpan? timeout = null, byte[]? certPem = null, byte[]? keyPem = null) =>
        new(baseUri, Tenant, new AxiamClientOptions
        {
            BaseUrl = baseUri,
            TenantId = Tenant,
            RequestTimeout = timeout ?? TimeSpan.FromSeconds(10),
            ClientCertificatePem = certPem,
            ClientKeyPem = keyPem,
        });

    private static T Field<T>(object target, string name) =>
        (T)target.GetType().GetField(name, BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(target)!;

    private static CookieContainer Jar(AxiamClient client) => Field<CookieContainer>(client, "_cookieContainer");

    private static CookieContainer AnonymousJar(AxiamClient client) =>
        Field<HttpClientHandler>(client, "_anonymousPrimaryHandler").CookieContainer;

    private static string[] Held(CookieContainer jar) =>
        jar.GetAllCookies().Where(c => !c.Expired).Select(c => c.Name).Order().ToArray();

    private static string? CsrfToken(AxiamClient client) =>
        Field<string?>(Field<object>(client, "_authHandler"), "_csrfToken");

    private static Task<AccessDecision> Check(AxiamClient client) =>
        client.Authz.CheckAccessDecisionAsync("read", Guid.NewGuid());

    private static async Task AssertHoldsNothingAsync(AxiamClient client, DroppingServer server)
    {
        Assert.Empty(Held(Jar(client)));
        Assert.Empty(Held(AnonymousJar(client)));
        Assert.Null(CsrfToken(client));
        Assert.Null(client.CurrentAccessToken);

        int before = server.Requests.Count;
        await Assert.ThrowsAsync<AuthError>(() => Check(client));
        await Assert.ThrowsAsync<AuthError>(() => client.Management.Users.ListAsync());
        await Assert.ThrowsAsync<AuthError>(() => client.RefreshAsync());
        Assert.Equal(before, server.Requests.Count);
    }

    private static async Task<AxiamClient> SignedInAsync(DroppingServer server, TimeSpan? timeout = null)
    {
        AxiamClient client = Client(server.BaseUri, timeout);
        await client.LoginAsync("alice@example.com", "pw");
        AnonymousJar(client).Add(server.BaseUri, new Cookie("axiam_access", "left-behind"));
        Assert.Equal(["axiam_access", "axiam_csrf", "axiam_refresh"], Held(Jar(client)));
        return client;
    }

    [Theory]
    [InlineData(204)]
    [InlineData(500)]
    [InlineData(401)]
    public async Task Logout_AnsweredWithoutSetCookie_LeavesNoCredential(int status)
    {
        using DroppingServer server = Server(_ => new ServerReply(status, status == 204 ? string.Empty : "{}"));
        using AxiamClient client = await SignedInAsync(server);

        Exception? error = await Record.ExceptionAsync(() => client.LogoutAsync());

        Assert.Equal(status == 204, error is null);
        await AssertHoldsNothingAsync(client, server);
    }

    [Fact]
    public async Task Logout_ThatIsNeverAnswered_LeavesNoCredential()
    {
        using DroppingServer server = Server();
        server.Drops = path => path == LogoutPath;
        using AxiamClient client = await SignedInAsync(server);

        await Assert.ThrowsAsync<NetworkError>(() => client.LogoutAsync());

        await AssertHoldsNothingAsync(client, server);
    }

    [Fact]
    public async Task Logout_ThatTimesOut_LeavesNoCredential()
    {
        using var arrived = new ManualResetEventSlim();
        using var testEnded = new ManualResetEventSlim();
        // Only the logout's answer is held, until the test ends. The client timeout covers the
        // sign-in too, so it is one a loaded machine does not reach there.
        using DroppingServer server = Server(_ =>
        {
            arrived.Set();
            testEnded.Wait(TimeSpan.FromSeconds(60));
            return new ServerReply(204, string.Empty);
        });
        try
        {
            using AxiamClient client = await SignedInAsync(server, TimeSpan.FromSeconds(5));

            await Assert.ThrowsAsync<NetworkError>(() => client.LogoutAsync());

            Assert.True(arrived.IsSet, "the logout never reached the server");
            await AssertHoldsNothingAsync(client, server);
        }
        finally
        {
            testEnded.Set();
        }
    }

    [Fact]
    public async Task Logout_WithTheAccessCookieAlreadyGone_StillClearsTheRest()
    {
        using DroppingServer server = Server();
        using AxiamClient client = await SignedInAsync(server);
        Jar(client).GetAllCookies()["axiam_access"]!.Expired = true;

        await Assert.ThrowsAsync<AuthError>(() => client.LogoutAsync());

        await AssertHoldsNothingAsync(client, server);
    }

    [Fact]
    public async Task Logout_WithACancelledToken_LeavesNoCredential()
    {
        using DroppingServer server = Server();
        using AxiamClient client = await SignedInAsync(server);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => client.LogoutAsync(new CancellationToken(true)));

        await AssertHoldsNothingAsync(client, server);
    }

    [Fact]
    public async Task AClientThatNeverSignedIn_MakesNoAuthenticatedWireCall()
    {
        using DroppingServer server = Server();
        using AxiamClient client = Client(server.BaseUri);

        await Assert.ThrowsAsync<AuthError>(() => Check(client));

        Assert.Empty(server.Requests);
    }

    [Fact]
    public async Task ADisposedClient_HoldsNothing_AndItsGrpcClientHasNoToken()
    {
        using DroppingServer server = Server();
        AxiamClient client = await SignedInAsync(server);
        AxiamClient view = client.ActingTenant(Guid.NewGuid());
        using var grpc = new AxiamGrpcAuthzClient(client, server.BaseUri);
        using var tokens = new TokenGrpcClient(client, server.BaseUri);
        CookieContainer jar = Jar(client);
        CookieContainer anonymous = AnonymousJar(client);
        object handler = Field<object>(client, "_authHandler");
        int before = server.Requests.Count;

        client.Dispose();

        Assert.Empty(Held(jar));
        Assert.Empty(Held(anonymous));
        Assert.Null(Field<string?>(handler, "_csrfToken"));
        Assert.Null(client.CurrentAccessToken);
        Assert.Null(view.CurrentAccessToken);
        await Assert.ThrowsAsync<AuthError>(() => grpc.CheckAccessAsync("read", "doc"));
        await Assert.ThrowsAsync<AuthError>(() => tokens.ValidateTokenAsync(Sensitive.Of("x")));
        Assert.Equal(before, server.Requests.Count);
    }

    private static ServerReply DeviceReply() =>
        new(200, "{\"access_token\":\"device-token\",\"token_type\":\"Bearer\",\"expires_in\":900}");

    internal static (byte[] Cert, byte[] Key) Identity()
    {
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var request = new CertificateRequest("CN=device", key, HashAlgorithmName.SHA384);
        using X509Certificate2 cert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        return (Encoding.ASCII.GetBytes(cert.ExportCertificatePem()), Encoding.ASCII.GetBytes(key.ExportPkcs8PrivateKeyPem()));
    }

    [Fact]
    public async Task ADeviceHandle_AndItsViews_HoldNoBearerAfterLogoutOrDispose()
    {
        using DroppingServer server = Server();
        server.Responder = r => r.Path == "/api/v1/auth/device" ? DeviceReply() : new ServerReply(200, "{\"allowed\":true}");
        (byte[] cert, byte[] key) = Identity();
        using AxiamClient client = Client(server.BaseUri, certPem: cert, keyPem: key);

        using AxiamClient device = (await client.AuthenticateDeviceAsync()).Client;
        AxiamClient view = device.ActingTenant(Guid.NewGuid());
        Assert.True((await Check(view)).Allowed);
        Assert.Equal("Bearer device-token", server.For(CheckPath)[^1].Headers["authorization"]);

        int before = server.Requests.Count;
        await device.LogoutAsync(); // the token names no session: there is nothing to send
        Assert.Equal(before, server.Requests.Count);
        await Assert.ThrowsAsync<AuthError>(() => device.LogoutAsync()); // nothing is left to log out
        Assert.Null(device.CurrentAccessToken);
        Assert.Null(view.CurrentAccessToken);

        using AxiamClient second = (await client.AuthenticateDeviceAsync()).Client;
        AxiamClient secondView = second.ActingTenant(Guid.NewGuid());
        second.Dispose();
        Assert.Null(second.CurrentAccessToken);
        Assert.Null(secondView.CurrentAccessToken);
    }

    [Fact]
    public async Task AClientHoldingOnlyARefreshCookie_StillReachesTheServer()
    {
        using DroppingServer server = Server();
        using AxiamClient client = await SignedInAsync(server);
        Jar(client).GetAllCookies()["axiam_access"]!.Expired = true;

        Assert.True((await Check(client)).Allowed);
    }

    [Fact]
    public async Task AClientHoldingOnlyACertificate_StillReachesTheServer_AlsoAfterLogout()
    {
        using DroppingServer server = Server();
        (byte[] cert, byte[] key) = Identity();
        using AxiamClient client = Client(server.BaseUri, certPem: cert, keyPem: key);

        Assert.True((await Check(client)).Allowed);
        await Assert.ThrowsAsync<AuthError>(() => client.LogoutAsync());
        Assert.True((await Check(client)).Allowed);
    }

    [Fact]
    public async Task APublicCall_StillWorksWithoutASession()
    {
        using DroppingServer server = Server();
        using AxiamClient client = await SignedInAsync(server);
        await client.LogoutAsync();

        await client.VerifyEmailAsync(Sensitive.Of("t"), Guid.NewGuid());
        await client.RequestPasswordResetAsync(new Axiam.Sdk.Account.PasswordResetRequest { Email = "a@example.com" });
        await client.LoginAsync("alice@example.com", "pw");
        Assert.True((await Check(client)).Allowed);
    }
}
