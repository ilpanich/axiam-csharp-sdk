using System.Net;
using System.Reflection;
using System.Text;
using Axiam.Sdk.Account;
using Axiam.Sdk.Auth;
using Axiam.Sdk.Auth.Oidc;
using Axiam.Sdk.Core;
using Axiam.Sdk.Opaque;
using Axiam.Sdk.Options;
using Axiam.Sdk.Tests.Fixtures;
using Xunit;

namespace Axiam.Sdk.Tests;

/// <summary>
/// CONTRACT.md &#167;9 rule 10: a sign-in carries nothing of the session before it (the federation binding cookie
/// is not part of a session and is still sent). &#167;23.2: <c>LoginOpaqueAsync</c> has the results of
/// <c>LoginAsync</c>.
/// </summary>
[Trait("Category", "Fast")]
[Collection("Opaque")]
public sealed class Contract175BareSignInTests : IDisposable
{
    private const string TenantId = "11111111-1111-1111-1111-111111111111";
    private const string LoginPath = "/api/v1/auth/login";
    private const string OpaqueStartPath = "/api/v1/auth/opaque/login/start";
    private const string OpaqueFinishPath = "/api/v1/auth/opaque/login/finish";

    private const string Ceremony = "{\"id\":\"aWQ\",\"rawId\":\"aWQ\",\"type\":\"public-key\",\"response\":{}}";

    private readonly FakeOpaqueNative _lib = new();
    private Func<WireRequest, ServerReply?>? _answer;
    private readonly DroppingServer _wire;

    public Contract175BareSignInTests()
    {
        OpaqueLibrary.SetForTests(_lib);
        _wire = new DroppingServer { Responder = request => _answer?.Invoke(request) ?? Default(request) };
    }

    public void Dispose()
    {
        _wire.Dispose();
        OpaqueLibrary.ResetForTests();
        _lib.Dispose();
    }

    private static string Jwt()
    {
        static string B64(string text) =>
            Convert.ToBase64String(Encoding.UTF8.GetBytes(text)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        long exp = DateTimeOffset.UtcNow.AddMinutes(15).ToUnixTimeSeconds();
        return $"{B64("{}")}.{B64($"{{\"jti\":\"j\",\"tenant_id\":\"{TenantId}\",\"exp\":{exp}}}")}.s";
    }

    private static ServerReply Default(WireRequest request) => request.Path == OpaqueStartPath
        ? new ServerReply(200, "{\"opaque_session\":\"o\",\"ke2\":\"6b6532\",\"ksf\":\"argon2id\","
            + "\"memory_kib\":19456,\"iterations\":2,\"parallelism\":1}")
        : new ServerReply(
            200,
            "{\"session_id\":\"55555555-5555-5555-5555-555555555555\",\"expires_in\":900,\"access_token\":\"a\",\"refresh_token\":\"r\","
            + "\"user_id\":\"u\",\"redirect_uri\":\"https://app.example/\"}",
            $"Set-Cookie: axiam_access={Jwt()}; Path=/",
            "Set-Cookie: axiam_refresh=refresh; Path=/api/v1/auth/refresh",
            "Set-Cookie: axiam_csrf=previous; Path=/",
            "X-CSRF-Token: previous");

    private AxiamClient Client() => new(_wire.BaseUri, TenantId, new AxiamClientOptions
    {
        BaseUrl = _wire.BaseUri,
        TenantId = TenantId,
        OrgSlug = "acme-org",
        MaxRetryAttempts = 1,
    });

    private static readonly Dictionary<string, (string Path, Func<AxiamClient, Task> Run)> Kinds = new()
    {
        ["login"] = (LoginPath, c => c.LoginAsync("b@example.com", "pw")),
        ["verifyMfa"] = ("/api/v1/auth/mfa/verify", c => c.VerifyMfaAsync(Sensitive.Of("t"), "000000")),
        ["opaque"] = (OpaqueFinishPath, c => c.LoginOpaqueAsync("b@example.com", "pw".ToCharArray())),
        ["mfaSetupConfirm"] = ("/api/v1/auth/mfa/setup/confirm", c => c.MfaSetupConfirmAsync(Sensitive.Of("t"), "000000")),
        ["passkey"] = ("/api/v1/auth/webauthn/authenticate/finish", c => c.WebauthnAuthenticateFinishAsync(Sensitive.Of("t"), Ceremony)),
        ["discoverable"] = ("/api/v1/auth/webauthn/authenticate/discoverable/finish", c => c.WebauthnDiscoverableFinishAsync(Sensitive.Of("t"), Ceremony)),
        ["sso"] = ("/api/v1/auth/federation/oidc/callback", c => c.SsoCompleteAsync(new SsoCompleteParams { State = "s", Code = "c" })),
        ["ssoOauth2"] = ("/api/v1/auth/federation/oauth2/callback", c => c.SsoCompleteOauth2Async(new SsoCompleteOauth2Params { State = "s", Code = "c" })),
        ["ssoHandoff"] = ("/api/v1/auth/federation/handoff", c => c.SsoCompleteHandoffAsync(new SsoCompleteHandoffParams { Code = "c" })),
    };

    public static TheoryData<string> KindNames => new(Kinds.Keys);

    [Theory]
    [InlineData("login")]
    [InlineData("verifyMfa")]
    [InlineData("opaque")]
    [InlineData("mfaSetupConfirm")]
    [InlineData("passkeySetup")]
    public async Task ASignInAnsweredWithAnUnreadableBodyStillSucceeds(string kind)
    {
        string path = kind == "passkeySetup" ? "/api/v1/auth/webauthn/setup/register/finish" : Kinds[kind].Path;
        _answer = request => request.Path == path
            ? new ServerReply(200, "<html>", $"Set-Cookie: axiam_access={Jwt()}; Path=/")
            : null;
        using AxiamClient client = Client();

        LoginResult result = kind switch
        {
            "login" => await client.LoginAsync("a@example.com", "pw"),
            "verifyMfa" => await client.VerifyMfaAsync(Sensitive.Of("t"), "000000"),
            "opaque" => await client.LoginOpaqueAsync("a@example.com", "pw".ToCharArray()),
            "mfaSetupConfirm" => await client.MfaSetupConfirmAsync(Sensitive.Of("t"), "000000"),
            _ => await client.WebauthnSetupRegisterFinishAsync(Sensitive.Of("t"), Sensitive.Of("c"), "key", Ceremony),
        };

        Assert.False(result.MfaRequired);
        Assert.Null(result.Scope);
        Assert.NotEmpty(_wire.For(path));
    }

    [Theory]
    [MemberData(nameof(KindNames))]
    public async Task ASignInSendsNothingOfThePreviousSession(string kind)
    {
        using AxiamClient client = Client();
        await client.LoginAsync("a@example.com", "pw");
        var jar = (CookieContainer)typeof(AxiamClient)
            .GetField("_cookieContainer", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(client)!;
        jar.Add(_wire.BaseUri, new Cookie("axiam_fed_bind", "binding", "/"));
        int before = _wire.For(Kinds[kind].Path).Count;

        await Kinds[kind].Run(client);

        var sent = _wire.For(Kinds[kind].Path).Skip(before).ToList();
        if (kind == "opaque")
        {
            sent.AddRange(_wire.For(OpaqueStartPath));
        }

        Assert.NotEmpty(sent);
        foreach (WireRequest request in sent)
        {
            var headers = new Dictionary<string, string>(request.Headers, StringComparer.OrdinalIgnoreCase);
            Assert.Equal("axiam_fed_bind=binding", headers.GetValueOrDefault("Cookie"));
            Assert.False(headers.ContainsKey("X-CSRF-Token"), request.Path);
            Assert.False(headers.ContainsKey("Authorization"), request.Path);
        }
    }

    [Fact]
    public async Task LoginOpaqueSurfacesThePendingMfaSetup()
    {
        using AxiamClient client = Client();
        _answer = r => r.Path == OpaqueFinishPath
            ? new ServerReply(403, "{\"mfa_setup_required\":true,\"setup_token\":\"s\"}")
            : null;

        LoginResult result = await client.LoginOpaqueAsync("a@example.com", "pw".ToCharArray());

        Assert.True(result.MfaSetupRequired);
        Assert.Equal("s", result.SetupToken!.Value.Reveal());
    }

    [Theory]
    [InlineData(202, "{\"challenge_token\":\"c\"}")]
    [InlineData(403, "{\"mfa_setup_required\":true,\"setup_token\":\"s\"}")]
    public async Task AChallengeAnsweredAfterALaterSignInIsRefused(int status, string body)
    {
        using AxiamClient client = Client();
        using var arrived = new ManualResetEventSlim();
        using var release = new ManualResetEventSlim();
        int logins = 0;
        _answer = r =>
        {
            if (r.Path != LoginPath || Interlocked.Increment(ref logins) != 1)
            {
                return null;
            }

            arrived.Set();
            release.Wait(TimeSpan.FromSeconds(30));
            return new ServerReply(status, body);
        };
        Task<LoginResult> late = client.LoginAsync("x@example.com", "pw");
        Assert.True(arrived.Wait(TimeSpan.FromSeconds(10)));
        await client.LoginAsync("a@example.com", "pw").WaitAsync(TimeSpan.FromSeconds(10));
        release.Set();

        await Assert.ThrowsAsync<AuthError>(() => late);
    }

    [Theory]
    [InlineData(202, "{\"challenge_token\":\"c\"}")]
    [InlineData(403, "{\"mfa_setup_required\":true,\"setup_token\":\"s\"}")]
    public async Task AChallengeAnsweredAfterALogoutIsRefused(int status, string body)
    {
        using AxiamClient client = Client();
        await client.LoginAsync("a@example.com", "pw");
        using var arrived = new ManualResetEventSlim();
        using var release = new ManualResetEventSlim();
        _answer = r =>
        {
            if (r.Path == "/api/v1/auth/logout")
            {
                return new ServerReply(204, string.Empty);
            }

            if (r.Path != LoginPath)
            {
                return null;
            }

            arrived.Set();
            release.Wait(TimeSpan.FromSeconds(30));
            return new ServerReply(status, body);
        };
        Task<LoginResult> late = client.LoginAsync("x@example.com", "pw");
        Assert.True(arrived.Wait(TimeSpan.FromSeconds(10)));
        Task logout = client.LogoutAsync();
        release.Set();

        await logout;
        await Assert.ThrowsAsync<AuthError>(() => late);
    }
}
