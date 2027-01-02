using System.Collections.Concurrent;
using System.Net;
using System.Reflection;
using System.Text;
using System.Text.Json;
using Axiam.Sdk.Account;
using Axiam.Sdk.Auth;
using Axiam.Sdk.Auth.Oidc;
using Axiam.Sdk.Core;
using Axiam.Sdk.Management.Models;
using Axiam.Sdk.Options;
using Axiam.Sdk.Tests.Fixtures;
using Xunit;

namespace Axiam.Sdk.Tests;

/// <summary>
/// One client, users A then B, and a server that holds and releases its answers (CONTRACT.md &#167;9 rules 8 and 9,
/// &#167;17.1 rule 9, &#167;18.1 rule 3). The numbers are the rows of the cross-SDK session matrix. Rows 4 and 5 (a
/// late <c>401</c>, and a login between the refresh and the replay) are <see cref="Contract175Late401Tests"/>.
/// </summary>
[Trait("Category", "Fast")]
public sealed class SessionMatrixTests
{
    private const string TenantId = "11111111-1111-1111-1111-111111111111";
    private const string OrgId = "22222222-2222-2222-2222-222222222222";
    private const string LoginPath = "/api/v1/auth/login";
    private const string RefreshPath = "/api/v1/auth/refresh";
    private const string LogoutPath = "/api/v1/auth/logout";
    private const string CheckPath = "/api/v1/authz/check";
    private const string ResourcesPath = "/api/v1/resources";

    private static readonly TimeSpan Wait = TimeSpan.FromSeconds(10);

    /// <summary>
    /// The client timeout of a test that runs into it. It covers the sign-in that prepares the test
    /// too, so it is one a loaded machine does not reach there.
    /// </summary>
    private static readonly TimeSpan RequestLimit = TimeSpan.FromSeconds(5);

    private static string Jwt(string user)
    {
        static string B64(byte[] bytes) => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(new
        {
            jti = user,
            sub = "33333333-3333-3333-3333-333333333333",
            tenant_id = TenantId,
            org_id = OrgId,
            exp = DateTimeOffset.UtcNow.AddMinutes(15).ToUnixTimeSeconds(),
        });
        return $"{B64(Encoding.UTF8.GetBytes("{}"))}.{B64(payload)}.{user}";
    }

    private static string[] SessionHeaders(string user) =>
    [
        $"Set-Cookie: axiam_access={Jwt(user)}; Path=/; HttpOnly",
        $"Set-Cookie: axiam_refresh=refresh-{user}; Path={RefreshPath}; HttpOnly",
        $"Set-Cookie: axiam_csrf=csrf-{user}; Path=/",
        $"X-CSRF-Token: csrf-{user}",
    ];

    private static ServerReply Session(string user, string body = "{}") => new(200, body, SessionHeaders(user));

    /// <summary>A server that signs in whoever is named, and can hold the next request for a path.</summary>
    private sealed class Server : IDisposable
    {
        private readonly ConcurrentDictionary<string, Held> _holds = new(StringComparer.Ordinal);

        public Server()
        {
            Wire = new DroppingServer
            {
                Responder = request =>
                {
                    Held? held = _holds.TryRemove(request.Path.Split('?')[0], out Held? found) ? found : null;
                    held?.Arrive();
                    ServerReply reply = held?.Reply ?? Answer?.Invoke(request) ?? Default(request);
                    return reply == Drop ? throw new IOException("close the connection without an answer") : reply;
                },
            };
        }

        /// <summary>A reply that closes the connection instead of answering.</summary>
        public static readonly ServerReply Drop = new(0, string.Empty);

        public DroppingServer Wire { get; }

        public Func<WireRequest, ServerReply?>? Answer { get; set; }

        public int Count(string path) => Wire.For(path).Count;

        public Held Hold(string path, ServerReply? reply = null) => _holds[path] = new Held(reply);

        private static ServerReply Default(WireRequest request) => request.Path switch
        {
            LoginPath => Session(request.Body.Contains("bob", StringComparison.Ordinal) ? "bob" : "alice"),
            RefreshPath => Session("refreshed"),
            LogoutPath => new ServerReply(204, string.Empty),
            CheckPath => new ServerReply(200, "{\"allowed\":true}"),
            _ => new ServerReply(200, "{\"items\":[],\"total\":0,\"offset\":0,\"limit\":50}"),
        };

        public void Dispose() => Wire.Dispose();
    }

    private sealed class Held(ServerReply? reply)
    {
        private readonly ManualResetEventSlim _arrived = new();
        private readonly ManualResetEventSlim _released = new();

        public ServerReply? Reply { get; private set; } = reply;

        public void Arrive()
        {
            _arrived.Set();
            _released.Wait(TimeSpan.FromSeconds(30));
        }

        public void Arrived() => Assert.True(_arrived.Wait(Wait), "the request never arrived");

        public void Release(ServerReply? with = null)
        {
            Reply = with ?? Reply;
            _released.Set();
        }
    }

    private static AxiamClient NewClient(
        Server server, TimeSpan? timeout = null, string tenant = TenantId, int attempts = 1) =>
        new(server.Wire.BaseUri, tenant, new AxiamClientOptions
        {
            BaseUrl = server.Wire.BaseUri,
            TenantId = tenant,
            OrgSlug = "acme-org",
            RequestTimeout = timeout ?? TimeSpan.FromSeconds(30),
            MaxRetryAttempts = attempts,
            OidcClientId = "device-client",
            OidcClientSecret = Guid.NewGuid().ToString("N"),
        });

    private static async Task<AxiamClient> AsAsync(Server server, string user, TimeSpan? timeout = null)
    {
        AxiamClient client = NewClient(server, timeout);
        await client.LoginAsync($"{user}@example.com", "pw");
        return client;
    }

    internal static T Field<T>(object target, string name) =>
        (T)target.GetType().GetField(name, BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(target)!;

    private static CookieContainer Jar(AxiamClient client) => Field<CookieContainer>(client, "_cookieContainer");

    private static string[] Cookies(AxiamClient client) =>
        Jar(client).GetAllCookies().Where(c => !c.Expired).Select(c => c.Value).Order(StringComparer.Ordinal).ToArray();

    private static string? Csrf(AxiamClient client) =>
        Field<string?>(Field<object>(client, "_authHandler"), "_csrfToken");

    /// <summary>The client holds exactly <paramref name="user"/>'s session.</summary>
    private static void AssertIs(string user, AxiamClient client)
    {
        string[] cookies = Cookies(client);
        Assert.Equal(3, cookies.Length);
        Assert.Contains($"csrf-{user}", cookies);
        Assert.Contains($"refresh-{user}", cookies);
        Assert.EndsWith($".{user}", client.CurrentAccessToken);
        Assert.Equal($"csrf-{user}", Csrf(client));
    }

    private static void AssertHoldsNothing(AxiamClient client)
    {
        Assert.Empty(Cookies(client));
        Assert.Null(client.CurrentAccessToken);
        Assert.Null(Csrf(client));
        Assert.Null(client.ResolvedTenantId);
    }

    private static void ExpireAccessCookie(AxiamClient client)
    {
        foreach (Cookie cookie in Jar(client).GetAllCookies().Where(c => c.Name == "axiam_access"))
        {
            cookie.Expired = true;
        }
    }

    private static Task<AccessDecision> Check(AxiamClient client) =>
        client.Authz.CheckAccessDecisionAsync("read", Guid.NewGuid());

    // ---- 20: two sign-ins, the earlier one answered last (§9 rule 10) ----

    [Fact]
    public async Task Test20_ASignInAnsweredAfterALaterOneWasAdoptedIsNotAdopted()
    {
        using var server = new Server();
        using AxiamClient client = NewClient(server);
        Held first = server.Hold(LoginPath);
        Task alice = client.LoginAsync("alice@example.com", "pw");
        first.Arrived();

        await client.LoginAsync("bob@example.com", "pw").WaitAsync(Wait);
        first.Release();

        await Assert.ThrowsAsync<AuthError>(() => alice);
        AssertIs("bob", client);
    }

    [Fact]
    public async Task Test20_WhenTheLaterSignInFailsTheEarlierOneIsStillNotAdopted()
    {
        using var server = new Server();
        using AxiamClient client = NewClient(server);
        Held first = server.Hold(LoginPath);
        Task alice = client.LoginAsync("alice@example.com", "pw");
        first.Arrived();

        server.Answer = r => r.Path == LoginPath && r.Body.Contains("bob", StringComparison.Ordinal)
            ? new ServerReply(401, "{}")
            : null;
        await Assert.ThrowsAsync<AuthError>(() => client.LoginAsync("bob@example.com", "pw"));
        first.Release();

        // The stricter MAY of test 20: a sign-in that was overtaken is refused.
        await Assert.ThrowsAsync<AuthError>(() => alice);
        AssertHoldsNothing(client);
    }

    [Fact]
    public async Task Test20_AChallengeAnsweredAfterALaterSignInStoresNothing()
    {
        using var server = new Server();
        using AxiamClient client = NewClient(server);
        Held first = server.Hold(LoginPath, new ServerReply(202, "{\"challenge_token\":\"mfa\"}"));
        Task<LoginResult> alice = client.LoginAsync("alice@example.com", "pw");
        first.Arrived();

        await client.LoginAsync("bob@example.com", "pw").WaitAsync(Wait);
        first.Release();

        await Assert.ThrowsAsync<AuthError>(() => alice);
        AssertIs("bob", client);
    }

    // ---- 1, 2: a refresh of A and a login of B ----

    [Fact]
    public async Task Row1And2_ALoginIsNotSentWhileARefreshIsOutstanding_AndTheRefreshAnswerComesFirst()
    {
        using var server = new Server();
        using AxiamClient client = await AsAsync(server, "alice");
        Held refresh = server.Hold(RefreshPath);
        Task refreshing = Task.Run(() => client.RefreshAsync());
        refresh.Arrived();

        // Called here, not in Task.Run: the change is registered before the call first yields.
        Task login = client.LoginAsync("bob@example.com", "pw");
        await Task.WhenAny(login, Task.Delay(300));
        Assert.Equal(1, server.Count(LoginPath)); // B's login waits: the refresh can only carry A's cookie
        refresh.Release();

        await login.WaitAsync(Wait);
        await Assert.ThrowsAsync<AuthError>(() => refreshing);
        AssertIs("bob", client);
        Assert.Contains("refresh-alice", Assert.Single(server.Wire.For(RefreshPath)).Headers["cookie"]);
    }

    [Fact]
    public async Task Row2_ARefreshThatIsCreatedButNotSent_IsWaitedForBeforeALoginIsSent()
    {
        var send = new TaskCompletionSource<TokenPair>();
        var guard = new RefreshGuard(_ => send.Task);
        Task<TokenPair> refreshing = guard.RefreshIfNeededAsync();

        Task<IDisposable> change = guard.SupersedeAsync(CancellationToken.None);

        Assert.False(change.IsCompleted); // the login sends nothing until the refresh is done
        send.SetResult(new TokenPair(Sensitive.Of("a"), Sensitive.Of("r"), DateTimeOffset.UtcNow.AddMinutes(5)));
        (await change).Dispose();
        await Assert.ThrowsAsync<AuthError>(() => refreshing);
    }

    // ---- 3: a refresh of A, then logout or close ----

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Row3_ALogoutOrCloseDuringARefreshRestoresNothing(bool close)
    {
        using var server = new Server();
        using AxiamClient client = await AsAsync(server, "alice");
        Held refresh = server.Hold(RefreshPath);
        Task refreshing = Task.Run(() => client.RefreshAsync());
        refresh.Arrived();

        Task ending = Task.CompletedTask;
        if (close)
        {
            client.Dispose();
        }
        else
        {
            ending = client.LogoutAsync(); // registered before it first yields, so before the refresh is released
        }

        refresh.Release();
        await ending.WaitAsync(Wait);
        await Assert.ThrowsAnyAsync<Exception>(() => refreshing);

        AssertHoldsNothing(client);
        Assert.Equal(1, server.Count(RefreshPath));
    }

    // ---- 6: a late logout answer of A after B signed in ----

    [Theory]
    [InlineData("204")]
    [InlineData("204 with Set-Cookie")]
    [InlineData("500")]
    [InlineData("timeout")]
    public async Task Row6_ALateLogoutAnswerDoesNotTouchTheNextSession(string answer)
    {
        using var server = new Server();
        using AxiamClient client = await AsAsync(server, "alice", answer == "timeout" ? RequestLimit : null);
        Held logout = server.Hold(LogoutPath, answer switch
        {
            "204 with Set-Cookie" => new ServerReply(
                204,
                string.Empty,
                "Set-Cookie: axiam_access=; Path=/; Max-Age=0",
                $"Set-Cookie: axiam_refresh=; Path={RefreshPath}; Max-Age=0",
                "Set-Cookie: axiam_csrf=; Path=/; Max-Age=0"),
            "500" => new ServerReply(500, "{}"),
            _ => new ServerReply(204, string.Empty),
        });
        Task loggingOut = Task.Run(() => client.LogoutAsync());
        logout.Arrived();

        await client.LoginAsync("bob@example.com", "pw").WaitAsync(Wait);
        if (answer != "timeout")
        {
            logout.Release();
        }

        Exception? error = await Record.ExceptionAsync(() => loggingOut.WaitAsync(Wait));
        logout.Release();

        Assert.Equal(answer is "500" or "timeout", error is not null);
        AssertIs("bob", client);
        WireRequest sent = Assert.Single(server.Wire.For(LogoutPath));
        Assert.Contains(".alice", sent.Headers["authorization"]);
    }

    // ---- 7: a failed logout with the access cookie already expired ----

    [Theory]
    [InlineData("204")]
    [InlineData("500")]
    [InlineData("timeout")]
    public async Task Row7_ALogoutWithAnExpiredAccessCookieStillClears(string answer)
    {
        using var server = new Server();
        using AxiamClient client = await AsAsync(server, "alice", answer == "timeout" ? RequestLimit : null);
        server.Answer = r => r.Path == LogoutPath && answer == "500" ? new ServerReply(500, "{}") : null;
        ExpireAccessCookie(client);

        await Record.ExceptionAsync(() => client.LogoutAsync());

        AssertHoldsNothing(client);
        int before = server.Wire.Requests.Count;
        await Assert.ThrowsAsync<AuthError>(() => Check(client));
        await Assert.ThrowsAsync<AuthError>(() => client.RefreshAsync());
        Assert.Equal(before, server.Wire.Requests.Count);
    }

    // ---- 17: a logout when the access credential has expired ----

    /// <summary>The logout was sent with the token of the private refresh, and the client kept nothing of it.</summary>
    private static void AssertEndedWithTheRefreshedToken(Server server, AxiamClient client, int logouts)
    {
        WireRequest refresh = Assert.Single(server.Wire.For(RefreshPath));
        Assert.Contains("refresh-alice", refresh.Headers["cookie"]);
        Assert.Contains(TenantId, refresh.Body);
        Assert.Contains(OrgId, refresh.Body);
        WireRequest logout = server.Wire.For(LogoutPath)[logouts - 1];
        Assert.Equal(logouts, server.Count(LogoutPath));
        Assert.EndsWith(".refreshed", logout.Headers["authorization"]);
        Assert.Contains("csrf-refreshed", logout.Headers["cookie"]);
        Assert.Equal("csrf-refreshed", logout.Headers["x-csrf-token"]);
        Assert.Contains("\"refreshed\"", logout.Body);
        AssertHoldsNothing(client);
    }

    [Fact]
    public async Task Row17_AnExpiredAccessCookieIsRefreshedOnceForTheLogout()
    {
        using var server = new Server();
        using AxiamClient client = await AsAsync(server, "alice");
        ExpireAccessCookie(client);

        await client.LogoutAsync();

        AssertEndedWithTheRefreshedToken(server, client, logouts: 1);
        Assert.Equal(new[] { LoginPath, RefreshPath, LogoutPath }, server.Wire.Requests.Select(r => r.Path));
    }

    [Fact]
    public async Task Row17_ALogoutAnswered401IsRefreshedAndSentOnceMore()
    {
        using var server = new Server();
        using AxiamClient client = await AsAsync(server, "alice");
        server.Answer = r => r.Path == LogoutPath && !r.Headers["authorization"].EndsWith(".refreshed", StringComparison.Ordinal)
            ? new ServerReply(401, "{}")
            : null;

        await client.LogoutAsync();

        AssertEndedWithTheRefreshedToken(server, client, logouts: 2);
    }

    [Fact]
    public async Task Row17_ASecond401IsReported()
    {
        using var server = new Server();
        using AxiamClient client = await AsAsync(server, "alice");
        server.Answer = r => r.Path == LogoutPath ? new ServerReply(401, "{}") : null;

        await Assert.ThrowsAsync<AuthError>(() => client.LogoutAsync());

        Assert.Equal((1, 2), (server.Count(RefreshPath), server.Count(LogoutPath)));
        AssertHoldsNothing(client);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Row17_ARefusedRefreshIsAFailure(bool cookieExpired)
    {
        using var server = new Server();
        using AxiamClient client = await AsAsync(server, "alice");
        server.Answer = r => r.Path is LogoutPath or RefreshPath ? new ServerReply(401, "{}") : null;
        if (cookieExpired)
        {
            ExpireAccessCookie(client);
        }

        await Assert.ThrowsAsync<AuthError>(() => client.LogoutAsync());

        Assert.Equal((1, cookieExpired ? 0 : 1), (server.Count(RefreshPath), server.Count(LogoutPath)));
        AssertHoldsNothing(client);
    }

    [Theory]
    [InlineData(200)]
    [InlineData(202)]
    public async Task Row17_OnlyA204IsSuccess(int status)
    {
        using var server = new Server();
        using AxiamClient client = await AsAsync(server, "alice");
        server.Answer = r => r.Path == LogoutPath ? new ServerReply(status, "{}") : null;

        await Assert.ThrowsAsync<NetworkError>(() => client.LogoutAsync());

        AssertHoldsNothing(client);
    }

    [Theory]
    [InlineData(401, 204)]
    [InlineData(401, 401)]
    [InlineData(500, 204)]
    [InlineData(500, 401)]
    public async Task Row17_AFailedRefreshInFlightStillSendsTheLogoutOnce(int refreshStatus, int logoutStatus)
    {
        using var server = new Server();
        using AxiamClient client = await AsAsync(server, "alice");
        Held refresh = server.Hold(RefreshPath, new ServerReply(refreshStatus, "{}"));
        server.Answer = r => r.Path == LogoutPath ? new ServerReply(logoutStatus, logoutStatus == 204 ? string.Empty : "{}") : null;
        Task refreshing = client.RefreshAsync();
        refresh.Arrived();

        Task loggingOut = client.LogoutAsync();
        refresh.Release();

        Exception? error = await Record.ExceptionAsync(() => loggingOut.WaitAsync(Wait));
        await Assert.ThrowsAnyAsync<Exception>(() => refreshing);
        Assert.Equal(logoutStatus == 204, error is null);
        Assert.Equal((1, 1), (server.Count(RefreshPath), server.Count(LogoutPath)));
        AssertHoldsNothing(client);
    }

    [Theory]
    [InlineData(500)]
    [InlineData(403)]
    public async Task Row17_AFailedRefreshIsReported_AndTheClientStaysCleared(int status)
    {
        using var server = new Server();
        using AxiamClient client = await AsAsync(server, "alice");
        server.Answer = r => r.Path == RefreshPath ? new ServerReply(status, "{}") : null;
        ExpireAccessCookie(client);

        Exception? error = await Record.ExceptionAsync(() => client.LogoutAsync());

        Assert.True(status == 500 ? error is NetworkError : error is AuthzError, error?.GetType().Name ?? "no error");
        Assert.Equal((1, 0), (server.Count(RefreshPath), server.Count(LogoutPath)));
        AssertHoldsNothing(client);
    }

    [Fact]
    public async Task Row17_ARefreshInFlightIsWaitedFor_AndItsTokenIsUsed()
    {
        using var server = new Server();
        using AxiamClient client = await AsAsync(server, "alice");
        ExpireAccessCookie(client);
        Held refresh = server.Hold(RefreshPath);
        Task refreshing = client.RefreshAsync();
        refresh.Arrived();

        Task loggingOut = client.LogoutAsync();
        refresh.Release();
        await loggingOut.WaitAsync(Wait);

        await Assert.ThrowsAsync<AuthError>(() => refreshing);
        AssertEndedWithTheRefreshedToken(server, client, logouts: 1); // one refresh: the token is single-use
    }

    [Fact]
    public async Task Row17_TheLogoutsOwnRefreshDoesNotTouchASessionSignedInMeanwhile()
    {
        using var server = new Server();
        using AxiamClient client = await AsAsync(server, "alice");
        ExpireAccessCookie(client);
        Held refresh = server.Hold(RefreshPath);
        Task loggingOut = client.LogoutAsync();
        refresh.Arrived();

        await client.LoginAsync("bob@example.com", "pw").WaitAsync(Wait);
        refresh.Release();
        await loggingOut.WaitAsync(Wait);

        AssertIs("bob", client);
        Assert.EndsWith(".refreshed", Assert.Single(server.Wire.For(LogoutPath)).Headers["authorization"]);
    }

    // ---- 18: the retry policy and the polling loops do not carry on under another session ----

    private static async Task ChangeAsync(AxiamClient client, string change)
    {
        switch (change)
        {
            case "login":
                await client.LoginAsync("bob@example.com", "pw").WaitAsync(Wait);
                break;
            case "logout":
                await client.LogoutAsync().WaitAsync(Wait);
                break;
            default:
                client.Dispose();
                break;
        }
    }

    /// <summary>A client signed in as A that retries; <paramref name="whileWaiting"/> runs as each retry starts
    /// its wait (the &#167;16.5 event), on a flow of its own like any other caller.</summary>
    private static async Task<AxiamClient> RetryingAsync(Server server, Func<AxiamClient, Task>? whileWaiting = null)
    {
        AxiamClient? client = null;
        client = new AxiamClient(server.Wire.BaseUri, TenantId, new AxiamClientOptions
        {
            BaseUrl = server.Wire.BaseUri,
            TenantId = TenantId,
            OrgSlug = "acme-org",
            MaxRetryAttempts = 3,
            OidcClientId = "device-client",
            OidcClientSecret = Guid.NewGuid().ToString("N"),
            TelemetryHook = e =>
            {
                if (e is RetryEvent && whileWaiting is not null)
                {
                    Task change;
                    using (ExecutionContext.SuppressFlow())
                    {
                        change = Task.Run(() => whileWaiting(client!));
                    }

                    change.GetAwaiter().GetResult();
                }
            },
        });
        await client.LoginAsync("alice@example.com", "pw");
        return client;
    }

    public static TheoryData<string, string> Retries => new()
    {
        { "429", "login" }, { "503", "login" }, { "network", "login" }, { "503", "logout" }, { "503", "close" },
    };

    [Theory]
    [MemberData(nameof(Retries))]
    public async Task Row18_AWaitingRetryIsAbandonedWhenTheSessionChanges(string failure, string change)
    {
        using var server = new Server();
        server.Answer = r => r.Path != CheckPath
            ? null
            : failure == "network" ? Server.Drop : new ServerReply(int.Parse(failure), "{}");
        using AxiamClient client = await RetryingAsync(server, c => ChangeAsync(c, change));

        await Assert.ThrowsAsync<AuthError>(() => Check(client).WaitAsync(Wait));

        Assert.Equal(1, server.Count(CheckPath));
    }

    [Fact]
    public async Task Row18_AManagementReadIsNotRetriedUnderAnotherSession()
    {
        using var server = new Server();
        server.Answer = r => r.Path.StartsWith(ResourcesPath, StringComparison.Ordinal) ? new ServerReply(503, "{}") : null;
        using AxiamClient client = await RetryingAsync(server, c => ChangeAsync(c, "login"));

        await Assert.ThrowsAsync<AuthError>(() => client.Management.Resources.ListAsync().WaitAsync(Wait));

        Assert.Single(server.Wire.Requests, r => r.Path.StartsWith(ResourcesPath, StringComparison.Ordinal));
    }

    [Fact]
    public async Task Row18_TheUsersOwnCallbackMayUseTheClient()
    {
        using var server = new Server();
        server.Answer = r => r.Path.Split('?')[0] == "/oauth2/device_authorization" ? DeviceAuthorized : null;
        using AxiamClient client = await RetryingAsync(server);
        client.DevicePollDelay = (_, _) => Task.CompletedTask;

        // Signing in from the callback is the user's own call, not part of the loop; the loop then stops.
        await Assert.ThrowsAsync<AuthError>(() => client.DeviceLoginAsync(new DeviceLoginParams(
            async _ =>
            {
                await client.LoginAsync("bob@example.com", "pw");
                await Check(client);
            },
            Configuration: OAuthAt(server))).WaitAsync(Wait));

        AssertIs("bob", client);
        Assert.Equal(1, server.Count(CheckPath));
        Assert.DoesNotContain(server.Wire.Requests, r => r.Path.StartsWith("/oauth2/token", StringComparison.Ordinal));
    }

    private static readonly ServerReply DeviceAuthorized = new(
        200,
        "{\"device_code\":\"d\",\"user_code\":\"U\",\"verification_uri\":\"https://x.test/d\",\"expires_in\":600,\"interval\":1}");

    private static OidcConfiguration OAuthAt(Server server)
    {
        string root = server.Wire.BaseUri.ToString().TrimEnd('/');
        return new OidcConfiguration(
            Issuer: root,
            AuthorizationEndpoint: $"{root}/oauth2/authorize",
            TokenEndpoint: $"{root}/oauth2/token",
            UserinfoEndpoint: $"{root}/oauth2/userinfo",
            JwksUri: $"{root}/oauth2/jwks",
            RevocationEndpoint: $"{root}/oauth2/revoke",
            IntrospectionEndpoint: $"{root}/oauth2/introspect",
            ResponseTypesSupported: ["code"],
            SubjectTypesSupported: ["public"],
            IdTokenSigningAlgValuesSupported: ["EdDSA"],
            ScopesSupported: ["openid"],
            TokenEndpointAuthMethodsSupported: ["client_secret_post"],
            ClaimsSupported: ["sub"],
            GrantTypesSupported: ["authorization_code"],
            DeviceAuthorizationEndpoint: $"{root}/oauth2/device_authorization",
            BackchannelAuthenticationEndpoint: $"{root}/oauth2/bc-authorize");
    }

    /// <summary>The device grant and CIBA: the change happens during the wait before poll number
    /// <paramref name="duringWait"/>, and no poll goes out after it.</summary>
    [Theory]
    [InlineData("device", "login", 1)]
    [InlineData("device", "logout", 2)]
    [InlineData("device", "close", 2)]
    [InlineData("ciba", "login", 1)]
    [InlineData("ciba", "logout", 2)]
    [InlineData("ciba", "close", 2)]
    public async Task Row18_APollingLoopStopsWhenTheSessionChanges(string grant, string change, int duringWait)
    {
        using var server = new Server();
        server.Answer = r => r.Path.Split('?')[0] switch
        {
            "/oauth2/device_authorization" => DeviceAuthorized,
            "/oauth2/token" => new ServerReply(400, "{\"error\":\"authorization_pending\"}"),
            _ => null,
        };
        using AxiamClient client = await RetryingAsync(server);
        int waits = 0;
        async Task WaitingAsync()
        {
            if (++waits == duringWait)
            {
                await ChangeAsync(client, change);
            }

            Assert.True(waits < duringWait + 2, "the loop went on polling");
        }

        Task loop;
        if (grant == "device")
        {
            client.DevicePollDelay = (_, _) => WaitingAsync();
            loop = client.DeviceLoginAsync(new DeviceLoginParams(_ => Task.CompletedTask, Configuration: OAuthAt(server)));
        }
        else
        {
            loop = client.CibaAwaitAsync(
                new CibaInitiateResponse(Sensitive.Of("r"), 600, 1, DateTimeOffset.UtcNow),
                new CibaAwaitParams(Configuration: OAuthAt(server), Clock: new Clock(WaitingAsync)));
        }

        await Assert.ThrowsAsync<AuthError>(() => loop.WaitAsync(Wait));
        Assert.Equal(duringWait - 1, server.Wire.Requests.Count(r => r.Path.StartsWith("/oauth2/token", StringComparison.Ordinal)));
    }

    private sealed class Clock(Func<Task> sleep) : ICibaClock
    {
        public DateTimeOffset UtcNow => DateTimeOffset.UtcNow;

        public Task SleepAsync(TimeSpan duration, CancellationToken cancellationToken) => sleep();
    }

    // ---- 8: logout or close while B's login is in flight ----

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Row8_ALoginOvertakenByALogoutOrCloseIsNotAdopted(bool close)
    {
        using var server = new Server();
        using AxiamClient client = await AsAsync(server, "alice");
        Held login = server.Hold(LoginPath);
        Task signingIn = Task.Run(() => client.LoginAsync("bob@example.com", "pw"));
        login.Arrived();

        if (close)
        {
            client.Dispose();
        }
        else
        {
            await Record.ExceptionAsync(() => client.LogoutAsync()).WaitAsync(Wait);
        }

        login.Release(Session("bob"));

        Exception error = await Assert.ThrowsAnyAsync<Exception>(() => signingIn.WaitAsync(Wait));
        Assert.True(error is AuthError or NetworkError, error.GetType().Name);
        AssertHoldsNothing(client);
    }

    // ---- 9: a login answer that cannot be read, or asks for more ----

    [Fact]
    public async Task Row9_ALoginWithAnUnreadableBodyIsBobsSessionWhole()
    {
        using var server = new Server();
        using AxiamClient client = await AsAsync(server, "alice");
        server.Answer = r => r.Path == LoginPath ? Session("bob", "this is not json") : null;

        await Record.ExceptionAsync(() => client.LoginAsync("bob@example.com", "pw"));

        AssertIs("bob", client);
    }

    [Theory]
    [InlineData("mfa")]
    [InlineData("stalled")]
    public async Task Row9_ALoginThatDoesNotCompleteLeavesAlicesSessionWhole(string answer)
    {
        using var server = new Server();
        using AxiamClient client = await AsAsync(server, "alice", RequestLimit);
        server.Answer = r => r.Path != LoginPath
            ? null
            : answer == "mfa"
                ? new ServerReply(202, "{\"mfa_required\":true,\"challenge_token\":\"c\"}", SessionHeaders("bob"))
                : new ServerReply(200, "{}", [.. SessionHeaders("bob"), DroppingServer.StallBody]);

        await Record.ExceptionAsync(() => client.LoginAsync("bob@example.com", "pw")).WaitAsync(Wait);

        AssertIs("alice", client);
    }

    [Fact]
    public async Task ASignInWithoutARefreshCookieKeepsNothingOfTheEarlierSession()
    {
        using var server = new Server();
        using AxiamClient client = await AsAsync(server, "alice");
        server.Answer = r => r.Path == LoginPath
            ? new ServerReply(200, "{}", $"Set-Cookie: axiam_access={Jwt("bob")}; Path=/; HttpOnly")
            : null;

        await client.LoginAsync("bob@example.com", "pw");

        Assert.EndsWith(".bob", Assert.Single(Cookies(client)));
        Assert.Null(Csrf(client));
        ExpireAccessCookie(client);
        await Assert.ThrowsAsync<AuthError>(() => client.RefreshAsync()); // it used to come back as Alice
        Assert.Equal(0, server.Count(RefreshPath));
    }

    [Theory]
    [MemberData(nameof(SignIns))]
    public async Task ASignInAnsweredWithoutAnAccessCookieFailsAndChangesNothing(string kind)
    {
        using var server = new Server();
        using AxiamClient client = await AsAsync(server, "alice");
        foreach (string[] cookies in new string[][]
        {
            [],
            ["Set-Cookie: axiam_access=; Path=/; Max-Age=0", $"Set-Cookie: axiam_refresh=refresh-bob; Path={RefreshPath}", "X-CSRF-Token: csrf-bob"],
        })
        {
            server.Answer = r => r.Path.StartsWith("/api/v1/auth/", StringComparison.Ordinal)
                ? new ServerReply(200, r.Path.Contains("webauthn/authenticate", StringComparison.Ordinal) ? PasskeyBody : "{}", cookies)
                : null;

            await Assert.ThrowsAsync<AuthError>(() => SignInAsync(client, kind));

            AssertIs("alice", client);
            Assert.Equal(Guid.Parse(TenantId), client.ResolvedTenantId);
        }

        await Check(client); // and she is still signed in
        Assert.EndsWith(".alice", Assert.Single(server.Wire.For(CheckPath)).Headers["authorization"]);
    }

    /// <summary>The tenant a registration record for one's own password is sealed for belongs to the session.</summary>
    [Theory]
    [InlineData("logout")]
    [InlineData("password")]
    [InlineData("sso-oidc")]
    [InlineData("passkey")]
    [InlineData("passkey-setup")]
    public async Task ThePrincipalTenantEndsWithItsSession(string next)
    {
        using var server = new Server();
        server.Answer = r => r.Path == LoginPath
            ? Session("alice", "{\"user\":{\"tenant_id\":\"" + TenantId + "\",\"principal_tenant_id\":\"" + TenantId + "\"}}")
            : null;
        using AxiamClient client = await AsAsync(server, "alice");
        using AxiamClient view = client.ClearActingTenant();
        server.Answer = r => r.Path.StartsWith("/api/v1/auth/", StringComparison.Ordinal) && r.Path != LogoutPath
            ? Session("bob", r.Path.Contains("webauthn/authenticate", StringComparison.Ordinal) ? PasskeyBody : "{}")
            : null;

        await (next == "logout" ? client.LogoutAsync() : SignInAsync(client, next));

        foreach (AxiamClient handle in new[] { client, view })
        {
            NetworkError error = await Assert.ThrowsAsync<NetworkError>(
                () => handle.OpaqueEnrollmentForSelfAsync("new password".ToCharArray()));
            Assert.Contains("no principal tenant is known", error.Message, StringComparison.Ordinal);
        }

        Assert.Equal(0, server.Count("/api/v1/auth/opaque/register/start"));
    }

    // ---- 10: any other late answer of A ----

    [Theory]
    [InlineData(CheckPath)]
    [InlineData(ResourcesPath)]
    [InlineData("/api/v1/auth/mfa/enroll")]
    [InlineData("/api/v1/users/me/federation-links")]
    public async Task Row10_ALateAnswerOfTheEarlierSessionSetsNoCookieAndNoCsrfToken(string path)
    {
        using var server = new Server();
        using AxiamClient client = await AsAsync(server, "alice");
        Held held = server.Hold(path, Session("alice", path == CheckPath ? "{\"allowed\":true}" : "{}"));
        Task call = Task.Run(async () =>
        {
            Task request = path switch
            {
                CheckPath => Check(client),
                ResourcesPath => client.Management.Resources.ListAsync(),
                "/api/v1/auth/mfa/enroll" => client.MfaEnrollAsync(),
                _ => client.ListMyProviderLinksAsync(),
            };
            await request;
        });
        held.Arrived();

        await client.LoginAsync("bob@example.com", "pw").WaitAsync(Wait);
        held.Release();
        await Record.ExceptionAsync(() => call.WaitAsync(Wait));

        AssertIs("bob", client);
    }

    // ---- 11: the memo (a check in flight across a login: MemoAndDeviceHandleTests) ----

    [Fact]
    public async Task Row11_ARefreshClearsTheDecisionMemo()
    {
        using var server = new Server();
        using var client = new AxiamClient(server.Wire.BaseUri, TenantId, new AxiamClientOptions
        {
            BaseUrl = server.Wire.BaseUri,
            TenantId = TenantId,
            DecisionMemoTtl = TimeSpan.FromSeconds(5),
        });
        await client.LoginAsync("alice@example.com", "pw");
        Guid resource = Guid.NewGuid();
        await client.Authz.CheckAccessDecisionAsync("read", resource);
        server.Answer = r => r.Path.StartsWith(ResourcesPath, StringComparison.Ordinal) && !r.Headers["authorization"].EndsWith(".refreshed", StringComparison.Ordinal)
            ? new ServerReply(401, "{}")
            : null;

        await client.Management.Resources.ListAsync(); // a reactive refresh, not an explicit one
        await client.Authz.CheckAccessDecisionAsync("read", resource);

        Assert.Equal(2, server.Count(CheckPath));
    }

    // ---- 12: an operation of several requests ----

    [Theory]
    [InlineData("login")]
    [InlineData("logout")]
    [InlineData("close")]
    public async Task Row12_AnOperationOfSeveralRequestsStopsWhenTheSessionChanges(string change)
    {
        using var server = new Server();
        using AxiamClient client = await AsAsync(server, "alice");
        const string item =
            "{\"id\":\"44444444-4444-4444-4444-444444444444\",\"tenant_id\":\"" + TenantId + "\",\"name\":\"r\","
            + "\"resource_type\":\"folder\",\"metadata\":{},\"created_at\":\"2026-01-01T00:00:00Z\",\"updated_at\":\"2026-01-01T00:00:00Z\"}";
        var page = new ServerReply(200, "{\"items\":[" + item + "],\"total\":2,\"offset\":0,\"limit\":1}");
        server.Answer = r => r.Path.StartsWith(ResourcesPath, StringComparison.Ordinal) ? page : null;
        Held first = server.Hold(ResourcesPath);
        Task walk = Task.Run(() => client.Management.Resources.ListAllAsync(new Axiam.Sdk.Management.PageRequest(0, 1)));
        first.Arrived();

        switch (change)
        {
            case "login":
                await client.LoginAsync("bob@example.com", "pw").WaitAsync(Wait);
                break;
            case "logout":
                await client.LogoutAsync().WaitAsync(Wait);
                break;
            default:
                client.Dispose();
                break;
        }

        first.Release(page);

        Exception? error = await Record.ExceptionAsync(() => walk.WaitAsync(Wait));
        Assert.NotNull(error);
        if (change != "close")
        {
            Assert.IsType<AuthError>(error);
        }

        Assert.Single(server.Wire.Requests, r => r.Path.StartsWith(ResourcesPath, StringComparison.Ordinal));
    }

    [Fact]
    public async Task Row12_ASessionThatChangesWhileTheCredentialsAreAttachedStopsTheOperation()
    {
        using var server = new Server();
        using AxiamClient client = await AsAsync(server, "alice");
        Field<Axiam.Sdk.Rest.AxiamHttpMessageHandler>(client, "_authHandler").BeforeAttachForTesting = path =>
        {
            if (path != CheckPath)
            {
                return;
            }

            Task login;
            using (ExecutionContext.SuppressFlow())
            {
                login = Task.Run(() => client.LoginAsync("bob@example.com", "pw"));
            }

            login.GetAwaiter().GetResult();
        };

        await Assert.ThrowsAsync<AuthError>(() => Check(client).WaitAsync(Wait));

        Assert.Equal(0, server.Count(CheckPath)); // it would have gone out as B
        AssertIs("bob", client);
    }

    [Fact]
    public async Task Row12_AManifestPlanStopsWhenTheSessionChanges()
    {
        using var server = new Server();
        using AxiamClient client = await AsAsync(server, "alice");
        Held first = server.Hold(ResourcesPath);
        var manifest = new Axiam.Sdk.Management.ManagementManifest { Resources = [new("r", "r", "folder")] };
        Task plan = Task.Run(() => client.Management.Manifest.PlanAsync(manifest));
        first.Arrived();

        await client.LoginAsync("bob@example.com", "pw").WaitAsync(Wait);
        first.Release();

        await Assert.ThrowsAsync<AuthError>(() => plan.WaitAsync(Wait));
        Assert.Equal(1, server.Wire.Requests.Count(r => r.Path.Contains("/api/v1/", StringComparison.Ordinal)
            && !r.Path.StartsWith("/api/v1/auth/", StringComparison.Ordinal)));
    }

    // ---- 13: every kind of sign-in, on a slug-only client, then the access cookie expires ----

    public static TheoryData<string> SignIns => new()
    {
        "password", "mfa", "mfa-setup", "sso-oidc", "sso-oauth2", "sso-handoff", "passkey", "passkey-discoverable", "passkey-setup",
    };

    private const string PasskeyBody =
        "{\"access_token\":\"a\",\"refresh_token\":\"r\",\"session_id\":\"44444444-4444-4444-4444-444444444444\",\"expires_in\":900}";

    private static Task SignInAsync(AxiamClient client, string kind) => kind switch
    {
        "password" => client.LoginAsync("a@example.com", "pw"),
        "mfa" => client.VerifyMfaAsync(Sensitive.Of("c"), "000000"),
        "mfa-setup" => client.MfaSetupConfirmAsync(Sensitive.Of("s"), "000000"),
        "sso-oidc" => client.SsoCompleteAsync(new SsoCompleteParams { State = "s", Code = "c" }),
        "sso-oauth2" => client.SsoCompleteOauth2Async(new SsoCompleteOauth2Params { State = "s", Code = "c" }),
        "sso-handoff" => client.SsoCompleteHandoffAsync(new SsoCompleteHandoffParams { Code = "c" }),
        "passkey" => client.WebauthnAuthenticateFinishAsync(Sensitive.Of("s"), "{}"),
        "passkey-discoverable" => (Task)client.WebauthnDiscoverableFinishAsync(Sensitive.Of("s"), "{}"),
        _ => client.WebauthnSetupRegisterFinishAsync(Sensitive.Of("t"), Sensitive.Of("s"), "key", "{}"),
    };

    [Theory]
    [MemberData(nameof(SignIns))]
    public async Task Row13_AfterAnySignIn_AnExpiredAccessCookieStillRefreshes(string kind)
    {
        using var server = new Server();
        server.Answer = r => r.Path.StartsWith("/api/v1/auth/", StringComparison.Ordinal) && r.Path != RefreshPath
            ? Session("alice", r.Path.Contains("webauthn/authenticate", StringComparison.Ordinal) ? PasskeyBody : "{}")
            : null;
        using AxiamClient client = NewClient(server, tenant: "acme-tenant");

        await SignInAsync(client, kind);
        // The sign-in answer for "sso" may name no user; the session itself is what is under test.
        ExpireAccessCookie(client);
        await client.RefreshAsync();

        WireRequest refresh = Assert.Single(server.Wire.For(RefreshPath));
        Assert.Contains(TenantId, refresh.Body);
        Assert.Contains(OrgId, refresh.Body);
    }

    // ---- 24, 25 (contract 1.77): refresh, sign-in and logout that overlap ----
    // A sign-in waits for the refresh of the session before it, so "A's refresh is answered after B's sign-in"
    // cannot occur. The device-certificate sign-in returns a client of its own. OPAQUE: OpaqueLoginTests.

    private static Func<WireRequest, ServerReply?> SigningInBob => r =>
        r.Path.StartsWith("/api/v1/auth/", StringComparison.Ordinal) && r.Path is not (RefreshPath or LogoutPath)
            ? Session("bob", r.Path.Contains("webauthn/authenticate", StringComparison.Ordinal) ? PasskeyBody : "{}")
            : null;

    [Theory]
    [MemberData(nameof(SignIns))]
    public async Task Row24_ALogoutNamesTheSessionThatIsCurrentWhenItIsCalled(string kind)
    {
        using var server = new Server();
        using AxiamClient client = await AsAsync(server, "alice");
        server.Answer = SigningInBob;
        Held refresh = server.Hold(RefreshPath);
        Task refreshing = Task.Run(() => client.RefreshAsync());
        refresh.Arrived();
        Task signingIn = SignInAsync(client, kind);
        refresh.Release();
        await signingIn.WaitAsync(Wait);
        await client.LogoutAsync().WaitAsync(Wait);

        await Assert.ThrowsAsync<AuthError>(() => refreshing);
        WireRequest logout = Assert.Single(server.Wire.For(LogoutPath));
        Assert.EndsWith(".bob", logout.Headers["authorization"]);
        Assert.Contains($"axiam_access={Jwt("bob")[..20]}", logout.Headers["cookie"]);
        Assert.Equal("csrf-bob", logout.Headers["x-csrf-token"]);
        Assert.Contains("\"bob\"", logout.Body);
        Assert.Equal(1, server.Count(RefreshPath));
        AssertHoldsNothing(client);
    }

    [Theory]
    [MemberData(nameof(SignIns))]
    public async Task Row24_ASignInThatALogoutOvertakesWhileItWaitsSendsNothing(string kind)
    {
        using var server = new Server();
        using AxiamClient client = await AsAsync(server, "alice");
        server.Answer = SigningInBob;
        Held refresh = server.Hold(RefreshPath);
        Task refreshing = Task.Run(() => client.RefreshAsync());
        refresh.Arrived();
        int before = server.Wire.Requests.Count;
        Task signingIn = SignInAsync(client, kind);
        Task leaving = client.LogoutAsync();
        refresh.Release();
        await leaving.WaitAsync(Wait);

        await Assert.ThrowsAsync<AuthError>(() => signingIn.WaitAsync(Wait));
        await Assert.ThrowsAsync<AuthError>(() => refreshing);
        Assert.Equal([LogoutPath], server.Wire.Requests.Skip(before).Select(r => r.Path)); // a sign-in would leave a session behind
        Assert.EndsWith(".refreshed", server.Wire.For(LogoutPath)[0].Headers["authorization"]);
        AssertHoldsNothing(client);
    }

    [Theory]
    [MemberData(nameof(SignIns))]
    public async Task Row25_AClosedClientSendsNoSignIn(string kind)
    {
        using var server = new Server();
        AxiamClient client = await AsAsync(server, "alice");
        int before = server.Wire.Requests.Count;
        client.Dispose();

        await Assert.ThrowsAsync<ClientClosedError>(() => SignInAsync(client, kind));

        Assert.Equal(before, server.Wire.Requests.Count);
        AssertHoldsNothing(client);
    }

    /// <summary>A closed view of an open client sends nothing either, and does not end what the others do.</summary>
    [Theory]
    [MemberData(nameof(SignIns))]
    public async Task Row25_AClosedViewLeavesTheSignInOfTheClientAlone(string kind)
    {
        using var server = new Server();
        using AxiamClient client = NewClient(server);
        AxiamClient view = client.ActingTenant(Guid.NewGuid());
        view.Dispose();
        Held login = server.Hold(LoginPath);
        Task signingIn = client.LoginAsync("bob@example.com", "pw");
        login.Arrived();

        await Assert.ThrowsAsync<ClientClosedError>(() => SignInAsync(view, kind));

        login.Release();
        await signingIn.WaitAsync(Wait);
        AssertIs("bob", client);
    }

    // ---- §5.2 rule 4: a password or a single-use proof is sent once ----

    private static readonly Guid AnyId = Guid.Parse("55555555-5555-5555-5555-555555555555");

    private static readonly Dictionary<string, (string Path, Func<AxiamClient, Task> Call)> Proofs = new()
    {
        ["mfa-confirm"] = ("/api/v1/auth/mfa/confirm", c => c.MfaConfirmAsync("000000")),
        ["mfa-confirm-password"] = ("/api/v1/auth/mfa/confirm", c => c.MfaConfirmAsync("000000", Sensitive.Of("wrong"))),
        ["passkey-register"] = ("/api/v1/auth/webauthn/register/finish", c => c.WebauthnRegisterFinishAsync(Sensitive.Of("s"), "key", "{}")),
        ["link-start"] = ("/api/v1/users/me/federation-links/start", c => c.StartProviderLinkAsync(AnyId, "https://app.test/cb", Sensitive.Of("wrong"))),
        ["link-complete"] = ("/api/v1/users/me/federation-links/complete", c => c.CompleteProviderLinkAsync("s", Sensitive.Of("c"))),
        ["link-remove"] = ($"/api/v1/users/me/federation-links/{AnyId}", c => c.UnlinkProviderAsync(AnyId, Sensitive.Of("wrong"))),
        ["user-update"] = ($"/api/v1/users/{AnyId}", c => c.Management.Users.UpdateAsync(AnyId, new UpdateUserRequest { Email = "a@b.test", CurrentPassword = Sensitive.Of("wrong") })),
        ["user-reset-mfa"] = ($"/api/v1/users/{AnyId}/reset-mfa", c => c.Management.Users.ResetMfaAsync(AnyId, Sensitive.Of("wrong"))),
        ["federation-callback"] = ("/api/v1/federation/oidc/callback", c => c.Management.Federation.OidcCallbackAsync(
            new OidcCallbackRequest { Code = "c", ConfigId = AnyId, Nonce = "n", RedirectUri = "https://app.test/cb", State = "s" })),
        ["verify-email"] = ("/api/v1/auth/verify-email", c => c.VerifyEmailAsync(Sensitive.Of("t"), AnyId)),
        ["reset-context"] = ("/api/v1/auth/reset/context", c => c.PasswordResetContextAsync(Sensitive.Of("t"))),
        ["reset-confirm"] = ("/api/v1/auth/reset/confirm", c => c.ConfirmPasswordResetAsync(new PasswordResetConfirmation { Token = Sensitive.Of("t"), NewPassword = Sensitive.Of("p"), TenantId = AnyId })),
        ["setup-enroll"] = ("/api/v1/auth/mfa/setup/enroll", c => c.MfaSetupEnrollAsync(Sensitive.Of("t"))),
        ["cancel-deletion"] = ("/api/v1/auth/account/delete/cancel", c => c.Management.Privacy.CancelDeleteAsync("t")),
    };

    public static TheoryData<string> ProofNames => new(Proofs.Keys);

    [Theory]
    [MemberData(nameof(ProofNames))]
    public async Task ARequestWithAPasswordOrASingleUseProof_IsSentOnce_AndIts401StartsNoRefresh(string name)
    {
        (string path, Func<AxiamClient, Task> call) = Proofs[name];
        using var server = new Server();
        using AxiamClient client = await AsAsync(server, "alice");
        server.Answer = r => r.Path.Split('?')[0] == path ? new ServerReply(401, "{}") : null;

        await Assert.ThrowsAsync<AuthError>(() => call(client));

        Assert.Equal((1, 0), (server.Wire.Requests.Count(r => r.Path.Split('?')[0] == path), server.Count(RefreshPath)));
        AssertIs("alice", client);
    }

    [Theory]
    [MemberData(nameof(SignIns))]
    public async Task ARefusedSignIn_IsSentOnce_AndStartsNoRefresh(string kind)
    {
        using var server = new Server();
        using AxiamClient client = await AsAsync(server, "alice");
        int before = server.Wire.Requests.Count;
        server.Answer = _ => new ServerReply(401, "{}");

        await Assert.ThrowsAsync<AuthError>(() => SignInAsync(client, kind));

        Assert.Equal(before + 1, server.Wire.Requests.Count);
        Assert.Equal(0, server.Count(RefreshPath));
    }

    /// <summary>The access cookie is known to have expired: the refresh goes first, and the proof is still sent once.</summary>
    [Theory]
    [InlineData("mfa-confirm")]
    [InlineData("link-start")]
    [InlineData("user-reset-mfa")]
    public async Task AProofWaitsForTheRefreshOfAnExpiredAccessCookie(string name)
    {
        (string path, Func<AxiamClient, Task> call) = Proofs[name];
        using var server = new Server();
        using AxiamClient client = await AsAsync(server, "alice");
        server.Answer = r => r.Path == path ? new ServerReply(401, "{}") : null;
        ExpireAccessCookie(client);

        await Assert.ThrowsAsync<AuthError>(() => call(client));

        Assert.Equal(new[] { LoginPath, RefreshPath, path }, server.Wire.Requests.Select(r => r.Path));
        Assert.EndsWith(".refreshed", server.Wire.Requests[^1].Headers["authorization"]);

        ExpireAccessCookie(client);
        server.Answer = r => r.Path == RefreshPath ? new ServerReply(401, "{}") : null;
        await Assert.ThrowsAsync<AuthError>(() => call(client));
        Assert.Equal(1, server.Count(path)); // a refused refresh: the proof is not spent
    }

    private static readonly Dictionary<string, (string Path, string Answer, Func<AxiamClient, Task> Call)> SelfService = new()
    {
        ["mfa-enroll"] = ("/api/v1/auth/mfa/enroll", "{\"secret_base32\":\"A\",\"totp_uri\":\"otpauth://x\"}", c => c.MfaEnrollAsync()),
        ["resend-own"] = ("/api/v1/users/me/resend-verification", "", c => c.ResendOwnVerificationAsync()),
        ["passkey-register-start"] = ("/api/v1/auth/webauthn/register/start", "{\"challenge\":{},\"state_token\":\"s\"}", c => c.WebauthnRegisterStartAsync()),
        ["link-list"] = ("/api/v1/users/me/federation-links", "{\"links\":[],\"providers\":[]}", c => c.ListMyProviderLinksAsync()),
    };

    public static TheoryData<string> SelfServiceNames => new(SelfService.Keys);

    /// <summary>&#167;9 rule 1: these take part in the refresh like any other request.</summary>
    [Theory]
    [MemberData(nameof(SelfServiceNames))]
    public async Task AnAccountOperation_IsRefreshedAndReplayedOnce(string name)
    {
        (string path, string answer, Func<AxiamClient, Task> call) = SelfService[name];
        using var server = new Server();
        using AxiamClient client = await AsAsync(server, "alice");
        server.Answer = r => r.Path != path ? null
            : r.Headers["authorization"].EndsWith(".refreshed", StringComparison.Ordinal) ? new ServerReply(answer.Length == 0 ? 204 : 200, answer) : new ServerReply(401, "{}");

        await call(client);
        Assert.Equal((2, 1), (server.Count(path), server.Count(RefreshPath)));

        server.Answer = r => r.Path == path ? new ServerReply(401, "{}") : null;
        await Assert.ThrowsAsync<AuthError>(() => call(client));
        Assert.Equal((4, 2), (server.Count(path), server.Count(RefreshPath)));
    }

    // ---- 18: a grant that succeeds while the session changes ----

    [Theory]
    [InlineData("device", "login")]
    [InlineData("device", "logout")]
    [InlineData("ciba", "login")]
    [InlineData("ciba", "logout")]
    [InlineData("device", null)]
    [InlineData("ciba", null)]
    public async Task Row18_AGrantAnsweredAfterASessionChangeIsDropped(string grant, string? change)
    {
        using var server = new Server();
        server.Answer = r => r.Path.Split('?')[0] == "/oauth2/device_authorization" ? DeviceAuthorized : null;
        using AxiamClient client = await RetryingAsync(server);
        Held poll = server.Hold("/oauth2/token", new ServerReply(200, "{\"access_token\":\"t\",\"token_type\":\"Bearer\",\"expires_in\":900}"));
        client.DevicePollDelay = (_, _) => Task.CompletedTask;

        Task<OidcTokenSet> loop = grant == "device"
            ? client.DeviceLoginAsync(new DeviceLoginParams(_ => Task.CompletedTask, Configuration: OAuthAt(server)))
            : client.CibaAwaitAsync(
                new CibaInitiateResponse(Sensitive.Of("r"), 600, 1, DateTimeOffset.UtcNow),
                new CibaAwaitParams(Configuration: OAuthAt(server), Clock: new Clock(() => Task.CompletedTask)));
        poll.Arrived();
        if (change is not null)
        {
            await ChangeAsync(client, change);
        }

        poll.Release();

        if (change is null)
        {
            Assert.Equal("t", (await loop.WaitAsync(Wait)).AccessToken.Reveal());
        }
        else
        {
            await Assert.ThrowsAsync<AuthError>(() => loop.WaitAsync(Wait));
        }
    }

    // ---- 14: headers, then a body that never comes ----

    [Theory]
    [InlineData(LoginPath)]
    [InlineData(RefreshPath)]
    [InlineData(LogoutPath)]
    public async Task Row14_AStalledBodyIsBoundedByTheTimeout(string path)
    {
        using var server = new Server();
        using AxiamClient client = await AsAsync(server, "alice", RequestLimit);
        server.Answer = r => r.Path == path
            ? new ServerReply(200, "{}", [.. SessionHeaders("bob"), DroppingServer.StallBody])
            : null;

        Task call = path switch
        {
            LoginPath => client.LoginAsync("bob@example.com", "pw"),
            RefreshPath => client.RefreshAsync(),
            _ => client.LogoutAsync(),
        };
        await Assert.ThrowsAsync<NetworkError>(() => call.WaitAsync(Wait));

        server.Answer = null;
        if (path == LogoutPath)
        {
            AssertHoldsNothing(client);
        }
        else
        {
            await client.LoginAsync("bob@example.com", "pw").WaitAsync(Wait); // nothing is left held
            AssertIs("bob", client);
        }
    }

    // ---- 15: cancelled callers (a cancelled refresh waiter: RefreshGuardSingleFlightTests) ----

    [Theory]
    [InlineData(LoginPath)]
    [InlineData(LogoutPath)]
    public async Task Row15_ACancelledSignInOrLogoutLeavesOneSessionOrNone(string path)
    {
        using var server = new Server();
        using AxiamClient client = await AsAsync(server, "alice");
        Held held = server.Hold(path, path == LoginPath ? Session("bob") : null);
        using var cancel = new CancellationTokenSource();
        Task call = path == LoginPath
            ? client.LoginAsync("bob@example.com", "pw", cancel.Token)
            : client.LogoutAsync(cancel.Token);
        held.Arrived();

        await cancel.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => call.WaitAsync(Wait));
        held.Release();

        if (path == LoginPath)
        {
            AssertIs("alice", client);
        }
        else
        {
            AssertHoldsNothing(client);
        }
    }

    // ---- 16: after a refused refresh ----

    [Fact]
    public async Task Row16_ARefusedRefreshIsNeitherRepeatedInALoopNorReused()
    {
        using var server = new Server();
        using AxiamClient client = await AsAsync(server, "alice");
        server.Answer = r => r.Path is CheckPath or RefreshPath ? new ServerReply(401, "{}") : null;

        await Assert.ThrowsAsync<AuthError>(() => Check(client));
        Assert.Equal((1, 1), (server.Count(CheckPath), server.Count(RefreshPath)));
        await Assert.ThrowsAsync<AuthError>(() => Check(client));
        Assert.Equal((2, 2), (server.Count(CheckPath), server.Count(RefreshPath)));
    }
}
