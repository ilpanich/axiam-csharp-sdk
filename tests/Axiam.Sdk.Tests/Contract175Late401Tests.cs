using System.Net;
using System.Reflection;
using System.Text;
using System.Text.Json;
using Axiam.Sdk.Auth;
using Axiam.Sdk.Core;
using Axiam.Sdk.Grpc;
using Axiam.Sdk.Options;
using Axiam.Sdk.Tests.Fixtures;
using Axiam.V1;
using Grpc.Core;
using Grpc.Core.Interceptors;
using Xunit;

namespace Axiam.Sdk.Tests;

/// <summary>
/// CONTRACT.md &#167;9 rule 8 (contract 1.75): a request belongs to the session it was sent under. Its
/// 401 handled after a login, a logout or a close is neither refreshed nor replayed.
/// </summary>
[Trait("Category", "Fast")]
public class Contract175Late401Tests
{
    private static readonly Uri BaseUrl = new("https://axiam.test");
    private const string Tenant = "11111111-1111-1111-1111-111111111111";

    [Fact]
    public async Task APostSentAsA_Answered401AfterALoginAsB_IsNotRefreshedOrReplayed()
    {
        var server = new Server { HoldFirstPost = true };
        using AxiamClient client = server.Client();
        Task<AccessDecision> post = client.Authz.CheckAccessDecisionAsync("read", Guid.NewGuid());
        await server.PostArrived.Task;

        await client.LoginAsync("bob@example.com", "pw");
        server.Release.TrySetResult();

        await Assert.ThrowsAsync<AuthError>(() => post);
        Assert.Equal(1, server.Posts);
        Assert.Equal(0, server.Refreshes);
        Assert.Equal(server.LoginToken, server.Cookie("axiam_access"));
    }

    [Fact]
    public async Task APostSentBeforeALogout_Answered401AfterIt_IsNotRefreshedOrReplayed()
    {
        var server = new Server { HoldFirstPost = true };
        using AxiamClient client = server.Client();
        Task<AccessDecision> post = client.Authz.CheckAccessDecisionAsync("read", Guid.NewGuid());
        await server.PostArrived.Task;

        await client.LogoutAsync();
        server.Release.TrySetResult();

        await Assert.ThrowsAsync<AuthError>(() => post);
        Assert.Equal(1, server.Posts);
        Assert.Equal(0, server.Refreshes);
    }

    [Fact]
    public async Task ALoginThatCompletesBetweenTheRefreshAndTheReplay_StopsTheReplay()
    {
        var server = new Server();
        using AxiamClient client = server.Client();
        client.RefreshGuard.AfterRefreshForTesting = () => client.LoginAsync("bob@example.com", "pw");

        await Assert.ThrowsAsync<AuthError>(() => client.Authz.CheckAccessDecisionAsync("read", Guid.NewGuid()));

        Assert.Equal(1, server.Posts);
        Assert.Equal(1, server.Refreshes);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AGrpcCall_AnsweredUnauthenticatedAfterALogin_IsNotRefreshedOrReplayed(bool afterTheRefresh)
    {
        int calls = 0;
        int refreshes = 0;
        using var guard = new RefreshGuard(_ =>
        {
            refreshes++;
            return Task.FromResult(new TokenPair(Sensitive.Of("new"), Sensitive.Of("r"), DateTimeOffset.UtcNow.AddMinutes(15)));
        });
        var held = new TaskCompletionSource<CheckAccessResponse>(TaskCreationOptions.RunContinuationsAsynchronously);
        var interceptor = new AuthInterceptor(() => "token-a", "tenant-1", guard);

        var context = new ClientInterceptorContext<CheckAccessRequest, CheckAccessResponse>(
            new Method<CheckAccessRequest, CheckAccessResponse>(
                MethodType.Unary, "axiam.v1.AuthorizationService", "CheckAccess",
                Marshallers.Create(_ => Array.Empty<byte>(), _ => new CheckAccessRequest()),
                Marshallers.Create(_ => Array.Empty<byte>(), _ => new CheckAccessResponse())),
            null,
            default);
        async Task Login() => (await guard.SupersedeAsync(default)).Dispose();
        if (afterTheRefresh)
        {
            guard.AfterRefreshForTesting = Login;
            held.SetException(new RpcException(new Status(StatusCode.Unauthenticated, "expired")));
        }

        AsyncUnaryCall<CheckAccessResponse> call = interceptor.AsyncUnaryCall(new CheckAccessRequest(), context, (_, _) =>
        {
            Task<CheckAccessResponse> response = ++calls == 1 ? held.Task : Task.FromResult(new CheckAccessResponse { Allowed = true });
            return new AsyncUnaryCall<CheckAccessResponse>(
                response, Task.FromResult(new Metadata()), () => Status.DefaultSuccess, () => new Metadata(), () => { });
        });

        if (!afterTheRefresh)
        {
            await Login();
            held.SetException(new RpcException(new Status(StatusCode.Unauthenticated, "expired")));
        }

        Exception error = await Assert.ThrowsAnyAsync<Exception>(() => call.ResponseAsync);
        Assert.True(error is RpcException { StatusCode: StatusCode.Unauthenticated } or AuthError, error.ToString());
        Assert.Equal(1, calls);
        Assert.Equal(afterTheRefresh ? 1 : 0, refreshes);
    }

    private static readonly Method<CheckAccessRequest, CheckAccessResponse> CheckMethod = new(
        MethodType.Unary, "axiam.v1.AuthorizationService", "CheckAccess",
        Marshallers.Create(_ => Array.Empty<byte>(), _ => new CheckAccessRequest()),
        Marshallers.Create(_ => Array.Empty<byte>(), _ => new CheckAccessResponse()));

    private static AsyncUnaryCall<CheckAccessResponse> Call(
        AuthInterceptor interceptor, Func<string?, Task<CheckAccessResponse>> server) =>
        interceptor.AsyncUnaryCall(
            new CheckAccessRequest(),
            new ClientInterceptorContext<CheckAccessRequest, CheckAccessResponse>(CheckMethod, null, default),
            (_, context) => new AsyncUnaryCall<CheckAccessResponse>(
                server(context.Options.Headers?.GetValue("authorization")),
                Task.FromResult(new Metadata()), () => Status.DefaultSuccess, () => new Metadata(), () => { }));

    /// <summary>Rule 6(d): two requests go out with one token; the first <c>401</c> refreshes, and the second,
    /// arriving when that is over, is replayed with the new token instead of rotating the refresh token again.</summary>
    [Fact]
    public async Task ALate401OfTheSameSession_IsReplayedOnceWithoutASecondRefresh()
    {
        var server = new Server { HoldFirstPost = true, RefuseFirstToken = true };
        using AxiamClient client = server.Client();
        Task<AccessDecision> late = client.Authz.CheckAccessDecisionAsync("read", Guid.NewGuid());
        await server.PostArrived.Task;

        Assert.True((await client.Authz.CheckAccessDecisionAsync("read", Guid.NewGuid())).Allowed);
        Assert.Equal((3, 1), (server.Posts, server.Refreshes));
        server.Release.TrySetResult();

        Assert.True((await late).Allowed);
        Assert.Equal((4, 1), (server.Posts, server.Refreshes));
    }

    [Fact]
    public async Task ALateGrpcRefusalOfTheSameSession_IsReplayedOnceWithoutASecondRefresh()
    {
        string token = "token-1";
        int refreshes = 0;
        using var guard = new RefreshGuard(_ =>
        {
            token = $"token-{++refreshes + 1}";
            return Task.FromResult(new TokenPair(Sensitive.Of(token), Sensitive.Of("r"), DateTimeOffset.UtcNow.AddMinutes(15)));
        });
        var interceptor = new AuthInterceptor(() => token, "tenant-1", guard);
        var held = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var sent = new List<string?>();
        async Task<CheckAccessResponse> Answer(string? bearer)
        {
            sent.Add(bearer);
            if (sent.Count == 1)
            {
                await held.Task;
            }

            return bearer == "Bearer token-1"
                ? throw new RpcException(new Status(StatusCode.Unauthenticated, "expired"))
                : new CheckAccessResponse { Allowed = true };
        }

        using AsyncUnaryCall<CheckAccessResponse> late = Call(interceptor, Answer);
        using AsyncUnaryCall<CheckAccessResponse> first = Call(interceptor, Answer);
        Assert.True((await first.ResponseAsync).Allowed);
        held.SetResult();

        Assert.True((await late.ResponseAsync).Allowed);
        Assert.Equal(1, refreshes);
        Assert.Equal(new[] { "Bearer token-1", "Bearer token-1", "Bearer token-2", "Bearer token-2" }, sent);
    }

    /// <summary>The server refuses a gRPC call without a bearer token, whatever client certificate comes with it.</summary>
    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public async Task AGrpcCallWithoutAnAccessToken_FailsLocallyAndIsNotSent(string? token)
    {
        int refreshes = 0;
        using var guard = new RefreshGuard(_ =>
        {
            refreshes++;
            return Task.FromException<TokenPair>(new AuthError("refused"));
        });
        int sent = 0;

        await Assert.ThrowsAsync<AuthError>(async () =>
        {
            using AsyncUnaryCall<CheckAccessResponse> call = Call(new AuthInterceptor(() => token, "tenant-1", guard), _ =>
            {
                sent++;
                return Task.FromException<CheckAccessResponse>(new RpcException(new Status(StatusCode.Unauthenticated, "missing bearer token")));
            });
            await call.ResponseAsync;
        });

        Assert.Equal((0, 0), (sent, refreshes));
    }

    private sealed class Server : HttpMessageHandler
    {
        public bool HoldFirstPost;
        public bool RefuseFirstToken;
        public TaskCompletionSource PostArrived { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource Release { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public string LoginToken { get; } = Jwt("bob");
        public int Posts;
        public int Refreshes;
        private readonly string _firstToken = Jwt("alice");
        private CookieContainer _jar = null!;

        public AxiamClient Client()
        {
            var options = new AxiamClientOptions { BaseUrl = BaseUrl, TenantId = Tenant, OrgId = Guid.NewGuid() };
            AxiamClient client = AxiamClient.CreateForTesting(BaseUrl, Tenant, options, this);
            _jar = (CookieContainer)typeof(AxiamClient)
                .GetField("_cookieContainer", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(client)!;
            _jar.Add(BaseUrl, new Cookie("axiam_access", _firstToken));
            return client;
        }

        public string? Cookie(string name) => _jar.GetCookies(BaseUrl)[name]?.Value;

        private static string Jwt(string jti)
        {
            static string B64(byte[] bytes) => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
            byte[] payload = JsonSerializer.SerializeToUtf8Bytes(new
            {
                jti,
                tenant_id = Tenant,
                exp = DateTimeOffset.UtcNow.AddMinutes(15).ToUnixTimeSeconds(),
            });
            return $"{B64(Encoding.UTF8.GetBytes("{}"))}.{B64(payload)}.unsigned";
        }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var ok = new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("{\"allowed\":true}", Encoding.UTF8, "application/json") };
            switch (request.RequestUri!.AbsolutePath)
            {
                case "/api/v1/authz/check":
                    bool refused = RefuseFirstToken && request.Headers.Authorization?.Parameter == _firstToken;
                    if (Interlocked.Increment(ref Posts) == 1)
                    {
                        refused = true;
                        if (HoldFirstPost)
                        {
                            PostArrived.TrySetResult();
                            await Release.Task.WaitAsync(cancellationToken);
                        }
                    }

                    return refused ? new HttpResponseMessage(HttpStatusCode.Unauthorized) : ok;
                case "/api/v1/auth/refresh":
                    Interlocked.Increment(ref Refreshes);
                    _jar.Add(BaseUrl, new Cookie("axiam_access", Jwt("alice-refreshed")));
                    return ok;
                case "/api/v1/auth/login":
                    return ok.WithSession(LoginToken);
                case "/api/v1/auth/logout":
                    // The only answer that is a successful logout (contract 1.75).
                    return new HttpResponseMessage(HttpStatusCode.NoContent);
                default:
                    return ok;
            }
        }
    }
}
