using System.Net;
using System.Reflection;
using System.Text;
using System.Text.Json;
using Axiam.Sdk;
using Axiam.Sdk.Options;
using Axiam.Sdk.Core;
using Axiam.Sdk.Tests.Fixtures;
using Xunit;

namespace Axiam.Sdk.Tests;

/// <summary>
/// CONTRACT.md &#167;9 rule 8 (contract 1.75): a refresh overtaken by a login, a logout or a close brings
/// nothing back, and the callers waiting on it fail and are not replayed.
/// </summary>
[Trait("Category", "Fast")]
public class Contract175LateRefreshTests
{
    private static readonly Uri BaseUrl = new("https://axiam.test");
    private const string Tenant = "11111111-1111-1111-1111-111111111111";

    [Fact]
    public async Task ARefreshInFlightThenLogin_KeepsOnlyTheNewSession()
    {
        var server = new Server();
        using AxiamClient client = server.Client();
        Task<AccessDecision> waiter = client.Authz.CheckAccessDecisionAsync("read", Guid.NewGuid());
        await server.RefreshArrived.Task;

        Task login = client.LoginAsync("alice@example.com", "pw");
        server.Release.TrySetResult();
        await login;

        await Assert.ThrowsAsync<AuthError>(() => waiter);
        Assert.Equal(server.LoginToken, server.Cookie("axiam_access"));
        Assert.Equal(1, server.Checks);
    }

    [Fact]
    public async Task ARefreshInFlightThenLogout_LeavesNoSession()
    {
        var server = new Server();
        using AxiamClient client = server.Client();
        Task waiter = client.RefreshAsync();
        await server.RefreshArrived.Task;

        Task logout = client.LogoutAsync();
        server.Release.TrySetResult();
        await logout;

        await Assert.ThrowsAsync<AuthError>(() => waiter);
        Assert.Null(server.Cookie("axiam_access"));
        Assert.Null(server.Cookie("axiam_refresh"));
        await Assert.ThrowsAsync<AuthError>(() => client.RefreshAsync());
        Assert.Equal(1, server.Refreshes);
    }

    [Fact]
    public async Task ARefreshInFlightThenClose_FailsItsCallersWithAuthError()
    {
        var server = new Server();
        AxiamClient client = server.Client();
        Task waiter = client.RefreshAsync();
        await server.RefreshArrived.Task;

        client.Dispose();

        await Assert.ThrowsAsync<AuthError>(() => waiter);
    }

    private sealed class Server : HttpMessageHandler
    {
        public TaskCompletionSource RefreshArrived { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource Release { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public string LoginToken { get; } = Jwt("new");
        public int Refreshes;
        public int Checks;
        private CookieContainer _jar = null!;

        public AxiamClient Client()
        {
            var options = new AxiamClientOptions { BaseUrl = BaseUrl, TenantId = Tenant, OrgId = Guid.NewGuid() };
            AxiamClient client = AxiamClient.CreateForTesting(BaseUrl, Tenant, options, this);
            _jar = (CookieContainer)typeof(AxiamClient)
                .GetField("_cookieContainer", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(client)!;
            Set("axiam_access", Jwt("old"));
            return client;
        }

        public string? Cookie(string name) => _jar.GetCookies(BaseUrl)[name]?.Value;

        private void Set(string name, string value) => _jar.Add(BaseUrl, new Cookie(name, value));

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

        // Writes the jar when it answers, as HttpClientHandler does with Set-Cookie.
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var ok = new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("{}", Encoding.UTF8, "application/json") };
            switch (request.RequestUri!.AbsolutePath)
            {
                case "/api/v1/auth/refresh":
                    Interlocked.Increment(ref Refreshes);
                    RefreshArrived.TrySetResult();
                    await Release.Task.WaitAsync(cancellationToken);
                    Set("axiam_access", Jwt("old-refreshed"));
                    Set("axiam_refresh", "old-refresh");
                    return ok;
                case "/api/v1/auth/login":
                    return ok.WithSession(LoginToken);
                case "/api/v1/authz/check":
                    Interlocked.Increment(ref Checks);
                    return new HttpResponseMessage(HttpStatusCode.Unauthorized);
                case "/api/v1/auth/logout":
                    // The server expires its cookies.
                    foreach (Cookie cookie in _jar.GetAllCookies())
                    {
                        cookie.Expired = true;
                    }

                    return new HttpResponseMessage(HttpStatusCode.NoContent);
                default:
                    return ok;
            }
        }
    }
}
