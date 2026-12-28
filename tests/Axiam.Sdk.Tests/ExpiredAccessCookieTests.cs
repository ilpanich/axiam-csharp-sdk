using System.Text;
using System.Text.Json;
using Axiam.Sdk.Core;
using Axiam.Sdk.Grpc;
using Axiam.Sdk.Options;
using Axiam.Sdk.Tests.Fixtures;
using Xunit;

namespace Axiam.Sdk.Tests;

/// <summary>
/// The server gives the access cookie a <c>Max-Age</c> equal to the token's lifetime, so a client idle past it
/// holds only the refresh cookie. It must still be able to refresh.
/// </summary>
[Trait("Category", "Fast")]
public class ExpiredAccessCookieTests
{
    private const string Tenant = "11111111-1111-1111-1111-111111111111";
    private const string Org = "22222222-2222-2222-2222-222222222222";
    private const string RefreshPath = "/api/v1/auth/refresh";

    private static string Jwt()
    {
        static string B64(byte[] bytes) => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(new
        {
            jti = "s1",
            sub = "33333333-3333-3333-3333-333333333333",
            tenant_id = Tenant,
            org_id = Org,
            exp = DateTimeOffset.UtcNow.AddMinutes(15).ToUnixTimeSeconds(),
        });
        return $"{B64(Encoding.UTF8.GetBytes("{\"alg\":\"EdDSA\"}"))}.{B64(payload)}.sig";
    }

    private static ServerReply Cookies(int maxAge) => new(
        200,
        "{}",
        $"Set-Cookie: axiam_access={Jwt()}; Path=/; Max-Age={maxAge}",
        $"Set-Cookie: axiam_refresh=refresh-1; Path={RefreshPath}; Max-Age=600");

    private static DroppingServer Server() => new()
    {
        Responder = request => request.Path switch
        {
            "/api/v1/auth/login" => Cookies(1),
            RefreshPath => Cookies(600),
            "/api/v1/authz/check" => request.Headers.ContainsKey("authorization")
                ? new ServerReply(200, "{\"allowed\":true}")
                : new ServerReply(401, "{}"),
            "/api/v1/auth/logout" => new ServerReply(204, string.Empty),
            _ => null,
        },
    };

    private static async Task<AxiamClient> IdleAsync(DroppingServer server)
    {
        var client = new AxiamClient(server.BaseUri, Tenant, new AxiamClientOptions { BaseUrl = server.BaseUri, TenantId = Tenant });
        await client.LoginAsync("alice@example.com", "pw");
        await Task.Delay(TimeSpan.FromSeconds(2)); // the Max-Age is one second
        Assert.Null(client.CurrentAccessToken);
        return client;
    }

    [Fact]
    public async Task ACallAfterTheAccessCookieExpired_RefreshesAndIsReplayed()
    {
        using DroppingServer server = Server();
        using AxiamClient client = await IdleAsync(server);
        Assert.Equal(Guid.Parse(Tenant), client.ResolvedTenantId);
        Assert.Equal(Guid.Parse(Org), client.ResolvedOrgId);

        Assert.True((await client.Authz.CheckAccessDecisionAsync("read", Guid.NewGuid())).Allowed);

        WireRequest refresh = Assert.Single(server.For(RefreshPath));
        Assert.Contains(Tenant, refresh.Body);
        Assert.Contains(Org, refresh.Body);
    }

    [Fact]
    public async Task AnExplicitRefresh_WorksAfterTheAccessCookieExpired()
    {
        using DroppingServer server = Server();
        using AxiamClient client = await IdleAsync(server);

        await client.RefreshAsync();

        Assert.NotNull(client.CurrentAccessToken);
    }

    [Fact]
    public async Task AGrpcClient_RefreshesBeforeACallThatNeedsTheToken()
    {
        using DroppingServer server = Server();
        using AxiamClient client = await IdleAsync(server);
        using var grpc = new AxiamGrpcAuthzClient(client, server.BaseUri);

        // The loopback server speaks no gRPC: only what happens before the call is under test.
        await Assert.ThrowsAnyAsync<Exception>(() => grpc.GetUserInfoAsync());

        Assert.Single(server.For(RefreshPath));
        Assert.NotNull(client.CurrentAccessToken);
    }

    [Fact]
    public async Task ALogoutForgetsTheTenantAndOrganization()
    {
        using DroppingServer server = Server();
        using var client = new AxiamClient(server.BaseUri, Tenant, new AxiamClientOptions { BaseUrl = server.BaseUri, TenantId = Tenant });
        await client.LoginAsync("alice@example.com", "pw");
        await client.LogoutAsync();

        Assert.Null(client.ResolvedTenantId);
        Assert.Null(client.ResolvedOrgId);
        await Assert.ThrowsAsync<AuthError>(() => client.RefreshAsync());
        Assert.Empty(server.For(RefreshPath));
    }
}
