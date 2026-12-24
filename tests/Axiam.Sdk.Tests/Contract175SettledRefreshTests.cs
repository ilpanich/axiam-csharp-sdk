using System.Net;
using System.Text;
using Axiam.Sdk.Core;
using Axiam.Sdk.Options;
using Axiam.Sdk.Tests.Fixtures;
using Xunit;

namespace Axiam.Sdk.Tests;

/// <summary>
/// CONTRACT.md &#167;9 rule 6(d): a settled refresh is not handed out again as if it were current. It is used only
/// for a request refused with an EARLIER token, and an explicit <c>RefreshAsync</c> always goes to the wire.
/// </summary>
[Trait("Category", "Fast")]
public class Contract175SettledRefreshTests
{
    private const string Tenant = "11111111-1111-1111-1111-111111111111";

    // A server with one current access token: it refuses every other one.
    private sealed class Server : IDisposable
    {
        private int _issued = 1;

        public Server()
        {
            Wire = new DroppingServer
            {
                Responder = request => request.Path switch
                {
                    "/api/v1/auth/login" => Issue(),
                    "/api/v1/auth/refresh" => Issue(Interlocked.Increment(ref _issued)),
                    _ => request.Headers.TryGetValue("authorization", out string? bearer) && bearer == $"Bearer {Current}"
                        ? new ServerReply(200, "{\"allowed\":true}")
                        : new ServerReply(401, "{}"),
                },
            };
        }

        public DroppingServer Wire { get; }

        public string Current { get; private set; } = string.Empty;

        public int Refreshes => Wire.For("/api/v1/auth/refresh").Count;

        public void Revoke() => Current = "revoked";

        private ServerReply Issue(int number = 1)
        {
            Current = Contract175ClearCredentialsTests.Jwt($"t{number}");
            return new ServerReply(200, "{}", $"Set-Cookie: axiam_access={Current}; Path=/");
        }

        public async Task<AxiamClient> SignedInAsync()
        {
            var client = new AxiamClient(Wire.BaseUri, Tenant, new AxiamClientOptions { BaseUrl = Wire.BaseUri, TenantId = Tenant });
            await client.LoginAsync("alice@example.com", "pw");
            return client;
        }

        public void Dispose() => Wire.Dispose();
    }

    private static Task<AccessDecision> Check(AxiamClient client) =>
        client.Authz.CheckAccessDecisionAsync("read", Guid.NewGuid());

    [Fact]
    public async Task AnExplicitRefresh_AlwaysGoesToTheWire()
    {
        using var server = new Server();
        using AxiamClient client = await server.SignedInAsync();

        await client.RefreshAsync();
        await client.RefreshAsync();

        Assert.Equal(2, server.Refreshes);
    }

    [Fact]
    public async Task ARefusalOfTheRefreshedToken_GetsASecondWireCall()
    {
        using var server = new Server();
        using AxiamClient client = await server.SignedInAsync();
        server.Revoke();
        Assert.True((await Check(client)).Allowed);
        server.Revoke(); // the token that refresh issued is invalidated early

        Assert.True((await Check(client)).Allowed);

        Assert.Equal(2, server.Refreshes);
    }

    [Fact]
    public async Task ALateRefusalOfTheEarlierToken_UsesTheSettledRefresh()
    {
        using var server = new Server();
        using AxiamClient client = await server.SignedInAsync();
        string earlier = client.CurrentAccessToken!;
        await client.RefreshAsync();

        var pair = await client.RefreshGuard.RefreshForRequestAsync(client.RefreshGuard.Generation, earlier, default);

        Assert.Equal(server.Current, pair.AccessToken.Reveal());
        Assert.Equal(1, server.Refreshes);
    }
}
