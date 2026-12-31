using System.Reflection;
using System.Security.Cryptography;
using Axiam.Sdk.Auth;
using Axiam.Sdk.Core;
using Axiam.Sdk.Options;
using Axiam.Sdk.Tests.Fixtures;
using Xunit;

namespace Axiam.Sdk.Tests;

/// <summary>CONTRACT.md &#167;12.1 rule 3, "Reads" (contract 1.76): the SDK follows no redirect.</summary>
public class ReadRedirectTests
{
    private const string Tenant = "7c1e0a52-52a4-4b2c-9d50-0d0a8f3c1b11";

    public static TheoryData<string, bool> Cases()
    {
        var data = new TheoryData<string, bool>();
        foreach (string read in new[] { "management", "discovery", "jwks", "sessionless" })
        {
            data.Add(read, false);
            data.Add(read, true);
        }

        return data;
    }

    private static AxiamClient Client(DroppingServer server) => new AxiamClient(
        server.BaseUri,
        Tenant,
        new AxiamClientOptions
        {
            BaseUrl = server.BaseUri, TenantId = Tenant, OrgId = Guid.NewGuid(), MaxRetryAttempts = 1,
        }).SignedIn();

    private static object Field(object owner, string name) =>
        owner.GetType().GetField(name, BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(owner)!;

    [Theory]
    [MemberData(nameof(Cases))]
    public async Task ARedirectedReadReachesNothingElse(string read, bool otherHost)
    {
        using var target = new DroppingServer();
        using var server = new DroppingServer();
        string marker = Guid.NewGuid().ToString("N");
        string location = $"http://{(otherHost ? "localhost" : "127.0.0.1")}:{target.BaseUri.Port}/{marker}";
        server.Responder = _ => new ServerReply(302, "", $"Location: {location}");
        using AxiamClient client = Client(server);

        Exception? error = await Record.ExceptionAsync(async () =>
        {
            switch (read)
            {
                case "management":
                    await client.Management.Roles.GetAsync(Guid.NewGuid());
                    break;
                case "discovery":
                    await client.OidcDiscoverAsync();
                    break;
                case "jwks":
                    var verifier = (JwksVerifier)Field(client, "_jwksVerifier");
                    await (Task)typeof(JwksVerifier)
                        .GetMethod("EnsureFreshAsync", BindingFlags.NonPublic | BindingFlags.Instance)!
                        .Invoke(verifier, ["k", CancellationToken.None])!;
                    break;
                default:
                    var http = (HttpClient)typeof(AxiamClient)
                        .GetProperty("SessionlessHttpClient", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(client)!;
                    using (HttpResponseMessage response = await http.GetAsync(new Uri(server.BaseUri, "/oauth2/jwks")))
                    {
                        Assert.Equal(302, (int)response.StatusCode);
                    }

                    break;
            }
        });

        Assert.NotEmpty(server.Requests);
        Assert.Empty(target.Requests);
        if (read is "management" or "discovery")
        {
            Assert.IsType<NetworkError>(error);
        }

        Assert.DoesNotContain(marker, error?.ToString() ?? string.Empty, StringComparison.Ordinal);
    }

    /// <summary>No session token goes to a discovery request.</summary>
    [Fact]
    public async Task DiscoveryCarriesNoBearer()
    {
        using var server = new DroppingServer();
        server.Responder = _ => new ServerReply(200, OidcTestKit.DiscoveryJson(server.BaseUri));
        using AxiamClient client = Client(server);

        await client.OidcDiscoverAsync();

        WireRequest sent = Assert.Single(server.Requests);
        Assert.False(sent.Headers.ContainsKey("authorization"), "a bearer went to discovery");
    }
}
