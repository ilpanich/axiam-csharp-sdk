using System.Net;
using System.Reflection;
using Axiam.Sdk.Core;
using Axiam.Sdk.Options;
using Axiam.Sdk.Tests.Fixtures;
using Xunit;

namespace Axiam.Sdk.Tests;

/// <summary>
/// &#167;24.3 rule 2: a passkey-setup sign-in replaces the session whole — both cookies, and nothing of the
/// earlier user's beside them or of the new user's in the anonymous jar.
/// </summary>
[Trait("Category", "Fast")]
public class PasskeySetupAdoptionTests
{
    private const string Tenant = "11111111-1111-1111-1111-111111111111";
    private const string RefreshPath = "/api/v1/auth/refresh";

    private static ServerReply Cookies(string user, bool refresh = true) => new(
        200,
        "{}",
        refresh
            ? [$"Set-Cookie: axiam_access=access-{user}; Path=/", $"Set-Cookie: axiam_refresh=refresh-{user}; Path={RefreshPath}"]
            : [$"Set-Cookie: axiam_access=access-{user}; Path=/"]);

    private static string[] CookiesOf(AxiamClient client, bool anonymous)
    {
        object Field(string name) =>
            typeof(AxiamClient).GetField(name, BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(client)!;
        CookieContainer jar = anonymous
            ? ((HttpClientHandler)Field("_anonymousPrimaryHandler")).CookieContainer
            : (CookieContainer)Field("_cookieContainer");
        return jar.GetAllCookies().Where(c => !c.Expired).Select(c => c.Value).Order().ToArray();
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task TheNewSessionReplacesTheOldOne(bool withRefreshCookie)
    {
        using var server = new DroppingServer
        {
            Responder = request => request.Path switch
            {
                "/api/v1/auth/login" => Cookies("alice"),
                "/api/v1/auth/webauthn/setup/register/finish" => Cookies("bob", withRefreshCookie),
                _ => null,
            },
        };
        using var client = new AxiamClient(server.BaseUri, Tenant, new AxiamClientOptions { BaseUrl = server.BaseUri, TenantId = Tenant });
        await client.LoginAsync("alice@example.com", "pw");

        await client.WebauthnSetupRegisterFinishAsync(
            Sensitive.Of("setup-token"), Sensitive.Of("state-token"), "key", "{}");

        Assert.Equal(
            withRefreshCookie ? new[] { "access-bob", "refresh-bob" } : new[] { "access-bob" },
            CookiesOf(client, anonymous: false));
        Assert.Empty(CookiesOf(client, anonymous: true));
    }
}
