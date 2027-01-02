using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using Axiam.Sdk.Auth;
using Axiam.Sdk.Auth.Oidc;
using Axiam.Sdk.Core;
using Axiam.Sdk.Options;
using Axiam.Sdk.Ssf;
using Axiam.Sdk.Tests.Fixtures;
using Xunit;

namespace Axiam.Sdk.Tests.Conformance;

/// <summary>The <c>jws</c> group, each token kind through its own public entry point.</summary>
public sealed class JwsVectorTests
{
    private static readonly Uri BaseUrl = new("https://axiam.test");

    public static TheoryData<string> CaseNames => Vectors.Names("jws");

    [Theory]
    [MemberData(nameof(CaseNames))]
    public async Task Vector(string name)
    {
        JsonElement group = Vectors.Group("jws");
        JsonElement c = Vectors.Case("jws", name);
        bool accept = Vectors.Accepts(c);
        DateTimeOffset now = DateTimeOffset.FromUnixTimeSeconds(group.GetProperty("now").GetInt64());
        string issuer = group.GetProperty("issuer").GetString()!;
        string token = c.GetProperty("token").GetString()!;
        string kind = c.GetProperty("kind").GetString()!;
        string audience = group.GetProperty("audience").GetProperty(kind).GetString()!;
        var handler = new Handler(c.GetProperty("jwks").GetRawText(), token);

        switch (kind)
        {
            case "access_token":
                var verifier = new JwksVerifier(
                    new HttpClient(handler), BaseUrl, TimeSpan.FromMinutes(5), issuer, audience)
                {
                    ClaimClock = () => now,
                };
                JsonElement? claims = await verifier.VerifyAsync(token, group.GetProperty("tenant_id").GetString()!);
                Assert.Equal(accept, claims is not null);
                break;

            case "id_token":
            case "logout_token":
                using (AxiamClient client = AxiamClient.CreateForTesting(
                    BaseUrl,
                    OidcTestKit.TenantGuid,
                    new AxiamClientOptions { BaseUrl = BaseUrl, TenantId = OidcTestKit.TenantGuid, OidcClientId = audience },
                    handler))
                {
                    client.ClaimClock = () => now;
                    OidcConfiguration configuration = JsonSerializer.Deserialize<OidcConfiguration>(
                        OidcTestKit.DiscoveryJson(BaseUrl, issuer))!;
                    await Judge(accept, () => kind == "logout_token"
                        ? client.VerifyLogoutTokenAsync(token, configuration)
                        : client.OidcExchangeAsync(new OidcExchangeParams
                        {
                            Code = "code",
                            CodeVerifier = Sensitive<string>.Wrap("verifier"),
                            RedirectUri = "https://rp.example/callback",
                            Nonce = group.GetProperty("nonce").GetString()!,
                            Configuration = configuration,
                        }));
                }

                break;

            case "set":
                using (AxiamClient client = AxiamClient.CreateForTesting(
                    BaseUrl,
                    OidcTestKit.TenantGuid,
                    new AxiamClientOptions { BaseUrl = BaseUrl, TenantId = OidcTestKit.TenantGuid },
                    handler))
                {
                    var receiver = new SsfReceiver(client, new SsfReceiverOptions
                    {
                        Issuer = issuer,
                        Audience = audience,
                        Keys = SsfKeySource.FromJwksUri("https://axiam.test/oauth2/jwks"),
                        TimeProvider = new At(now),
                    });
                    await Judge(accept, () => receiver.VerifySetAsync(token));
                }

                break;

            default:
                Assert.Fail($"unknown token kind {kind}");
                break;
        }
    }

    private static async Task Judge(bool accept, Func<Task> act)
    {
        if (accept)
        {
            await act();
        }
        else
        {
            await Assert.ThrowsAnyAsync<AuthError>(act);
        }
    }

    private sealed class At(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }

    private sealed class Handler(string jwks, string idToken) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            string body = request.Method == HttpMethod.Post
                ? JsonSerializer.Serialize(new { access_token = "a", token_type = "Bearer", expires_in = 900, id_token = idToken })
                : jwks;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(body, Encoding.UTF8, "application/json"),
            });
        }
    }
}
