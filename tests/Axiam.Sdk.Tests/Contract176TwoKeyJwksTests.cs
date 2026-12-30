using System.Net;
using System.Text;
using Axiam.Sdk.Auth;
using Axiam.Sdk.Tests.Fixtures;
using Xunit;

namespace Axiam.Sdk.Tests;

/// <summary>
/// CONTRACT.md 1.76 &#167;12.4 rule 2: the shared verifier holds every key the JWKS lists. The ID-token and
/// logout-token paths share one signature check; the SET side is in <c>SsfReceiverTests</c>.
/// </summary>
public sealed class Contract176TwoKeyJwksTests
{
    private const string Tenant = "acme";

    private sealed class Jwks(string body) : HttpMessageHandler
    {
        public int Fetches;

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Fetches++;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, "application/json") });
        }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task EitherListedKeyVerifiesAndAnUnlistedKeyIsRefused(bool idToken)
    {
        var first = new JwksFixture();
        var second = new JwksFixture();
        var jwks = new Jwks(JwksFixture.BuildJwksDocument(first, second));
        var verifier = new JwksVerifier(
            new HttpClient(jwks), new Uri("https://axiam.test"), TimeSpan.FromMinutes(5), expectedAudience: "axiam:user");

        async Task<bool> Verifies(JwksFixture signer)
        {
            string token = signer.SignWithExactHeader(
                new List<KeyValuePair<string, object>> { new("alg", "EdDSA"), new("typ", "at+jwt"), new("kid", signer.Kid) },
                new { sub = "u", tenant_id = Tenant, aud = "axiam:user", exp = DateTimeOffset.UtcNow.AddMinutes(5).ToUnixTimeSeconds() });
            return idToken
                ? (await verifier.VerifyOidcIdTokenSignatureAsync(token)).Payload is not null
                : await verifier.VerifyAsync(token, Tenant) is not null;
        }

        Assert.True(await Verifies(second));
        Assert.True(await Verifies(first));
        Assert.Equal(1, jwks.Fetches);
        Assert.False(await Verifies(new JwksFixture()));
        Assert.False(await Verifies(new JwksFixture()));
        Assert.InRange(jwks.Fetches, 1, 2);
    }
}
