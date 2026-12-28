using Axiam.Sdk.Auth;
using Axiam.Sdk.Tests.Fixtures;
using Xunit;

namespace Axiam.Sdk.Tests;

/// <summary>CONTRACT.md (1.75) &#167;12.4 rule 1: what makes a JWK usable.</summary>
public sealed class Contract175JwkAlgorithmTests
{
    private const string Tenant = "acme";

    private static async Task<bool> Verifies(string jwks, JwksFixture fixture)
    {
        var handler = new RoutingHandler();
        handler.Map("/oauth2/jwks", _ => OidcTestKit.JsonOk(jwks));
        var verifier = new JwksVerifier(new HttpClient(handler), new Uri("https://axiam.test"), TimeSpan.FromMinutes(5))
        {
            AcceptAnyTenantAudience = true,
        };
        return await verifier.VerifyAsync(fixture.SignJwt("u", Tenant, [], DateTimeOffset.UtcNow.AddMinutes(5)), Tenant) is not null;
    }

    [Theory]
    [InlineData("\"\"")]
    [InlineData("null")]
    [InlineData("7")]
    [InlineData("\"ES256\"")]
    public async Task APresentAlgThatIsNotEdDsaMakesTheKeyUnusable(string alg)
    {
        var fixture = new JwksFixture();
        Assert.False(await Verifies(fixture.BuildJwksDocument().Replace("\"alg\":\"EdDSA\"", $"\"alg\":{alg}"), fixture));
    }

    [Fact]
    public async Task AnAbsentAlgIsUnspecified_AndAPostQuantumNeighbourDoesNotSpoilTheSet()
    {
        var fixture = new JwksFixture();
        string jwks = fixture.BuildJwksDocument();
        Assert.True(await Verifies(jwks.Replace(",\"alg\":\"EdDSA\"", ""), fixture));
        Assert.True(await Verifies(jwks.Replace("[", "[{\"kty\":\"AKP\",\"alg\":\"ML-DSA-65\"},"), fixture));
    }
}
