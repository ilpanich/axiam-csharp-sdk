using System.Text;
using System.Text.Json;
using Axiam.Sdk.Auth;
using Axiam.Sdk.Core;
using Axiam.Sdk.Management;
using Axiam.Sdk.Options;
using Axiam.Sdk.Tests.Fixtures;
using Xunit;

namespace Axiam.Sdk.Tests;

/// <summary>CONTRACT.md (1.75) &#167;10.1 rules 6, 13 and 14 on the public verify functions.</summary>
public sealed class Contract175VerifierTests
{
    private const string Tenant = "acme";
    private static readonly Uri BaseUrl = new("https://axiam.test");
    private readonly JwksFixture _fixture = new();
    private readonly RoutingHandler _handler = new();

    public Contract175VerifierTests() => OidcTestKit.MapJwks(_handler, _fixture);

    private JwksVerifier Verifier(string? audience = "axiam:user") =>
        new(new HttpClient(_handler), BaseUrl, TimeSpan.FromMinutes(5), expectedAudience: audience);

    private string Token(Action<Dictionary<string, object?>>? edit = null)
    {
        var claims = new Dictionary<string, object?>
        {
            ["sub"] = "u",
            ["tenant_id"] = Tenant,
            ["aud"] = "axiam:user",
            ["exp"] = DateTimeOffset.UtcNow.AddMinutes(5).ToUnixTimeSeconds(),
        };
        edit?.Invoke(claims);
        return _fixture.SignIdToken(claims);
    }

    [Fact]
    public async Task WithoutAnAudienceTheVerifyCallIsAConfigurationError_EvenForAValidToken()
    {
        JwksVerifier verifier = Verifier(audience: null);
        await Assert.ThrowsAsync<ValidationError>(() => verifier.VerifyAsync(Token(), Tenant));
        await Assert.ThrowsAsync<ValidationError>(() => verifier.VerifyWithProofsAsync("garbage", Tenant, PresentedProofs.None()));
    }

    [Fact]
    public async Task AClientWithoutAGuardNeedsNoAudience()
    {
        using var client = new AxiamClient(BaseUrl, Tenant);
        using var other = new AxiamClient(BaseUrl, Tenant, new AxiamClientOptions { BaseUrl = BaseUrl, TenantId = Tenant });
        await Task.CompletedTask;
    }

    [Theory]
    [InlineData("\"\"")]
    [InlineData("null")]
    [InlineData("7")]
    public async Task ASubjectThatIsNotANonEmptyStringIsRefused(string sub)
    {
        Assert.Null(await Verifier().VerifyAsync(Token(c => c["sub"] = JsonElement.Parse(sub)), Tenant));
        Assert.Null(await Verifier().VerifyAsync(Token(c => c.Remove("sub")), Tenant));
    }

    [Fact]
    public async Task APermissionTokenNeedsTheOptIn_AndItsUnexpiredEntriesAreReadable()
    {
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var resource = Guid.NewGuid();
        string rpt = Token(c => c["permissions"] = new[]
        {
            new { resource_id = resource.ToString(), resource_scopes = new[] { "read" }, exp = now + 300 },
            new { resource_id = resource.ToString(), resource_scopes = new[] { "write" }, exp = now - 300 },
        });
        Assert.Null(await Verifier().VerifyAsync(rpt, Tenant));

        var optedIn = new JwksVerifier(new HttpClient(_handler), BaseUrl, TimeSpan.FromMinutes(5), expectedAudience: "axiam:user")
        {
            AcceptPermissionTokens = true,
        };
        JsonElement claims = (await optedIn.VerifyAsync(rpt, Tenant))!.Value;
        Assert.Equal(["read"], Assert.Single(JwksVerifier.ReadPermissions(claims)!).ResourceScopes);
        Assert.Null(JwksVerifier.ReadPermissions((await optedIn.VerifyAsync(Token(), Tenant))!.Value));
    }

    [Theory]
    [InlineData("exp", "1e300")]
    [InlineData("exp", "9223372036854775807")]
    [InlineData("exp", "-1")]
    [InlineData("nbf", "9007199254740992")]
    [InlineData("nbf", "-1e300")]
    [InlineData("iat", "1e400")]
    [InlineData("iat", "\"1\"")]
    public async Task ATimeClaimOutOfRangeIsRefused(string claim, string value)
    {
        // Written as raw text: no serializer emits 1e400.
        string payload = $$"""{"sub":"u","tenant_id":"acme","aud":"axiam:user","exp":{{DateTimeOffset.UtcNow.AddMinutes(5).ToUnixTimeSeconds()}},"{{claim}}":{{value}}}""";
        string head = B64(Encoding.UTF8.GetBytes($$"""{"alg":"EdDSA","kid":"{{_fixture.Kid}}"}"""));
        var signer = new Org.BouncyCastle.Crypto.Signers.Ed25519Signer();
        signer.Init(true, _fixture.PrivateKey);
        byte[] input = Encoding.ASCII.GetBytes($"{head}.{B64(Encoding.UTF8.GetBytes(payload))}");
        signer.BlockUpdate(input, 0, input.Length);
        Assert.Null(await Verifier().VerifyAsync($"{Encoding.ASCII.GetString(input)}.{B64(signer.GenerateSignature())}", Tenant));
    }

    [Theory]
    [InlineData("nbf", "1e300")]
    [InlineData("nbf", "\"1\"")]
    [InlineData("exp", "9007199254740992")]
    [InlineData("iat", "-1")]
    public void AnIdTokenTimeClaimOutOfRangeIsRefused(string claim, string value)
    {
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var payload = new Dictionary<string, object> { ["iss"] = "i", ["sub"] = "u", ["aud"] = "c", ["exp"] = now + 60, ["iat"] = now };
        payload[claim] = JsonElement.Parse(value);
        Assert.Throws<AuthError>(() => Auth.Oidc.IdTokenValidator.Validate(
            JsonSerializer.SerializeToElement(payload), new Auth.Oidc.IdTokenExpectations("i", "c", false, null, 60), DateTimeOffset.UtcNow));
    }

    private static string B64(byte[] b) => Convert.ToBase64String(b).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
