using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using Axiam.Sdk.Auth;
using Axiam.Sdk.Auth.Oidc;
using Axiam.Sdk.Core;
using Axiam.Sdk.Grpc;
using Axiam.Sdk.Options;
using Axiam.Sdk.Tests.Fixtures;
using Xunit;

namespace Axiam.Sdk.Tests.Conformance;

/// <summary>The <c>possession</c> (CONTRACT.md &#167;10.3 rule 5) and <c>introspection</c> (&#167;12.1) groups.</summary>
public sealed class PossessionIntrospectionVectorTests
{
    public static TheoryData<string> PossessionCases => Vectors.Names("possession");

    [Theory]
    [MemberData(nameof(PossessionCases))]
    public void Possession(string name)
    {
        JsonElement c = Vectors.Case("possession", name);
        JsonElement verdict = c.GetProperty("verdict");
        JsonElement p = c.GetProperty("proofs");
        var proofs = new PresentedProofs(Text(p, "x5t#S256"), Text(p, "jkt"));
        if (verdict.ValueKind == JsonValueKind.Null)
        {
            // Without a verdict there is no record to ask: the call that would have made it threw.
            Assert.False(Vectors.Accepts(c));
            return;
        }

        bool valid = verdict.GetProperty("valid").GetBoolean();
        TokenCnf? cnf = verdict.TryGetProperty("cnf", out JsonElement m)
            ? new TokenCnf(Text(m, "x5t#S256") ?? string.Empty, Text(m, "jkt") ?? string.Empty)
            : null;

        var validation = new TokenValidation(valid, "s", "t", "o", 0, cnf, "Bearer");
        var introspection = new TokenIntrospection(valid, "s", "t", "o", "i", 0, 0, "j", "", "c", "Bearer", cnf, [], "");

        Assert.Equal(Vectors.Accepts(c), validation.VerifyPossession(proofs));
        Assert.Equal(Vectors.Accepts(c), introspection.VerifyPossession(proofs));
    }

    public static TheoryData<string> IntrospectionCases => Vectors.Names("introspection");

    [Theory]
    [MemberData(nameof(IntrospectionCases))]
    public async Task Introspection(string name)
    {
        JsonElement c = Vectors.Case("introspection", name);
        var handler = new Handler(c.GetProperty("body").GetRawText());
        using AxiamClient client = AxiamClient.CreateForTesting(
            OidcTestKit.BaseUrl,
            OidcTestKit.TenantGuid,
            new AxiamClientOptions
            {
                BaseUrl = OidcTestKit.BaseUrl,
                TenantId = OidcTestKit.TenantGuid,
                OidcClientId = OidcTestKit.ClientId,
                OidcClientSecret = OidcTestKit.ClientSecret,
            },
            handler);

        IntrospectionResult result = await client.IntrospectAsync(new IntrospectParams
        {
            Token = Sensitive<string>.Wrap("t"),
            Configuration = JsonSerializer.Deserialize<OidcConfiguration>(OidcTestKit.DiscoveryJson(OidcTestKit.BaseUrl)),
        });

        foreach (JsonElement absent in c.GetProperty("absent").EnumerateArray())
        {
            object? value = absent.GetString() switch
            {
                "cnf" => result.Cnf,
                "aud" => result.Aud,
                "permissions" => result.Permissions,
                var other => throw new InvalidOperationException($"unknown member {other}"),
            };
            Assert.Null(value);
        }

        foreach (JsonProperty present in c.GetProperty("present").EnumerateObject())
        {
            switch (present.Name)
            {
                case "aud":
                    Assert.Equal(present.Value.GetString(), result.Aud);
                    break;
                case "cnf":
                    Assert.Equal(
                        new TokenCnf(Text(present.Value, "x5t#S256") ?? string.Empty, Text(present.Value, "jkt") ?? string.Empty),
                        result.Cnf);
                    break;
                case "permissions":
                    Assert.NotNull(result.Permissions);
                    Assert.Equal(
                        present.Value.EnumerateArray().Select(e =>
                            $"{e.GetProperty("resource_id").GetString()} {string.Join(',', e.GetProperty("resource_scopes").EnumerateArray())} {e.GetProperty("exp")}"),
                        result.Permissions.Select(e => $"{e.ResourceId} {string.Join(',', e.ResourceScopes)} {e.Exp}"));
                    break;
                default:
                    Assert.Fail($"unknown member {present.Name}");
                    break;
            }
        }
    }

    private static string? Text(JsonElement e, string name) =>
        e.TryGetProperty(name, out JsonElement v) ? v.GetString() : null;

    private sealed class Handler(string body) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(body, Encoding.UTF8, "application/json"),
            });
    }
}
