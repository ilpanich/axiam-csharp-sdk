using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Text;
using System.Text.Json;
using Axiam.Sdk.Auth;
using Axiam.Sdk.Auth.Oidc;
using Axiam.Sdk.Core;
using Axiam.Sdk.Grpc;
using Axiam.Sdk.Management;
using Axiam.Sdk.Options;
using Axiam.Sdk.Ssf;
using Axiam.Sdk.Tests.Fixtures;
using Xunit;

namespace Axiam.Sdk.Tests.Conformance;

/// <summary>The <c>url_policy</c> group (CONTRACT.md &#167;6 "<c>https</c> only"), against every option that takes an address.</summary>
public sealed class UrlPolicyVectorTests
{
    public static TheoryData<int> CaseIndexes
    {
        get
        {
            var indexes = new TheoryData<int>();
            for (int i = 0; i < Vectors.Cases("url_policy").Count(); i++)
            {
                indexes.Add(i);
            }

            return indexes;
        }
    }

    [Theory]
    [MemberData(nameof(CaseIndexes))]
    public void Vector(int index)
    {
        JsonElement c = Vectors.Cases("url_policy").ElementAt(index);
        string url = c.GetProperty("url").GetString()!;
        bool accept = Vectors.Accepts(c);

        // What a Uri-typed option can be handed: nothing at all for a string .NET cannot read.
        if (!Uri.TryCreate(url, UriKind.RelativeOrAbsolute, out Uri? uri))
        {
            Assert.False(accept, url);
        }
        else
        {
            Judge(accept, url, () => new AxiamClient(uri, "acme").Dispose());
            Judge(accept, url, () => AxiamGrpcChannel.Create(uri, null).Dispose());
            Judge(accept, url, () => _ = new JwksVerifier(new HttpClient(), uri, TimeSpan.FromMinutes(5)));
            Judge(accept, url, () => _ = new RevocationFeed(new HttpClient(), uri));
        }

        using var client = new AxiamClient(new Uri("https://axiam.test"), "acme");
        foreach (SsfKeySource keys in new[] { SsfKeySource.FromJwksUri(url), SsfKeySource.FromDiscoveryUrl(url) })
        {
            if (url.Length > 0)
            {
                Judge(accept, url, () => _ = new SsfReceiver(client, new SsfReceiverOptions { Issuer = "i", Audience = "a", Keys = keys }));
            }
        }
    }

    private static void Judge(bool accept, string url, Action build)
    {
        Exception? refused = Record.Exception(build);
        if (accept)
        {
            Assert.True(refused is null, $"{url} refused: {refused?.Message}");
        }
        else
        {
            Assert.True(refused is ValidationError, $"{url}: {refused?.GetType().Name ?? "accepted"}");
        }
    }

    /// <summary>&#167;6 rule 3: a discovered endpoint is judged before the first request to it.</summary>
    [Theory]
    [InlineData("jwks_uri")]
    [InlineData("token_endpoint")]
    [InlineData("authorization_endpoint")]
    public async Task ADiscoveredPlaintextEndpointGetsNoRequest(string member)
    {
        var sent = new List<Uri>();
        var handler = new Handler(request =>
        {
            sent.Add(request.RequestUri!);
            return """{"access_token":"a","token_type":"Bearer","expires_in":900,"id_token":"e30.e30.e30"}""";
        });
        using AxiamClient client = Client(handler);
        string document = OidcTestKit.DiscoveryJson(OidcTestKit.BaseUrl)
            .Replace($"\"{member}\":\"https://", $"\"{member}\":\"http://", StringComparison.Ordinal);
        OidcConfiguration configuration = JsonSerializer.Deserialize<OidcConfiguration>(document)!;

        ValidationError refused = await Assert.ThrowsAsync<ValidationError>(async () =>
        {
            client.OidcBegin(configuration, new OidcBeginParams { RedirectUri = "https://rp.example/cb" });
            await client.LoginClientCredentialsAsync(new LoginClientCredentialsParams { Configuration = configuration });
            await client.OidcExchangeAsync(new OidcExchangeParams
            {
                Code = "c",
                CodeVerifier = Sensitive<string>.Wrap("v"),
                RedirectUri = "https://rp.example/cb",
                Nonce = "n",
                Configuration = configuration,
            });
        });

        Assert.Contains("http", refused.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(sent, uri => uri.Scheme == "http");
    }

    /// <summary>&#167;12.3 rule 6 (contract 1.77): a configured issuer holds the discovery document.</summary>
    [Fact]
    public async Task ADocumentNamingAnotherIssuerIsRefused()
    {
        var handler = new Handler(_ => OidcTestKit.DiscoveryJson(OidcTestKit.BaseUrl, "https://other.example"));

        using AxiamClient unconfigured = Client(handler);
        Assert.Equal("https://other.example", (await unconfigured.OidcDiscoverAsync()).Issuer);

        using AxiamClient configured = Client(handler, issuer: "https://axiam.test");
        await Assert.ThrowsAsync<AuthError>(() => configured.OidcDiscoverAsync());
        await Assert.ThrowsAsync<AuthError>(() => configured.LoginClientCredentialsAsync(new LoginClientCredentialsParams
        {
            Configuration = JsonSerializer.Deserialize<OidcConfiguration>(
                OidcTestKit.DiscoveryJson(OidcTestKit.BaseUrl, "https://other.example")),
        }));
    }

    private static AxiamClient Client(Handler handler, string? issuer = null) => AxiamClient.CreateForTesting(
        OidcTestKit.BaseUrl,
        OidcTestKit.TenantGuid,
        new AxiamClientOptions
        {
            BaseUrl = OidcTestKit.BaseUrl,
            TenantId = OidcTestKit.TenantGuid,
            OidcClientId = OidcTestKit.ClientId,
            OidcClientSecret = OidcTestKit.ClientSecret,
            ExpectedIssuer = issuer,
        },
        handler);

    private sealed class Handler(Func<HttpRequestMessage, string> answer) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(answer(request), Encoding.UTF8, "application/json"),
            });
    }
}
