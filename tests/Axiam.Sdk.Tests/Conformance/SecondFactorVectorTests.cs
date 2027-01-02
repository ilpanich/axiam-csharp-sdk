using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using Axiam.Sdk.Account;
using Axiam.Sdk.Auth.Oidc;
using Axiam.Sdk.Core;
using Axiam.Sdk.Options;
using Axiam.Sdk.Tests.Fixtures;
using Xunit;

namespace Axiam.Sdk.Tests.Conformance;

/// <summary>
/// The <c>second_factor</c> group, and the inputs of contract 1.77 (CONTRACT.md &#167;5.2 rule 4,
/// &#167;38.1 rule 20, &#167;12.1 rule 12e).
/// </summary>
public sealed class SecondFactorVectorTests
{
    private static readonly Uri BaseUrl = new("https://axiam.test");
    private static readonly Guid User = Guid.Parse("11111111-1111-1111-1111-111111111111");

    public static TheoryData<string> Cases => Vectors.Names("second_factor");

    [Theory]
    [MemberData(nameof(Cases))]
    public async Task SecondFactor(string name)
    {
        JsonElement c = Vectors.Case("second_factor", name);
        var handler = new Handler((HttpStatusCode)c.GetProperty("status").GetInt32(), c.GetProperty("body").GetRawText());
        using AxiamClient client = Client(handler);

        Exception error = await Assert.ThrowsAnyAsync<Exception>(
            () => client.Users.ResetMfaAsync(User, Sensitive.Of("pw")));

        Assert.Equal(c.GetProperty("expect").GetString(), error.GetType().Name);
        // Sent once, no refresh, and the sign-in is kept.
        Assert.Equal(["POST /api/v1/users/11111111-1111-1111-1111-111111111111/reset-mfa"], handler.Requests);
        await Assert.ThrowsAnyAsync<Exception>(() => client.Users.ResetMfaAsync(User));
        Assert.Equal(2, handler.Requests.Count(r => r.EndsWith("/reset-mfa", StringComparison.Ordinal)));
    }

    public static TheoryData<bool> Forms => new() { false, true };

    [Theory]
    [MemberData(nameof(Forms))]
    public async Task EveryChangeSendsTheProofsInBothForms(bool webauthn)
    {
        var handler = new Handler(HttpStatusCode.NotFound, "{}");
        using AxiamClient client = Client(handler);
        SecondFactorProof second = webauthn
            ? SecondFactorProof.Webauthn(Sensitive.Of("state-1"), """{"id":"a","n":1}""")
            : SecondFactorProof.Totp(Sensitive.Of("123456"));
        string expected = webauthn
            ? """{"state_token":"state-1","response":{"id":"a","n":1}}"""
            : """{"totp_code":"123456"}""";
        LinkProof proof = LinkProof.StepUpToken(Sensitive.Of("su")).WithSecondFactor(second);
        Sensitive<string> state = Sensitive.Of("s");

        Func<Task>[] changes =
        [
            () => client.MfaConfirmWithProofAsync("000000", proof),
            () => client.WebauthnRegisterFinishWithProofAsync(state, "key", "{}", proof),
            () => client.Users.DeleteMfaMethodWithProofAsync(User, "totp", proof),
            () => client.Users.ResetMfaWithProofAsync(User, proof),
            () => client.StartProviderLinkWithProofAsync(User, "https://app.test/cb", proof),
            () => client.UnlinkProviderWithProofAsync(User, proof),
            () => client.AcceptProviderLinkOfferAsync(Sensitive.Of("offer"), proof),
        ];
        foreach (Func<Task> change in changes)
        {
            handler.Bodies.Clear();
            await Assert.ThrowsAnyAsync<Exception>(change);
            using JsonDocument body = JsonDocument.Parse(Assert.Single(handler.Bodies));
            Assert.Equal("su", body.RootElement.GetProperty("step_up_token").GetString());
            Assert.Equal(expected, body.RootElement.GetProperty("factor_proof").GetRawText());
            Assert.False(body.RootElement.TryGetProperty("current_password", out _));
        }

        Assert.DoesNotContain("123456", second.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task NothingIsSentThatWasNotGiven_AndTheStepUpStartHasNoBody()
    {
        var handler = new Handler(HttpStatusCode.OK, """{"challenge":{"a":1},"state_token":"st","mfa_enabled":true}""");
        using AxiamClient client = Client(handler);

        await client.MfaConfirmAsync("000000");
        Assert.Equal("""{"totp_code":"000000"}""", handler.Bodies[^1]);

        await client.WebauthnStepUpStartAsync();
        Assert.Equal("POST /api/v1/auth/webauthn/step-up/start", handler.Requests[^1]);
        Assert.Equal(string.Empty, handler.Bodies[^1]);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task CompletionsPassTheCallbackMembersThrough(bool given)
    {
        var handler = new Handler(HttpStatusCode.NotFound, "{}");
        using AxiamClient client = Client(handler);
        Guid? id = given ? User : null;
        string? iss = given ? "https://idp.test" : null;
        Sensitive<string> code = Sensitive.Of("c");

        Func<Task>[] completions =
        [
            () => client.SsoCompleteAsync(new SsoCompleteParams { State = "s", Code = "c", CallbackConfigId = id, Iss = iss }),
            () => client.SsoCompleteOauth2Async(new SsoCompleteOauth2Params { State = "s", Code = "c", CallbackConfigId = id, Iss = iss }),
            () => client.CompleteProviderLinkAsync("s", code, id, iss),
            () => client.CompleteProviderLinkStepUpAsync("s", code, id, iss),
        ];
        foreach (Func<Task> completion in completions)
        {
            handler.Bodies.Clear();
            await Assert.ThrowsAnyAsync<Exception>(completion);
            using JsonDocument body = JsonDocument.Parse(Assert.Single(handler.Bodies));
            Assert.Equal(given, body.RootElement.TryGetProperty("callback_config_id", out JsonElement sent));
            Assert.Equal(given, body.RootElement.TryGetProperty("iss", out JsonElement issuer));
            if (given)
            {
                Assert.Equal(User.ToString(), sent.GetString());
                Assert.Equal(iss, issuer.GetString());
            }
        }
    }

    private static AxiamClient Client(Handler handler) => AxiamClient.CreateForTesting(
        BaseUrl, "acme", new AxiamClientOptions { BaseUrl = BaseUrl, TenantId = "acme", OrgSlug = "acme" }, handler).SignedIn();

    private sealed class Handler(HttpStatusCode status, string answer) : HttpMessageHandler
    {
        public List<string> Requests { get; } = [];

        public List<string> Bodies { get; } = [];

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests.Add($"{request.Method} {request.RequestUri!.AbsolutePath}");
            Bodies.Add(request.Content is null ? string.Empty : await request.Content.ReadAsStringAsync(cancellationToken));
            return new HttpResponseMessage(status) { Content = new StringContent(answer, Encoding.UTF8, "application/json") };
        }
    }
}
