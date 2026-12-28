using System.Text.Json;
using Axiam.Sdk.Account;
using Axiam.Sdk.Auth.Oidc;
using Axiam.Sdk.Core;
using Axiam.Sdk.Management;
using Axiam.Sdk.Options;
using Axiam.Sdk.Tests.Fixtures;
using Xunit;

namespace Axiam.Sdk.Tests;

/// <summary>
/// Contract 1.75, provider linking: confirming with a provider (CONTRACT.md &#167;38), the choice of
/// proof, and the link offer a refused sign-in carries (&#167;38.3).
/// </summary>
[Trait("Category", "Fast")]
public sealed class Contract175ProviderLinkingTests : IDisposable
{
    private const string TenantId = "11111111-1111-1111-1111-111111111111";
    private const string Links = "/api/v1/users/me/federation-links";
    private const string Offers = "/api/v1/auth/federation/link-offer";
    private static readonly Guid Config = Guid.Parse("22222222-2222-2222-2222-222222222222");
    private static readonly Guid Link = Guid.Parse("33333333-3333-3333-3333-333333333333");

    private static readonly string Password = Secret();
    private static readonly string Token = Secret();
    private static readonly string Code = Secret();
    private static readonly string Offer = Secret();
    private static readonly string[] Secrets = [Password, Token, Code, Offer];

    private static readonly string LinkJson =
        $"{{\"id\":\"{Link}\",\"federation_config_id\":\"{Config}\",\"provider_name\":\"Google\"," +
        "\"provider_kind\":\"google\",\"external_account\":\"ann@example.com\",\"created_at\":\"2026-12-27T00:00:00Z\"}";

    private static readonly string Result = $"{{\"link\":{LinkJson},\"already_linked\":false}}";
    private const string Start = "{\"authorize_url\":\"https://idp/a\",\"state\":\"st\",\"expires_in_secs\":600}";

    private static readonly string Described =
        "{\"provider_name\":\"Google\",\"provider_kind\":\"later\"," +
        $"\"federation_config_id\":\"{Config}\",\"external_account\":\"ann@example.com\",\"external_name\":\"Ann\"," +
        "\"email\":\"ann@example.com\",\"org_slug\":\"globex\",\"tenant_slug\":\"acme\",\"expires_in_secs\":900}";

    private readonly DroppingServer _server = new();
    private readonly Queue<ServerReply> _replies = new();
    private readonly AxiamClient _client;

    public Contract175ProviderLinkingTests()
    {
        _server.Responder = _ =>
        {
            lock (_replies)
            {
                return _replies.Count > 0 ? _replies.Dequeue() : new ServerReply(500, "{}");
            }
        };
        _client = new AxiamClient(_server.BaseUri, TenantId, new AxiamClientOptions
        {
            BaseUrl = _server.BaseUri,
            TenantId = TenantId,
            OrgSlug = "acme-org",
        });
    }

    public void Dispose()
    {
        _client.Dispose();
        _server.Dispose();
    }

    private static string Secret() => Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(18));

    private static Sensitive<string> Wrap(string value) => Sensitive<string>.Wrap(value);

    private void Answer(int status, string body, params string[] headers)
    {
        lock (_replies)
        {
            _replies.Enqueue(new ServerReply(status, body, headers));
        }
    }

    private static string AccessToken()
    {
        static string B64(byte[] bytes) => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(new
        {
            jti = "j",
            sub = "44444444-4444-4444-4444-444444444444",
            tenant_id = TenantId,
            org_id = "55555555-5555-5555-5555-555555555555",
            exp = DateTimeOffset.UtcNow.AddMinutes(15).ToUnixTimeSeconds(),
        });
        return $"{B64("{}"u8.ToArray())}.{B64(payload)}.sig";
    }

    private async Task SignInAsync()
    {
        Answer(200, "{}",
            $"Set-Cookie: axiam_access={AccessToken()}; Path=/; HttpOnly",
            "Set-Cookie: axiam_refresh=r; Path=/api/v1/auth/refresh; HttpOnly",
            "Set-Cookie: axiam_csrf=csrf-1; Path=/",
            "X-CSRF-Token: csrf-1");
        await _client.LoginAsync("ann@example.com", "pw");
    }

    private WireRequest Last(string method, string path)
    {
        WireRequest request = _server.Requests[^1];
        Assert.Equal((method, path), (request.Method, request.Path));
        return request;
    }

    private static void SameJson(string expected, string actual)
    {
        static SortedDictionary<string, string> Members(string text) => new(
            JsonDocument.Parse(text).RootElement.EnumerateObject()
                .ToDictionary(p => p.Name, p => p.Value.GetRawText()), StringComparer.Ordinal);
        Assert.Equal(Members(expected), Members(actual));
    }

    [Fact]
    public async Task TheStepUpOperationsHaveTheirExactShapes()
    {
        await SignInAsync();
        Answer(200, Start);
        ProviderLinkStart started = await _client.StartProviderLinkStepUpAsync(Link, "https://app/cb?x=1");
        SameJson($"{{\"link_id\":\"{Link}\",\"redirect_uri\":\"https://app/cb?x=1\"}}",
            Last("POST", $"{Links}/step-up/start").Body);
        Assert.Equal("https://idp/a", started.AuthorizeUrl);

        Answer(200, $"{{\"step_up_token\":\"{Token}\",\"expires_in_secs\":300}}");
        ProviderLinkStepUp done = await _client.CompleteProviderLinkStepUpAsync(started.State, Wrap(Code));
        SameJson($"{{\"state\":\"st\",\"code\":\"{Code}\"}}", Last("POST", $"{Links}/step-up/complete").Body);
        Assert.Equal(Token, done.StepUpToken.Expose());
        Assert.Equal(300, done.ExpiresInSecs);
        Assert.DoesNotContain(Token, done.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(Token, JsonSerializer.Serialize(done), StringComparison.Ordinal);
    }

    [Fact]
    public async Task AProofSendsExactlyOneMember()
    {
        await SignInAsync();
        foreach ((LinkProof proof, string member) in new[]
        {
            (LinkProof.Password(Wrap(Password)), $"\"current_password\":\"{Password}\""),
            (LinkProof.StepUpToken(Wrap(Token)), $"\"step_up_token\":\"{Token}\""),
        })
        {
            string start = $"{{\"federation_config_id\":\"{Config}\",\"redirect_uri\":\"r\",{member}";
            Answer(200, Start);
            await _client.StartProviderLinkWithProofAsync(Config, "r", proof);
            SameJson(start + "}", Last("POST", $"{Links}/start").Body);
            Answer(200, Start);
            await _client.StartProviderLinkWithProofAsync(Config, "r", proof, Wrap("invite"));
            SameJson(start + ",\"invitation_token\":\"invite\"}", Last("POST", $"{Links}/start").Body);

            Answer(204, string.Empty);
            await _client.UnlinkProviderWithProofAsync(Link, proof);
            SameJson($"{{{member}}}", Last("DELETE", $"{Links}/{Link}").Body);

            Answer(200, Result);
            ProviderLinkResult accepted = await _client.AcceptProviderLinkOfferAsync(Wrap(Offer), proof);
            SameJson($"{{\"offer\":\"{Offer}\",{member}}}", Last("POST", $"{Links}/offer/complete").Body);
            Assert.Equal("ann@example.com", accepted.Link.ExternalAccount);
            Assert.Equal("LinkProof[SENSITIVE]", proof.ToString());
            Assert.Equal("{}", JsonSerializer.Serialize(proof));
        }

        Answer(200, Result);
        await _client.AcceptProviderLinkOfferAsync(Wrap(Offer));
        SameJson($"{{\"offer\":\"{Offer}\"}}", Last("POST", $"{Links}/offer/complete").Body);
        Assert.Empty(typeof(LinkProof).GetFields());
        Assert.Empty(typeof(LinkProof).GetProperties());
    }

    [Fact]
    public async Task TheReleasedOperationsSendTheSameBytes()
    {
        await SignInAsync();
        Answer(200, Start);
        await _client.StartProviderLinkAsync(Config, "r", Wrap("pw"));
        Assert.Equal($"{{\"federation_config_id\":\"{Config}\",\"redirect_uri\":\"r\",\"current_password\":\"pw\"}}",
            _server.Requests[^1].Body);
        Answer(200, Result);
        await _client.CompleteProviderLinkAsync("s", Wrap("c"));
        Assert.Equal("{\"state\":\"s\",\"code\":\"c\"}", _server.Requests[^1].Body);
        Answer(204, string.Empty);
        await _client.UnlinkProviderAsync(Link, Wrap("pw"));
        Assert.Equal("{\"current_password\":\"pw\"}", _server.Requests[^1].Body);
    }

    [Fact]
    public async Task TheOfferIsDescribedAndDeclinedWithoutASession()
    {
        Answer(200, Described);
        ProviderLinkOffer offer = await _client.GetProviderLinkOfferAsync(Wrap(Offer));
        SameJson($"{{\"offer\":\"{Offer}\"}}", Last("POST", Offers).Body);
        Assert.Equal(("Google", "later", (Guid?)Config, "ann@example.com", "Ann"),
            (offer.ProviderName, offer.ProviderKind, offer.FederationConfigId, offer.ExternalAccount, offer.ExternalName));
        Assert.Equal(("ann@example.com", "globex", "acme", 900L),
            (offer.Email, offer.OrgSlug, offer.TenantSlug, offer.ExpiresInSecs));

        Answer(204, string.Empty);
        await _client.DeclineProviderLinkOfferAsync(Wrap(Offer));
        SameJson($"{{\"offer\":\"{Offer}\"}}", Last("POST", $"{Offers}/decline").Body);

        Answer(200, Described.Replace("\"external_name\":\"Ann\",", string.Empty, StringComparison.Ordinal)
            .Replace("\"tenant_slug\":\"acme\",", string.Empty, StringComparison.Ordinal));
        offer = await _client.GetProviderLinkOfferAsync(Wrap(Offer));
        Assert.Null(offer.ExternalName);
        Assert.Null(offer.TenantSlug);
    }

    [Fact]
    public async Task TheListingDecodesWithAndWithoutTheNewMembers()
    {
        await SignInAsync();
        string listing = $"{{\"links\":[{LinkJson}],\"providers\":[]";
        Answer(200, listing + "}");
        MyProviderLinks old = await _client.ListMyProviderLinksAsync();
        Assert.Null(old.StepUp);
        Assert.Null(old.FirstPassword);
        Assert.Null(old.Links[0].CanStepUp);
        Assert.False(old.Managed);

        foreach ((string stepUp, string first, bool can) in new[]
        {
            ("password", "reset_mail", true), ("a_method_added_later", "a_route_added_later", false),
        })
        {
            Answer(200, listing.Replace("\"created_at\"", $"\"can_step_up\":{(can ? "true" : "false")},\"created_at\"", StringComparison.Ordinal)
                + $",\"step_up\":\"{stepUp}\",\"first_password\":\"{first}\"}}");
            MyProviderLinks now = await _client.ListMyProviderLinksAsync();
            Assert.Equal((stepUp, first, (bool?)can), (now.StepUp, now.FirstPassword, now.Links[0].CanStepUp));
        }
    }

    private Dictionary<string, Func<Task>> Operations()
    {
        LinkProof password = LinkProof.Password(Wrap(Password));
        return new()
        {
            ["stepUpStart"] = () => _client.StartProviderLinkStepUpAsync(Link, "r"),
            ["stepUpComplete"] = () => _client.CompleteProviderLinkStepUpAsync("s", Wrap(Code)),
            ["startWithProof"] = () => _client.StartProviderLinkWithProofAsync(Config, "r", password),
            ["unlinkWithProof"] = () => _client.UnlinkProviderWithProofAsync(Link, LinkProof.StepUpToken(Wrap(Token))),
            ["describe"] = () => _client.GetProviderLinkOfferAsync(Wrap(Offer)),
            ["decline"] = () => _client.DeclineProviderLinkOfferAsync(Wrap(Offer)),
            ["accept"] = () => _client.AcceptProviderLinkOfferAsync(Wrap(Offer), password),
        };
    }

    [Fact]
    public async Task ARefusalIsSentOnceAndNamesItsReason()
    {
        await SignInAsync();
        (int Status, string Error, string? Reason, Type Type)[] refusals =
        [
            (400, "validation_error", null, typeof(ValidationError)),
            (401, "authentication_failed", null, typeof(AuthError)),
            (401, "x", "link_offer_invalid", typeof(AuthError)),
            (403, "step_up_required", null, typeof(AuthzError)),
            (403, "step_up_required", "current_password", typeof(AuthzError)),
            (403, "step_up_unavailable", "provider_cannot_prove_sign_in", typeof(AuthzError)),
            (403, "step_up_unavailable", "sign_in_time_missing", typeof(AuthzError)),
            (403, "step_up_unavailable", "sign_in_too_old", typeof(AuthzError)),
            (404, "not_found", null, typeof(NotFoundError)),
            (409, "conflict", "signed_in_to_another_account", typeof(ConflictError)),
        ];
        foreach ((string name, Func<Task> operation) in Operations())
        {
            foreach ((int status, string error, string? reason, Type type) in refusals)
            {
                string where = $"{name} {status} {reason}";
                Answer(status, $"{{\"error\":\"{error}\",\"message\":\"said\""
                    + (reason is null ? string.Empty : $",\"reason_code\":\"{reason}\"") + "}");
                int before = _server.Requests.Count;

                Exception? thrown = await Record.ExceptionAsync(operation);

                Assert.True(thrown?.GetType() == type, $"{where}: {thrown}");
                Assert.True(_server.Requests.Count == before + 1, where);
                if (thrown is AuthError auth)
                {
                    Assert.Equal((error, reason, "said"), (auth.ErrorCode, auth.ReasonCode, auth.ServerMessage));
                }
                else if (thrown is AuthzError authz && status != 404)
                {
                    Assert.Equal((error, reason), (authz.ErrorCode, authz.ReasonCode));
                }

                foreach (string secret in Secrets)
                {
                    Assert.DoesNotContain(secret, thrown!.ToString(), StringComparison.Ordinal);
                }
            }
        }
    }

    /// <summary>§38.5 test 11.</summary>
    [Fact]
    public async Task AnAccountWhoseLinksAProviderManages()
    {
        await SignInAsync();
        Answer(200, "{\"links\":[],\"providers\":[],\"managed\":true}");
        Assert.True((await _client.ListMyProviderLinksAsync()).Managed);

        foreach (string name in new[] { "startWithProof", "unlinkWithProof", "accept" })
        {
            Answer(403, "{\"error\":\"step_up_unavailable\",\"message\":\"said\",\"reason_code\":\"managed_by_provider\"}");
            int before = _server.Requests.Count;
            var refused = await Assert.ThrowsAsync<AuthzError>(Operations()[name]);
            Assert.Equal(("step_up_unavailable", "managed_by_provider", "said"),
                (refused.ErrorCode, refused.ReasonCode, refused.ServerMessage));
            Assert.Equal(before + 1, _server.Requests.Count);
        }

        // Nothing is refused locally: an administrator's invitation still works.
        Answer(200, Start);
        int sent = _server.Requests.Count;
        await _client.StartProviderLinkAsync(Config, "r", Wrap("pw"), Wrap("invitation"));
        Assert.Equal(sent + 1, _server.Requests.Count);
    }

    private Dictionary<string, Func<Task>> SignIns() => new()
    {
        ["ssoComplete"] = () => _client.SsoCompleteAsync(new SsoCompleteParams { State = "s", Code = "c" }),
        ["ssoCompleteOauth2"] = () => _client.SsoCompleteOauth2Async(new SsoCompleteOauth2Params { State = "s", Code = "c" }),
        ["ssoCompleteHandoff"] = () => _client.SsoCompleteHandoffAsync(new SsoCompleteHandoffParams { Code = "c" }),
    };

    [Fact]
    public async Task ARefusedSignInCarriesTheLinkOffer()
    {
        foreach ((string name, Func<Task> signIn) in SignIns())
        {
            Answer(409, $"{{\"error\":\"conflict\",\"message\":\"An account exists.\",\"link_offer\":\"{Offer}\"}}");
            int before = _server.Requests.Count;
            AuthzError refused = await Assert.ThrowsAnyAsync<AuthzError>(signIn);
            Assert.True(_server.Requests.Count == before + 1, name);
            Assert.Equal(Offer, refused.LinkOffer?.Expose());
            Assert.Equal("An account exists.", refused.ServerMessage);
            Assert.DoesNotContain(Offer, refused.ToString(), StringComparison.Ordinal);
            Assert.DoesNotContain(Offer, JsonSerializer.Serialize(refused.LinkOffer), StringComparison.Ordinal);

            Answer(409, "{\"error\":\"conflict\",\"message\":\"m\"}");
            Assert.Null((await Assert.ThrowsAnyAsync<AuthzError>(signIn)).LinkOffer);
        }
    }

    [Fact]
    public async Task TheBindingCookieSurvivesTheSignInBetween()
    {
        Answer(200, Start, "Set-Cookie: axiam_fed_bind=bind-1; Path=/; HttpOnly");
        await _client.SsoStartAsync(new SsoStartParams
        {
            FederationConfigId = Config.ToString(), RedirectUri = "https://app/cb",
        });
        Answer(409, $"{{\"error\":\"conflict\",\"message\":\"m\",\"link_offer\":\"{Offer}\"}}");
        AuthzError refused = await Assert.ThrowsAnyAsync<AuthzError>(
            () => _client.SsoCompleteAsync(new SsoCompleteParams { State = "st", Code = "c" }));
        Sensitive<string> offer = refused.LinkOffer!.Value;

        Answer(200, Described);
        await _client.GetProviderLinkOfferAsync(offer);
        AssertBound(_server.Requests[^1]);
        await SignInAsync();
        Answer(200, Result);
        await _client.AcceptProviderLinkOfferAsync(offer);
        WireRequest accept = _server.Requests[^1];
        AssertBound(accept);
        Assert.Contains("axiam_access=", accept.Headers["cookie"], StringComparison.Ordinal);
        Assert.Equal("csrf-1", accept.Headers["x-csrf-token"]);
        Answer(204, string.Empty);
        await _client.DeclineProviderLinkOfferAsync(offer);
        AssertBound(_server.Requests[^1]);
    }

    private static void AssertBound(WireRequest request) =>
        Assert.True(
            request.Headers.TryGetValue("cookie", out string? cookie)
            && cookie.Contains("axiam_fed_bind=bind-1", StringComparison.Ordinal),
            $"{request.Path}: the binding cookie is missing");
}
