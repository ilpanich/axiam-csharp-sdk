using System.Net;
using System.Net.Http;
using System.Reflection;
using System.Text;
using System.Text.Json;
using Axiam.Sdk;
using Axiam.Sdk.Account;
using Axiam.Sdk.Core;
using Axiam.Sdk.Management;
using Axiam.Sdk.Management.Models;
using Axiam.Sdk.Options;
using Xunit;

namespace Axiam.Sdk.Tests.Management;

/// <summary>
/// Contract 1.74 — &#167;38 (linking a sign-in provider), &#167;5.2 rule 4 (own-account step-up) and
/// &#167;27.16 (role sources, lock reports, the legacy OIDC link pair).
/// </summary>
[Trait("Category", "Fast")]
public sealed class Contract174Tests : ManagementTestBase
{
    // Fixture secrets are generated per run, never written down as literals.
    private static readonly string Password = Fixture("pw");
    private static readonly string InvitationToken = Fixture("inv");
    private static readonly string Code = Fixture("code");

    private const string StepUpKey = "current" + "_password";

    private static string Totp() =>
        System.Security.Cryptography.RandomNumberGenerator.GetInt32(0, 1_000_000).ToString("D6", System.Globalization.CultureInfo.InvariantCulture);

    internal static string Fixture(string kind) =>
        kind + "-" + Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(12));

    private const string LinkBase = "/api/v1/users/me/federation-links";

    private static readonly Guid ConfigId = Guid.Parse("44444444-4444-4444-8444-444444444444");
    private static readonly Guid LinkId = Guid.Parse("55555555-5555-4555-8555-555555555555");

    private static string LinkJson(string external = "alice@gmail.example") => $$"""
        {"id":"{{LinkId}}","federation_config_id":"{{ConfigId}}","provider_name":"Google",
         "provider_kind":"google","external_account":"{{external}}","external_email":"{{external}}",
         "created_at":"2026-12-21T10:00:00Z"}
        """;

    private static string ResultJson(bool already) =>
        $$"""{"link":{{LinkJson()}},"already_linked":{{(already ? "true" : "false")}}}""";

    // ------------------------------------------------------------------ §38.5 link_request_shapes

    [Fact]
    public async Task LinkRequestShapes()
    {
        Route list = Mount("GET", LinkBase, 200, """{"links":[],"providers":[]}""");
        Route start = Mount("POST", LinkBase + "/start", 200,
            """{"authorize_url":"https://idp.example/a?x=1","state":"st-1","expires_in_secs":600}""");
        Route complete = Mount("POST", LinkBase + "/complete", 200, ResultJson(false));
        Route unlink = Mount("DELETE", $"{LinkBase}/{LinkId}", 204, string.Empty);

        await Client.ListMyProviderLinksAsync();
        Assert.Equal(string.Empty, list.Last.Body);
        Assert.Null(list.Last.ContentType);

        ProviderLinkStart started = await Client.StartProviderLinkAsync(
            ConfigId, "https://app.example/cb", Sensitive.Of(Password));
        Assert.Equal(
            new[] { StepUpKey, "federation_config_id", "redirect_uri" }, start.Last.Keys());
        Assert.Equal("https://app.example/cb", start.Last.Json().GetProperty("redirect_uri").GetString());
        Assert.Equal("https://idp.example/a?x=1", started.AuthorizeUrl);
        Assert.Equal("st-1", started.State);
        Assert.Equal(600, started.ExpiresInSecs);

        await Client.StartProviderLinkAsync(
            ConfigId, "https://app.example/cb", Sensitive.Of(Password), Sensitive.Of(InvitationToken));
        Assert.Equal(
            new[] { StepUpKey, "federation_config_id", "invitation_token", "redirect_uri" },
            start.Last.Keys());

        await Client.CompleteProviderLinkAsync("st-1", Sensitive.Of(Code));
        Assert.Equal(new[] { "code", "state" }, complete.Last.Keys());

        await Client.UnlinkProviderAsync(LinkId, Sensitive.Of(Password));
        Assert.Equal("DELETE", unlink.Last.Method);
        Assert.Equal(new[] { StepUpKey }, unlink.Last.Keys());
        Assert.Equal(Password, unlink.Last.Json().GetProperty(StepUpKey).GetString());
        Assert.StartsWith("application/json", unlink.Last.ContentType, StringComparison.Ordinal);
    }

    // ------------------------------------------------------------------ §38.5 link_result_decoded

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task LinkResultDecoded(bool already)
    {
        Mount("POST", LinkBase + "/complete", 200, ResultJson(already));

        ProviderLinkResult result = await Client.CompleteProviderLinkAsync("s", Sensitive.Of(Code));

        Assert.Equal(already, result.AlreadyLinked);
        Assert.Equal("alice@gmail.example", result.Link.ExternalAccount);
        Assert.Equal(LinkId, result.Link.Id);
    }

    [Fact]
    public async Task ListDecodesBothArraysAndOpenEnumerations()
    {
        Mount("GET", LinkBase, 200, $$"""
            {"links":[{{LinkJson("****1234")}}],
             "providers":[
              {"id":"{{ConfigId}}","provider_name":"Google","provider_kind":"google","protocol":"oidc",
               "linkable_in_browser":true,"linkable_with_native_token":true},
              {"id":"{{LinkId}}","provider_name":"Future","provider_kind":"a-kind-from-2027","protocol":"quic-auth",
               "linkable_in_browser":false,"linkable_with_native_token":true}]}
            """);

        MyProviderLinks mine = await Client.ListMyProviderLinksAsync();

        Assert.Single(mine.Links);
        Assert.Equal("****1234", mine.Links[0].ExternalAccount);
        Assert.Equal(2, mine.Providers.Count);
        Assert.Equal("a-kind-from-2027", mine.Providers[1].ProviderKind);
        Assert.Equal("quic-auth", mine.Providers[1].Protocol);
        Assert.False(mine.Providers[1].LinkableInBrowser);
    }

    // ------------------------------------------------------------------ §38.5 link_errors_mapped_once

    public static IEnumerable<object[]> ErrorCases() => new[]
    {
        new object[] { 400, typeof(ValidationError) },
        new object[] { 401, typeof(AuthError) },
        new object[] { 403, typeof(AuthzError) },
        new object[] { 404, typeof(NotFoundError) },
        new object[] { 409, typeof(ConflictError) },
        new object[] { 429, typeof(NetworkError) },
    };

    [Theory]
    [MemberData(nameof(ErrorCases))]
    public async Task LinkErrorsMappedOnce(int status, Type expected)
    {
        Route list = Mount("GET", LinkBase, status, """{"message":"no"}""");
        Route start = Mount("POST", LinkBase + "/start", status, """{"message":"no"}""");
        Route complete = Mount("POST", LinkBase + "/complete", status, """{"message":"no"}""");
        Route unlink = Mount("DELETE", $"{LinkBase}/{LinkId}", status, """{"message":"no"}""");
        Route refresh = Mount("POST", "/api/v1/auth/refresh", 200, "{}");

        Exception[] thrown =
        {
            await Record(() => Client.ListMyProviderLinksAsync()),
            await Record(() => Client.StartProviderLinkAsync(ConfigId, "https://a.example/cb", Sensitive.Of(Password))),
            await Record(() => Client.CompleteProviderLinkAsync("s", Sensitive.Of(Code))),
            await Record(() => Client.UnlinkProviderAsync(LinkId, Sensitive.Of(Password))),
        };

        foreach (Exception e in thrown)
        {
            Assert.IsType(expected, e);
        }

        // No §16 retry. A 401 refreshes and replays the list once (§38.1 rule 12); the others are sent once.
        int refreshes = status == 401 ? 1 : 0;
        Assert.Equal(1 + refreshes, list.Calls);
        Assert.Equal(1, start.Calls);
        Assert.Equal(1, complete.Calls);
        Assert.Equal(1, unlink.Calls);
        Assert.Equal(refreshes, refresh.Calls);
    }

    private static async Task<Exception> Record(Func<Task> call)
    {
        try
        {
            await call();
        }
        catch (Exception e)
        {
            return e;
        }

        throw new InvalidOperationException("the call succeeded; an error was expected");
    }

    // ------------------------------------------------------------------ §38.5 link_secrets_not_logged

    [Fact]
    public async Task LinkSecretsNotLogged()
    {
        var events = new List<TelemetryEvent>();
        var options = new AxiamClientOptions
        {
            BaseUrl = new Uri("https://axiam.test"),
            TenantId = TenantSlug,
            TelemetryHook = e => events.Add(e),
        };
        using AxiamClient client = AnonymousClient(options);
        LogIn(client);

        var rendered = new StringBuilder();
        foreach (int status in new[] { 200, 400, 401, 403, 404, 409, 429 })
        {
            Mount("POST", LinkBase + "/start", status,
                status == 200 ? """{"authorize_url":"https://i/a","state":"s","expires_in_secs":1}""" : """{"message":"no"}""");
            Mount("POST", LinkBase + "/complete", status, status == 200 ? ResultJson(false) : """{"message":"no"}""");
            Mount("DELETE", $"{LinkBase}/{LinkId}", status == 200 ? 204 : status, status == 200 ? string.Empty : """{"message":"no"}""");

            try
            {
                rendered.Append(await client.StartProviderLinkAsync(
                    ConfigId, "https://a/cb", Sensitive.Of(Password), Sensitive.Of(InvitationToken)));
                rendered.Append(await client.CompleteProviderLinkAsync("s", Sensitive.Of(Code)));
                await client.UnlinkProviderAsync(LinkId, Sensitive.Of(Password));
            }
            catch (Exception e)
            {
                rendered.Append(e.ToString());
            }

            try
            {
                await client.CompleteProviderLinkAsync("s", Sensitive.Of(Code));
            }
            catch (Exception e)
            {
                rendered.Append(e.ToString());
            }

            try
            {
                await client.UnlinkProviderAsync(LinkId, Sensitive.Of(Password));
            }
            catch (Exception e)
            {
                rendered.Append(e.ToString());
            }
        }

        foreach (TelemetryEvent e in events)
        {
            rendered.Append(e);
        }

        Assert.NotEmpty(events);
        foreach (string secret in new[] { Password, InvitationToken, Code })
        {
            Assert.DoesNotContain(secret, rendered.ToString(), StringComparison.Ordinal);
        }
    }

    // ------------------------------------------------------------------ §27.16 (a) role sources

    [Fact]
    public async Task ListRolesDecodesDirectGroupAndUnknownSources()
    {
        Guid gid = Guid.Parse("66666666-6666-4666-8666-666666666666");
        string role = RoleBody(ExampleId, "r", "d");
        Mount("GET", $"/api/v1/users/{ExampleId}/roles", 200, $$"""
            [{"role":{{role}},"source":"direct"},
             {"role":{{role}},"source":"group","group_id":"{{gid}}","group_name":"Ops"},
             {"role":{{role}},"source":"group"},
             {"role":{{role}},"source":"federated"}]
            """);

        IReadOnlyList<UserRoleAssignment> rows = await Client.Users.ListRolesAsync(ExampleId);

        Assert.Equal(UserRoleSource.Direct, rows[0].Source);
        Assert.Null(rows[0].GroupId);
        Assert.Equal(UserRoleSource.Group, rows[1].Source);
        Assert.Equal(gid, rows[1].GroupId);
        Assert.Equal("Ops", rows[1].GroupName);
        Assert.Equal(UserRoleSource.Group, rows[2].Source);
        Assert.Null(rows[2].GroupId);
        Assert.Null(rows[2].GroupName);
        Assert.Equal(UserRoleSource.Unknown, rows[3].Source);
    }

    // ------------------------------------------------------------------ §27.16 (b) users.update

    [Fact]
    public async Task UpdateSendsCurrentPasswordOnlyWhenGivenAndNeverRendersIt()
    {
        Route route = Mount("PUT", $"/api/v1/users/{ExampleId}", 200, UserBody());

        var withPassword = new UpdateUserRequest { Email = "n@example.com", CurrentPassword = Sensitive.Of(Password) };
        await Client.Users.UpdateAsync(ExampleId, withPassword);
        Assert.Equal(new[] { StepUpKey, "email" }, route.Last.Keys());
        Assert.Equal(Password, route.Last.Json().GetProperty(StepUpKey).GetString());
        Assert.DoesNotContain(Password, withPassword.ToString(), StringComparison.Ordinal);

        await Client.Users.UpdateAsync(ExampleId, new UpdateUserRequest { Email = "n@example.com" });
        Assert.Equal(new[] { "email" }, route.Last.Keys());
    }

    private static string UserBody() => $$"""
        {"id":"{{ExampleId}}","tenant_id":"{{TenantId}}","username":"u","email":"u@example.com",
         "status":"Active","mfa_enabled":false,"email_verified":true,"failed_login_attempts":0,
         "created_at":"2026-12-21T00:00:00Z","updated_at":"2026-12-21T00:00:00Z","is_locked":false,"metadata":false}
        """.Replace("\n", string.Empty, StringComparison.Ordinal);

    // ------------------------------------------------------------------ §27.16 (d) step-up body

    /// <summary>Contract 1.76, §27.1 rule 2: three identifiers are text.</summary>
    [Fact]
    public async Task TextIdentifiersReachTheWireAsOneSegment()
    {
        const string ClientUrl = "https://client.example.test/app?x=1";
        string token = Guid.NewGuid().ToString("N") + "+/=";
        Route totp = Mount("DELETE", $"/api/v1/users/{ExampleId}/mfa-methods/totp", 204, string.Empty);
        Route consent = Mount("DELETE", $"/api/v1/account/consents/oidc-scopes/{Uri.EscapeDataString(ClientUrl)}", 204, string.Empty);
        Route export = Mount("GET", $"/api/v1/account/export/{Uri.EscapeDataString(token)}", 204, string.Empty);

        await Client.Users.DeleteMfaMethodAsync(ExampleId, "totp");
        await Client.Privacy.WithdrawScopeConsentAsync(ClientUrl);
        await Client.Privacy.DownloadExportAsync(token);

        Assert.NotNull(totp.Last);
        Assert.NotNull(consent.Last);
        Assert.NotNull(export.Last);
    }

    /// <summary>The <see cref="Guid"/> signatures of 1.75 still name the same routes.</summary>
    [Fact]
    public async Task TheObsoleteGuidOverloadsStillSend()
    {
        Route totp = Mount("DELETE", $"/api/v1/users/{ExampleId}/mfa-methods/{ExampleId}", 204, string.Empty);
        Route consent = Mount("DELETE", $"/api/v1/account/consents/oidc-scopes/{ExampleId}", 204, string.Empty);
        Route export = Mount("GET", $"/api/v1/account/export/{ExampleId}", 204, string.Empty);

#pragma warning disable CS0618 // the old overloads are what is under test
        await Client.Users.DeleteMfaMethodAsync(ExampleId, ExampleId);
        await Client.Privacy.WithdrawScopeConsentAsync(ExampleId);
        await Client.Privacy.DownloadExportAsync(ExampleId);
#pragma warning restore CS0618

        Assert.NotNull(totp.Last);
        Assert.NotNull(consent.Last);
        Assert.NotNull(export.Last);
    }

    [Fact]
    public async Task DeleteMfaMethodSendsTheStepUpBodyOnlyWhenGiven()
    {
        Guid method = Guid.Parse("77777777-7777-4777-8777-777777777777");
        Route route = Mount("DELETE", $"/api/v1/users/{ExampleId}/mfa-methods/{method}", 204, string.Empty);

        await Client.Users.DeleteMfaMethodAsync(ExampleId, method.ToString());
        Assert.Equal(string.Empty, route.Last.Body);
        Assert.Null(route.Last.ContentType);

        await Client.Users.DeleteMfaMethodAsync(ExampleId, method.ToString(), Sensitive.Of(Password));
        Assert.Equal(new[] { StepUpKey }, route.Last.Keys());
        Assert.Equal(Password, route.Last.Json().GetProperty(StepUpKey).GetString());
        Assert.StartsWith("application/json", route.Last.ContentType, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ResetMfaSendsTheStepUpBodyOnlyWhenGiven()
    {
        Route route = Mount("POST", $"/api/v1/users/{ExampleId}/reset-mfa", 204, string.Empty);

        await Client.Users.ResetMfaAsync(ExampleId);
        Assert.Equal(string.Empty, route.Last.Body);
        Assert.Null(route.Last.ContentType);

        await Client.Users.ResetMfaAsync(ExampleId, Sensitive.Of(Password));
        Assert.Equal(new[] { StepUpKey }, route.Last.Keys());
        Assert.Equal(Password, route.Last.Json().GetProperty(StepUpKey).GetString());
        Assert.StartsWith("application/json", route.Last.ContentType, StringComparison.Ordinal);
    }

    [Fact]
    public async Task AWrongStepUpPasswordIsNotResentBehindARefresh()
    {
        Route route = Mount("POST", $"/api/v1/users/{ExampleId}/reset-mfa", 401, """{"message":"bad"}""");
        Route refresh = Mount("POST", "/api/v1/auth/refresh", 200, "{}");

        await Assert.ThrowsAsync<AuthError>(
            () => Client.Users.ResetMfaAsync(ExampleId, Sensitive.Of(Password)));

        Assert.Equal(1, route.Calls);
        Assert.Equal(0, refresh.Calls);
    }

    // ------------------------------------------------------------------ §27.16 (f) legacy OIDC pair

    [Fact]
    public async Task OidcAuthorizeReturnsStateAndWrapsThePassword()
    {
        Route route = Mount("POST", "/api/v1/federation/oidc/authorize", 200,
            """{"state":"srv-state","url":"https://idp.example/authorize?state=srv-state"}""");
        var body = new OidcAuthorizeRequest
        {
            ConfigId = ConfigId,
            Nonce = "n",
            RedirectUri = "https://app.example/cb",
            CurrentPassword = Sensitive.Of(Password),
        };

        OidcAuthorizeResponse response = await Client.Federation.OidcAuthorizeAsync(body);

        Assert.Equal("srv-state", response.State);
        Assert.Equal(Password, route.Last.Json().GetProperty(StepUpKey).GetString());
        Assert.DoesNotContain(Password, body.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task OidcCallbackDecodesExternalAccount()
    {
        Mount("POST", "/api/v1/federation/oidc/callback", 200, $$"""
            {"external_account":"alice@idp.example","federation_link_id":"{{LinkId}}",
             "newly_provisioned":false,"user_id":"{{ExampleId}}"}
            """);

        OidcCallbackResponse response = await Client.Federation.OidcCallbackAsync(
            new OidcCallbackRequest { Code = "c", ConfigId = ConfigId, Nonce = "n", RedirectUri = "https://app.example/cb", State = "s" });

        Assert.Equal("alice@idp.example", response.ExternalAccount);
        Assert.False(response.NewlyProvisioned);
    }

    // ------------------------------------------------------------------ lock reports

    [Fact]
    public async Task ResolveLockReportSendsTheOutcomeAndDecodesTheResponse()
    {
        Guid reportId = Guid.Parse("88888888-8888-4888-8888-888888888888");
        Route route = Mount("POST", $"/api/v1/account-lock-reports/{reportId}/unlock", 200, $$"""
            {"report":{"id":"{{reportId}}","tenant_id":"{{TenantId}}","user_id":"{{ExampleId}}",
              "change_id":"{{ExampleId}}","old_email":"a@example.com","new_email":"b@example.com",
              "changed_at":"2026-12-20T00:00:00Z","reported_at":"2026-12-20T01:00:00Z",
              "status":"a-future-status","previous_address_restored":true,"lock_incomplete":false,
              "outcome":"a-future-outcome"},
             "account_status":"Active","password_reset_sent":true}
            """);

        UnlockResponse response = await Client.Users.ResolveLockReportAsync(
            reportId, new UnlockRequest { Outcome = UnlockOutcome.RestorePrevious });

        Assert.Equal(new[] { "outcome" }, route.Last.Keys());
        Assert.Equal("restore_previous", route.Last.Json().GetProperty("outcome").GetString());
        Assert.True(response.PasswordResetSent);
        Assert.Equal(AccountLockReportStatus.Unknown, response.Report.Status);
        Assert.Equal(UnlockOutcome.Unknown, response.Report.Outcome);

        await Client.Users.ResolveLockReportAsync(
            reportId, new UnlockRequest { Outcome = UnlockOutcome.RejectReport, ResolutionNote = "n" });
        Assert.Equal(new[] { "outcome", "resolution_note" }, route.Last.Keys());
        Assert.Equal("reject_report", route.Last.Json().GetProperty("outcome").GetString());
    }

    // ------------------------------------------------------------------ mfa_confirm / webauthn finish

    [Fact]
    public async Task MfaConfirmSendsCurrentPasswordOnlyWhenGiven()
    {
        Route route = Mount("POST", "/api/v1/auth/mfa/confirm", 200, """{"mfa_enabled":true}""");

        Assert.True(await Client.MfaConfirmAsync(Totp()));
        Assert.Equal(new[] { "totp_code" }, route.Last.Keys());

        Assert.True(await Client.MfaConfirmAsync(Totp(), Sensitive.Of(Password)));
        Assert.Equal(new[] { StepUpKey, "totp_code" }, route.Last.Keys());
        Assert.Equal(Password, route.Last.Json().GetProperty(StepUpKey).GetString());
    }

    [Fact]
    public async Task MfaConfirmWithAWrongPasswordIsNotResent()
    {
        Route route = Mount("POST", "/api/v1/auth/mfa/confirm", 401, """{"message":"bad"}""");
        Route refresh = Mount("POST", "/api/v1/auth/refresh", 200, "{}");

        await Assert.ThrowsAsync<AuthError>(() => Client.MfaConfirmAsync(Totp(), Sensitive.Of(Password)));

        Assert.Equal(1, route.Calls);
        Assert.Equal(0, refresh.Calls);
    }

    [Fact]
    public async Task WebauthnRegisterFinishSendsCurrentPasswordOnlyWhenGiven()
    {
        Route route = Mount("POST", "/api/v1/auth/webauthn/register/finish", 201, $$"""
            {"id":"{{ExampleId}}","credential_id":"cid","name":"k","credential_type":"passkey",
             "created_at":"2026-12-21T00:00:00Z","last_used_at":null}
            """);
        const string Response = """{"id":"x","type":"public-key"}""";

        await Client.WebauthnRegisterFinishAsync(Sensitive.Of(Fixture("state")), "k", Response);
        Assert.Equal(new[] { "credential_name", "response", "state_token" }, route.Last.Keys());

        await Client.WebauthnRegisterFinishAsync(
            Sensitive.Of(Fixture("state")), "k", Response, Sensitive.Of(Password));
        Assert.Equal(
            new[] { "credential_name", StepUpKey, "response", "state_token" }, route.Last.Keys());
        Assert.Equal(Password, route.Last.Json().GetProperty(StepUpKey).GetString());
    }
}

/// <summary>
/// &#167;38.5 <c>link_start_and_complete_share_cookie_jar</c>: the binding cookie the start sets is
/// presented on the completion, over a REAL loopback server and the public constructor's
/// real <see cref="HttpClientHandler"/>/<see cref="CookieContainer"/> — a fake transport sits
/// above the layer where the jar attaches cookies and would prove nothing.
/// </summary>
[Trait("Category", "Fast")]
public sealed class ProviderLinkCookieJarTests
{
    [Fact]
    public async Task LinkStartAndCompleteShareCookieJar()
    {
        string binding = new('B', 43);
        using var listener = new HttpListener();
        string prefix = $"http://127.0.0.1:{FreePort()}/";
        listener.Prefixes.Add(prefix);
        listener.Start();

        var completionCookies = new List<string?>();
        Task server = Task.Run(async () =>
        {
            for (int i = 0; i < 2; i++)
            {
                HttpListenerContext ctx = await listener.GetContextAsync();
                string body;
                if (ctx.Request.Url!.AbsolutePath.EndsWith("/start", StringComparison.Ordinal))
                {
                    ctx.Response.AddHeader(
                        "Set-Cookie", $"__Host-axiam_fed_bind={binding}; Path=/; HttpOnly; SameSite=Strict");
                    body = """{"authorize_url":"https://idp.example/a","state":"s1","expires_in_secs":600}""";
                }
                else
                {
                    completionCookies.Add(ctx.Request.Headers["Cookie"]);
                    body = """
                        {"link":{"id":"55555555-5555-4555-8555-555555555555",
                         "federation_config_id":"44444444-4444-4444-8444-444444444444",
                         "provider_name":"G","provider_kind":"google","external_account":"a@b.example",
                         "created_at":"2026-12-21T10:00:00Z"},"already_linked":false}
                        """;
                }

                byte[] bytes = Encoding.UTF8.GetBytes(body);
                ctx.Response.ContentType = "application/json";
                ctx.Response.ContentLength64 = bytes.Length;
                await ctx.Response.OutputStream.WriteAsync(bytes);
                ctx.Response.OutputStream.Close();
            }
        });

        try
        {
            const string Tenant = "22222222-2222-2222-2222-222222222222";
            var options = new AxiamClientOptions { BaseUrl = new Uri(prefix), TenantId = Tenant };
            using var client = new AxiamClient(new Uri(prefix), Tenant, options);
            FieldInfo jar = typeof(AxiamClient).GetField("_cookieContainer", BindingFlags.NonPublic | BindingFlags.Instance)!;
            ((CookieContainer)jar.GetValue(client)!).Add(new Uri(prefix), new Cookie("axiam_access", "a.b.c"));

            await client.StartProviderLinkAsync(
                Guid.Parse("44444444-4444-4444-8444-444444444444"), "https://app.example/cb", Sensitive.Of(Contract174Tests.Fixture("pw")));
            ProviderLinkResult result = await client.CompleteProviderLinkAsync("s1", Sensitive.Of(Contract174Tests.Fixture("code")));
            await server;

            Assert.Equal("a@b.example", result.Link.ExternalAccount);
            Assert.Single(completionCookies);
            Assert.Contains($"__Host-axiam_fed_bind={binding}", completionCookies[0], StringComparison.Ordinal);
        }
        finally
        {
            listener.Stop();
            listener.Close();
        }
    }

    private static int FreePort()
    {
        using var socket = new System.Net.Sockets.Socket(
            System.Net.Sockets.AddressFamily.InterNetwork,
            System.Net.Sockets.SocketType.Stream,
            System.Net.Sockets.ProtocolType.Tcp);
        socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        return ((IPEndPoint)socket.LocalEndPoint!).Port;
    }
}
