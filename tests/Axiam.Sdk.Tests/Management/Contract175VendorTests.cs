using System.Text.Json;
using System.Text.Json.Nodes;
using Axiam.Sdk.Management;
using Axiam.Sdk.Management.Models;
using Xunit;

namespace Axiam.Sdk.Tests.Management;

/// <summary>
/// Contract 1.75, final spec: revoking a registration token (H-063), the status an account had
/// before a lock report, and the decoding of a body from a server up to 1.7.1.
/// </summary>
public sealed class Contract175VendorTests : ManagementTestBase
{
    private const string Tokens = "/api/v1/oauth2-clients/registration-tokens";
    private const string Configs = "/api/v1/federation-configs";

    [Fact]
    public async Task ARegistrationTokenIsRevoked()
    {
        Route route = Mount("DELETE", $"{Tokens}/{ExampleId}", 204, "");
        await Client.Management.Oauth2Clients.RevokeRegistrationTokenAsync(ExampleId);
        Assert.Equal(1, route.Calls);
    }

    [Fact]
    public async Task AUsedRegistrationTokenIsAConflictSentOnce()
    {
        Route route = Mount("DELETE", $"{Tokens}/{ExampleId}", 409,
            """{"error":"conflict","message":"The token has already been used"}""");
        await Assert.ThrowsAsync<ConflictError>(
            () => Client.Management.Oauth2Clients.RevokeRegistrationTokenAsync(ExampleId));
        Assert.Equal(1, route.Calls);
    }

    [Fact]
    public async Task ARevokedTokenListsWhenItWasRevoked()
    {
        Mount("GET", Tokens, 200,
            $$"""[{"id":"{{ExampleId}}","tenant_id":"{{TenantId}}","name":"ci","created_by":"{{ExampleId}}","expires_at":"2026-12-28T00:00:00Z","created_at":"2026-12-27T00:00:00Z","revoked_at":"2026-12-27T01:00:00Z"}]""");
        var tokens = await Client.Management.Oauth2Clients.ListRegistrationTokensAsync();
        Assert.Equal(new DateTimeOffset(2026, 12, 27, 1, 0, 0, TimeSpan.Zero), tokens[0].RevokedAt);
    }

    [Fact]
    public void ALockReportSaysTheStatusTheAccountHad()
    {
        var report = new JsonObject
        {
            ["id"] = ExampleId.ToString(),
            ["tenant_id"] = TenantId.ToString(),
            ["user_id"] = ExampleId.ToString(),
            ["status"] = "open",
            ["change_id"] = ExampleId.ToString(),
            ["changed_at"] = "2026-12-27T00:00:00Z",
            ["reported_at"] = "2026-12-27T00:00:00Z",
            ["old_email"] = "a@example.test",
            ["new_email"] = "b@example.test",
            ["previous_address_restored"] = true,
            ["email_restored"] = true,
            ["lock_incomplete"] = false,
        };
        Assert.Null(JsonSerializer.Deserialize<AccountLockReport>(report.ToJsonString())!.PreviousStatus);

        report["previous_status"] = "PendingVerification";
        Assert.Equal(UserStatus.PendingVerification,
            JsonSerializer.Deserialize<AccountLockReport>(report.ToJsonString())!.PreviousStatus);
    }

    [Fact]
    public async Task AFederationListingFromAServerUpTo171Decodes()
    {
        const string config = """
            {"id":"11111111-1111-4111-8111-111111111111","tenant_id":"11111111-1111-4111-8111-111111111111",
             "provider":"corp-idp","protocol":"Saml","provider_kind":"saml","client_id":"axiam","enabled":true,
             "attribute_map":null,"allow_tenant_inheritance":false,"scopes":[],"effective_scopes":[],
             "allowed_issuer_tenants":[],"allowed_algorithms":[],"mints_client_secret":false,"pkce_required":false,
             "has_bundled_mark":false,"native_login":{"enabled":false,"client_ids":[],"max_token_age_secs":300},
             "token_exchange":{"enabled":false,"accepted_audiences":[],"max_token_age_secs":300,"scope_map":{},"subject_mapping":"email"},
             "created_at":"2026-10-05T00:00:00Z","updated_at":"2026-10-05T00:00:00Z"}
            """;
        Mount("GET", Configs, 200, $$"""{"items":[{{config}}],"total":1,"offset":0,"limit":50}""");

        var page = await Client.Management.Federation.ListConfigsAsync();
        FederationConfigResponse got = Assert.Single(page.Items);
        Assert.False(got.ManagesAccounts);
        Assert.Empty(got.TokenExchange.AllowedClientIds);
        Assert.False(got.TokenExchange.SingleUse);
    }

    [Fact]
    public async Task AnUnknownRegistrationTokenIsNotFound()
    {
        Mount("DELETE", $"{Tokens}/{ExampleId}", 404, """{"error":"not_found","message":"Resource not found"}""");
        await Assert.ThrowsAsync<NotFoundError>(
            () => Client.Management.Oauth2Clients.RevokeRegistrationTokenAsync(ExampleId));
    }

    /// <summary>§27.9: against a server that puts at most 200 rows on a page, the walk skips none.</summary>
    [Fact]
    public async Task TheWalkAdvancesByTheRowsReceived()
    {
        var offsets = new List<int>();
        MountDynamic("GET", "/api/v1/users", 200, recorded =>
        {
            int offset = int.Parse(
                recorded.Query.GetValueOrDefault("offset", "0"), System.Globalization.CultureInfo.InvariantCulture);
            offsets.Add(offset);
            IEnumerable<string> items = Enumerable.Range(offset, Math.Max(0, Math.Min(200, 450 - offset))).Select(i =>
                $$"""{"id":"{{i:D8}}-0000-4000-8000-000000000000","tenant_id":"{{TenantId}}","username":"u{{i}}","email":"u{{i}}@example.test","email_verified":true,"failed_login_attempts":0,"is_locked":false,"metadata":{},"mfa_enabled":false,"status":"Active","created_at":"2026-12-27T00:00:00Z","updated_at":"2026-12-27T00:00:00Z"}""");
            return $$"""{"items":[{{string.Join(",", items)}}],"total":450,"offset":{{offset}},"limit":200}""";
        });

        var rows = await Client.Management.Users.ListAllAsync(new PageRequest(0, 500));

        Assert.Equal([0, 200, 400], offsets);
        Assert.Equal(450, rows.Count);
        Assert.Equal(450, rows.Select(row => row.Id).Distinct().Count());
    }
}
