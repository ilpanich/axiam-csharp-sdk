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
}
