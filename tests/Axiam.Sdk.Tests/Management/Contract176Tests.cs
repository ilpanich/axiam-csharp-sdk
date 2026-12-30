using System.Text.Json;
using Axiam.Sdk;
using Axiam.Sdk.Management;
using Axiam.Sdk.Management.Models;
using Xunit;

namespace Axiam.Sdk.Tests.Management;

/// <summary>CONTRACT.md &#167;34.20 (contract 1.76): the management-surface clauses.</summary>
public sealed class Contract176Tests : ManagementTestBase
{
    private const string Now = "2026-12-30T00:00:00Z";

    private static string Templates => $"/api/v1/organizations/{OrgId}/email-templates";

    private static string View(string kind, string source) =>
        $$"""{"kind":"{{kind}}","source":"{{source}}","subject":"s","html_body":"h","text_body":"t","placeholders":[],"required_placeholders":[]}""";

    [Fact]
    public async Task TheClientsOwnAccessorReachesTheSameRoute()
    {
        Mount("GET", Templates, 200, $"[{View("activation", "tenant")}]");

        IReadOnlyList<EmailTemplateView> direct = await Client.EmailTemplates.ListOrgAsync();
        IReadOnlyList<EmailTemplateView> aggregated = await Client.Management.EmailTemplates.ListOrgAsync();

        Assert.Equal(TemplateKind.Activation, Assert.Single(direct).Kind);
        Assert.Equal(TemplateKind.Activation, Assert.Single(aggregated).Kind);
        Assert.Equal(2, TotalCalls());
    }

    [Fact]
    public async Task ATemplateKindStaysOnePathSegment()
    {
        await Assert.ThrowsAnyAsync<Exception>(
            () => Client.Management.EmailTemplates.GetOrgAsync("a/../b?c#d"));

        // Retried as a GET; every attempt reached the same one route.
        Assert.Equal($"GET {Templates}/a%2F..%2Fb%3Fc%23d", Assert.Single(Unmatched().Distinct()));
    }

    [Theory]
    [InlineData("")]
    [InlineData(".")]
    [InlineData("..")]
    [InlineData(null)]
    public async Task AKindThatWouldNameAnotherRouteIsRefusedBeforeTheWire(string? kind)
    {
        var api = Client.Management.EmailTemplates;
        var body = new SetEmailTemplateRequest { Subject = "s", HtmlBody = "h", TextBody = "t" };
        Func<Task>[] calls =
        [
            () => api.GetOrgAsync(kind!), () => api.SetOrgAsync(kind!, body), () => api.DeleteOrgAsync(kind!),
            () => api.GetTenantAsync(kind!), () => api.SetTenantAsync(kind!, body), () => api.DeleteTenantAsync(kind!),
        ];

        foreach (Func<Task> call in calls)
        {
            ValidationError refused = await Assert.ThrowsAsync<ValidationError>(call);
            Assert.Contains("kind", refused.Message, StringComparison.Ordinal);
        }

        Assert.Equal(0, TotalCalls());
    }

    [Fact]
    public async Task AnUnknownKindOrSourceDoesNotFailTheList()
    {
        Mount("GET", Templates, 200, $"[{View("activation", "tenant")},{View("later_kind", "later_source")}]");

        IReadOnlyList<EmailTemplateView> listed = await Client.Management.EmailTemplates.ListOrgAsync();

        Assert.Equal(TemplateKind.Activation, listed[0].Kind);
        Assert.Equal(TemplateKind.Unknown, listed[1].Kind);
        Assert.Equal(TemplateSource.Unknown, listed[1].Source);
    }

    [Fact]
    public async Task TheConsentClientQueryLeavesOutAnAbsentRedirectUri()
    {
        Route route = Mount("GET", "/api/v1/account/consents/oidc-client", 200,
            """{"client_id":"oa_x","name":"App","redirect_origins":[],"verified":false}""");

        await Client.Management.Privacy.GetOidcConsentClientAsync("oa_x");

        Assert.Equal(["client_id"], route.Last.Query.Keys);
    }

    private static string Report(string extra) =>
        $$"""{"id":"{{ExampleId}}","tenant_id":"{{TenantId}}","user_id":"{{ExampleId}}","change_id":"{{ExampleId}}","old_email":"old@example.test","new_email":"new@example.test","current_email":"now@example.test","changed_at":"{{Now}}","reported_at":"{{Now}}","status":"open","lock_incomplete":false,"previous_address_restored":true{{extra}}}""";

    [Fact]
    public async Task ALockReportNeverPrintsAnAddress()
    {
        Mount("GET", $"/api/v1/account-lock-reports/{ExampleId}", 200, Report(
            $$""","address_history":[{"changed_at":"{{Now}}","old_email":"older@example.test","new_email":"old@example.test"}]"""));

        AccountLockReport report = await Client.Management.Users.GetLockReportAsync(ExampleId);

        Assert.Single(report.AddressHistory!);
        Assert.DoesNotContain("@", report.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("@", report.AddressHistory![0].ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task AnAbsentAddressHistoryReadsAsEmpty()
    {
        Mount("GET", $"/api/v1/account-lock-reports/{ExampleId}", 200, Report(string.Empty));

        AccountLockReport report = await Client.Management.Users.GetLockReportAsync(ExampleId);

        Assert.Empty(report.AddressHistory!);
    }

    private static string Directory(string extra) =>
        $$"""{"id":"{{ExampleId}}","tenant_id":"{{TenantId}}","base_dn":"dc=x","bind_dn":"cn=b","created_at":"{{Now}}","updated_at":"{{Now}}","enabled":true,"group_mappings":[],"group_member_attribute":"member","group_nesting_depth":1,"jit_provisioning":false,"kind":"open_ldap","start_tls":false,"sync_interval_secs":60,"trust_anchors_pem":[],"url":"ldaps://d.test","user_attribute_map":{"username":"uid","email":"mail","external_id":"entryUUID","display_name":"cn"},"user_filter":"(uid={username})"{{extra}}}""";

    [Fact]
    public async Task TheDirectoryGracePeriodIsSentOnlyWhenStated()
    {
        Route put = Mount("PUT", "/api/v1/tenants/" + TenantId + "/directory", 200, Directory(string.Empty));
        Route patch = Mount("PATCH", "/api/v1/tenants/" + TenantId + "/directory", 200, Directory(string.Empty));

        DirectoryConfig set = await Client.Management.Directory.SetAsync(new SetDirectoryConfig
        {
            BaseDn = "dc=x", BindDn = "cn=b", Enabled = true, Kind = DirectoryKind.OpenLdap,
            StartTls = false, Url = "ldaps://d.test", UserFilter = "(uid={username})",
        });
        await Client.Management.Directory.UpdateAsync(new UpdateDirectoryConfig { LinkDeletionGraceDays = 0 });

        Assert.Null(set.LinkDeletionGraceDays);
        Assert.DoesNotContain("link_deletion_grace_days", put.Last.Keys());
        Assert.Equal(0, patch.Last.Json().GetProperty("link_deletion_grace_days").GetInt32());
    }

    [Theory]
    [InlineData("", null)]
    [InlineData(""","algorithm":"SOME-LATER-ALG" """, "SOME-LATER-ALG")]
    public async Task APasskeyAlgorithmIsOptionalAndOpen(string extra, string? expected)
    {
        Mount("GET", $"/api/v1/users/{ExampleId}/mfa-methods", 200,
            $$"""[{"method_id":"{{ExampleId}}","method_type":"webauthn","name":"k","created_at":"{{Now}}"{{extra}}}]""");

        var methods = await Client.Management.Users.ListMfaMethodsAsync(ExampleId);

        Assert.Equal(expected, Assert.Single(methods).Algorithm);
    }
}
