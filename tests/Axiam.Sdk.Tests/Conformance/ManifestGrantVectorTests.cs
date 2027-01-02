using System.Text.Json;
using Axiam.Sdk.Management;
using Axiam.Sdk.Tests.Management;
using Xunit;

namespace Axiam.Sdk.Tests.Conformance;

/// <summary>The <c>manifest_grants</c> group (CONTRACT.md &#167;27.6.1 item 5).</summary>
public sealed class ManifestGrantVectorTests : ManagementTestBase
{
    private const string Docs = "a1111111-1111-4111-8111-111111111111";
    private const string Stamps = "\"created_at\":\"2027-01-01T00:00:00Z\",\"updated_at\":\"2027-01-01T00:00:00Z\"";

    public static TheoryData<string> CaseNames => Vectors.Names("manifest_grants");

    [Theory]
    [MemberData(nameof(CaseNames))]
    public async Task Vector(string name)
    {
        JsonElement group = Vectors.Group("manifest_grants");
        JsonElement c = Vectors.Case("manifest_grants", name);
        string roleId = group.GetProperty("role_id").GetString()!;
        string permissionId = group.GetProperty("permission_id").GetString()!;
        JsonElement scopes = group.GetProperty("scopes");
        JsonElement[] expected = c.GetProperty("requests").EnumerateArray().ToArray();

        MountTenant(roleId, permissionId, scopes, c.GetProperty("held"));
        var sent = new List<(string Method, string Path, string Body)>();
        string grants = $"/api/v1/roles/{roleId}/permissions";
        foreach ((string method, string path) in new[] { ("DELETE", $"{grants}/{permissionId}"), ("POST", grants) })
        {
            JsonElement? answer = expected.Where(r => r.GetProperty("method").GetString() == method)
                .Select(r => (JsonElement?)r.GetProperty("answer")).FirstOrDefault();
            int status = answer?.GetInt32() ?? 204;
            string body = status switch
            {
                404 => """{"error":"not_found","message":"Resource not found"}""",
                403 => """{"error":"authorization_denied","message":"refused"}""",
                _ => string.Empty,
            };
            MountDynamic(method, path, status, recorded =>
            {
                sent.Add((recorded.Method, recorded.Path, recorded.Body));
                return body;
            });
        }

        ManagementManifest manifest = Manifest(c.GetProperty("stated"));
        ManagementPlan plan = await Client.Management.Manifest.PlanAsync(manifest);
        PlanChange planned = c.GetProperty("plan").GetString() switch
        {
            "NoChange" => PlanChange.NoChange,
            "Create" => PlanChange.Create,
            "Update" => PlanChange.Update,
            var other => throw new InvalidOperationException($"unknown plan value '{other}'"),
        };
        Assert.Equal(planned, Assert.Single(plan.Actions, a => a.Target == PlanTarget.RoleGrant).Change);

        ApplyReport report = await Client.Management.Manifest.ApplyAsync(manifest);

        Assert.Equal(expected.Length, sent.Count);
        for (int i = 0; i < expected.Length; i++)
        {
            Assert.Equal(expected[i].GetProperty("method").GetString(), sent[i].Method);
            Assert.Equal(expected[i].GetProperty("path").GetString(), sent[i].Path);
            if (!expected[i].TryGetProperty("body", out JsonElement wanted))
            {
                continue;
            }

            JsonElement got = JsonElement.Parse(sent[i].Body);
            Assert.Equal(wanted.GetProperty("permission_id").GetString(), got.GetProperty("permission_id").GetString());
            Assert.Equal(wanted.GetProperty("effect").GetString(), Effect(got));
            Assert.Equal(ScopeIds(wanted), ScopeIds(got));
        }

        switch (c.GetProperty("role_holds").GetString())
        {
            case "stated":
            case "held" when planned == PlanChange.NoChange:
                Assert.True(report.IsComplete, report.Failure?.Outcome.Message);
                break;
            case "held":
            case "neither":
                Assert.False(report.IsComplete);
                break;
            case var other:
                throw new InvalidOperationException($"unknown role_holds value '{other}'");
        }

        bool neither = c.GetProperty("role_holds").GetString() == "neither";
        Assert.Equal(neither, report.Steps.Any(st => st.Outcome.HoldsNeitherGrant == true));
    }

    [Fact]
    public async Task AnApplyCancelledDuringTheRevokeStillGrants()
    {
        JsonElement group = Vectors.Group("manifest_grants");
        string roleId = group.GetProperty("role_id").GetString()!;
        string permissionId = group.GetProperty("permission_id").GetString()!;
        MountTenant(roleId, permissionId, group.GetProperty("scopes"),
            JsonElement.Parse("""{"effect":"allow","scope_ids":[]}"""));
        using var caller = new CancellationTokenSource();
        MountDynamic("DELETE", $"/api/v1/roles/{roleId}/permissions/{permissionId}", 204, _ =>
        {
            caller.Cancel();
            return string.Empty;
        });
        Route grant = Mount("POST", $"/api/v1/roles/{roleId}/permissions", 204, string.Empty);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Client.Management.Manifest.ApplyAsync(
            Manifest(JsonElement.Parse("""{"effect":"deny"}""")), caller.Token));

        Assert.Equal(1, grant.Calls);
    }

    private static string Effect(JsonElement grant) =>
        grant.TryGetProperty("effect", out JsonElement e) ? e.GetString()! : "allow";

    private static string[] ScopeIds(JsonElement grant) =>
        grant.TryGetProperty("scope_ids", out JsonElement ids)
            ? ids.EnumerateArray().Select(i => i.GetString()!).Order(StringComparer.Ordinal).ToArray()
            : [];

    private static ManagementManifest Manifest(JsonElement stated)
    {
        string? effect = stated.TryGetProperty("effect", out JsonElement e) ? e.GetString() : null;
        string[]? scopeKeys = stated.TryGetProperty("scopes", out JsonElement s)
            ? s.EnumerateArray().Select(k => k.GetString()!).ToArray()
            : null;
        return new ManagementManifest
        {
            Resources = [new("docs", "documents", "collection", Scopes:
                [new("read", "read", "Read"), new("write", "write", "Write")])],
            Permissions = [new("p", "document:read", "Read")],
            Roles = [new("editor", "Editor", "Edits documents", Grants: [new("p", effect, scopeKeys)])],
        };
    }

    private void MountTenant(string roleId, string permissionId, JsonElement scopeIds, JsonElement held)
    {
        static string Page(params string[] items) =>
            $$"""{"items":[{{string.Join(",", items)}}],"total":{{items.Length}},"offset":0,"limit":50}""";
        string permission =
            $$"""{"id":"{{permissionId}}","tenant_id":"{{TenantId}}","action":"document:read","description":"Read",{{Stamps}}}""";
        string scopeRows = string.Join(",", new[] { ("read", "Read"), ("write", "Write") }.Select(s =>
            $$"""{"id":"{{scopeIds.GetProperty(s.Item1).GetString()}}","name":"{{s.Item1}}","description":"{{s.Item2}}","resource_id":"{{Docs}}","tenant_id":"{{TenantId}}",{{Stamps}}}"""));

        Mount("GET", "/api/v1/resources", 200, Page(
            $$"""{"id":"{{Docs}}","tenant_id":"{{TenantId}}","name":"documents","resource_type":"collection","parent_id":null,"metadata":{},{{Stamps}}}"""));
        Mount("GET", $"/api/v1/resources/{Docs}/scopes", 200, $"[{scopeRows}]");
        Mount("GET", "/api/v1/permissions", 200, Page(permission));
        Mount("GET", "/api/v1/roles", 200, Page(
            $$"""{"id":"{{roleId}}","tenant_id":"{{TenantId}}","name":"Editor","description":"Edits documents","is_global":false,{{Stamps}}}"""));
        Mount("GET", "/api/v1/groups", 200, Page());
        Mount("GET", "/api/v1/users", 200, Page());
        Mount("GET", $"/api/v1/roles/{roleId}/permissions", 200, held.ValueKind == JsonValueKind.Null
            ? "[]"
            : $$"""[{"effect":"{{held.GetProperty("effect").GetString()}}","permission":{{permission}},"scope_ids":{{held.GetProperty("scope_ids").GetRawText()}},"scopes":[]}]""");
    }
}
