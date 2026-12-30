using System.Net;
using System.Net.Http;
using System.Reflection;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Axiam.Sdk.Core;
using Axiam.Sdk.Management;
using Axiam.Sdk.Management.Models;
using Axiam.Sdk.Options;
using Xunit;

namespace Axiam.Sdk.Tests.Management;

/// <summary>
/// CONTRACT.md &#167;27.6.1 (contract 1.51) — resource <c>metadata</c>, two-shape role
/// bindings, and service accounts, for the declarative manifest layer.
/// </summary>
/// <remarks>
/// <para>
/// These run against a small <b>stateful</b> fake of the tenant rather than the
/// fixed-route harness the rest of this directory uses (see
/// <see cref="ManagementTestBase"/>), because the property that matters most here —
/// <c>apply(m)</c> then <c>plan(m)</c> is all <see cref="PlanChange.NoChange"/> (&#167;27.6
/// rule 6) — only means something when the second read sees what the first write did. The
/// fake keeps the server rules the manifest depends on: one assignment per (subject, role),
/// a resource's metadata replaced whole, <c>{}</c> for a resource created with none, and a
/// <c>client_secret</c> returned by <c>create</c> and never again — mirroring
/// axiam-rust-sdk's <c>tests/manifest_additions_test.rs</c> so both SDKs prove the same
/// properties against the same fake shape.
/// </para>
/// </remarks>
[Trait("Category", "Fast")]
public sealed class ManifestAdditionsTests
{
    private static readonly string[] ArrDescription = new[] { "description" };
    private static readonly string[] ArrMetadataResourceType = new[] { "metadata", "resource_type" };
    private static readonly string[] ArrGroupIdResourceId = new[] { "group_id", "resource_id" };
    private static readonly int[] ArrN = new[] { 204, 409 };

    private static readonly Uri Base = new("https://axiam.test");
    private const string TenantSlug = "acme";
    private static readonly Guid TenantId = Guid.Parse("55555555-5555-4555-8555-555555555555");

    // ------------------------------------------------------------------------------
    // Session plumbing (duplicated in miniature from ManagementTestBase, which is
    // built around its own single fixed-route handler and cannot host this one).
    // ------------------------------------------------------------------------------

    private static AxiamClient BuildClient(TenantFake fake, TimeSpan? timeout = null)
    {
        AxiamClient client = AxiamClient.CreateForTesting(
            Base,
            TenantSlug,
            new AxiamClientOptions
            {
                BaseUrl = Base,
                TenantId = TenantSlug,
                RequestTimeout = timeout ?? TimeSpan.FromSeconds(30),
            },
            fake);
        SeedSession(client);
        return client;
    }

    private static void SeedSession(AxiamClient client)
    {
        var payload = new Dictionary<string, object>
        {
            ["sub"] = Guid.NewGuid().ToString(),
            ["org_id"] = Guid.NewGuid().ToString(),
            ["tenant_id"] = TenantId.ToString(),
            ["exp"] = DateTimeOffset.UtcNow.AddMinutes(15).ToUnixTimeSeconds(),
        };
        SeedCookie(client, "axiam_access", Jwt(payload));
    }

    private static string B64Url(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static string Jwt(object payload)
    {
        string header = B64Url(Encoding.UTF8.GetBytes("""{"alg":"none"}"""));
        string body = B64Url(JsonSerializer.SerializeToUtf8Bytes(payload));
        return $"{header}.{body}.unsigned";
    }

    private static void SeedCookie(AxiamClient client, string name, string value)
    {
        FieldInfo field = typeof(AxiamClient)
            .GetField("_cookieContainer", BindingFlags.NonPublic | BindingFlags.Instance)!;
        var container = (System.Net.CookieContainer)field.GetValue(client)!;
        container.Add(Base, new System.Net.Cookie(name, value));
    }

    // ------------------------------------------------------------------------------
    // Request-log helpers, mirroring the Rust reference's writes()/mark()/
    // requests_since()/body()/keys().
    // ------------------------------------------------------------------------------

    private sealed record RecordedRequest(string Method, string Path, string Query, string Body);

    private static List<RecordedRequest> Writes(TenantFake fake) =>
        fake.Requests
            .Where(r => r.Method != "GET" && !r.Path.StartsWith("/api/v1/auth/", StringComparison.Ordinal))
            .ToList();

    private static int Mark(TenantFake fake) => fake.Requests.Count;

    private static List<RecordedRequest> RequestsSince(TenantFake fake, int mark) =>
        fake.Requests.Skip(mark).ToList();

    private static JsonNode? BodyOf(RecordedRequest r) => r.Body.Length == 0 ? null : JsonNode.Parse(r.Body);

    private static List<string> Keys(JsonNode? node) =>
        node!.AsObject().Select(p => p.Key).OrderBy(k => k, StringComparer.Ordinal).ToList();

    /// <summary>
    /// JSON value equality — order-independent for object members, order-sensitive for
    /// array elements. A local twin of <c>ManifestApi.JsonElementDeepEquals</c>, kept
    /// separate so a test never shares the one bug that could hide from both sides.
    /// </summary>
    private static bool JsonEquivalent(JsonNode? node, JsonElement expected)
    {
        using JsonDocument doc = JsonDocument.Parse(node?.ToJsonString() ?? "null");
        return JsonElementEquals(doc.RootElement, expected);
    }

    private static bool JsonElementEquals(JsonElement a, JsonElement b)
    {
        if (a.ValueKind != b.ValueKind)
        {
            return false;
        }

        switch (a.ValueKind)
        {
            case JsonValueKind.Object:
                var ap = a.EnumerateObject().ToDictionary(p => p.Name, p => p.Value, StringComparer.Ordinal);
                var bp = b.EnumerateObject().ToDictionary(p => p.Name, p => p.Value, StringComparer.Ordinal);
                return ap.Count == bp.Count
                       && ap.All(kv => bp.TryGetValue(kv.Key, out JsonElement bv) && JsonElementEquals(kv.Value, bv));
            case JsonValueKind.Array:
                JsonElement[] aa = a.EnumerateArray().ToArray();
                JsonElement[] ba = b.EnumerateArray().ToArray();
                return aa.Length == ba.Length && aa.Zip(ba, JsonElementEquals).All(x => x);
            case JsonValueKind.String:
                return a.GetString() == b.GetString();
            case JsonValueKind.Number:
                return a.GetRawText() == b.GetRawText() || a.GetDouble() == b.GetDouble();
            default:
                return true;
        }
    }

    // ------------------------------------------------------------------------------
    // §27.6.1 item 1 — metadata
    // ------------------------------------------------------------------------------

    /// <summary>
    /// <c>metadata</c> round-trips: apply, then plan, is all <c>NoChange</c>; changing one
    /// key is an <c>Update</c> whose body carries the WHOLE object. This is the regression
    /// test for the "reading metadata as never drifted" mutation named in the port task —
    /// if <c>JsonElementDeepEquals</c> always answered equal, the second Plan below would
    /// wrongly report <c>NoChange</c> instead of <c>Update</c>.
    /// </summary>
    [Fact]
    public async Task MetadataRoundTripsAndAnUpdateSendsTheWholeObject()
    {
        var fake = new TenantFake();
        using AxiamClient client = BuildClient(fake);
        JsonElement first = JsonElement.Parse("""{"region":"eu","floor":3}""");
        ManagementManifest manifest = ManagementManifest.Builder()
            .Resource("site", "site-1", "site", first)
            .Build();

        ApplyReport report = await client.Management.Manifest.ApplyAsync(manifest);
        Assert.True(report.IsComplete, report.Failure?.Outcome.Message);
        RecordedRequest created = Writes(fake)[0];
        Assert.True(JsonEquivalent(BodyOf(created)!["metadata"], first), "sent on Create");
        Assert.True((await client.Management.Manifest.PlanAsync(manifest)).IsConverged, "§27.6 rule 6");

        JsonElement second = JsonElement.Parse("""{"region":"eu","floor":4}""");
        ManagementManifest changed = ManagementManifest.Builder()
            .Resource("site", "site-1", "site", second)
            .Build();
        ManagementPlan plan = await client.Management.Manifest.PlanAsync(changed);
        Assert.Equal(PlanChange.Update, plan.Actions[0].Change);

        int mark = Mark(fake);
        await client.Management.Manifest.ApplyAsync(changed);
        RecordedRequest update = RequestsSince(fake, mark).Single(r => r.Method == "PUT");
        JsonNode? sent = BodyOf(update);
        Assert.Equal(ArrMetadataResourceType, Keys(sent));
        Assert.True(JsonEquivalent(sent!["metadata"], second), "the whole object, never a merge");
        Assert.True((await client.Management.Manifest.PlanAsync(changed)).IsConverged);
    }

    /// <summary>
    /// Exercises every branch of <c>ManifestApi.JsonElementDeepEquals</c> that the
    /// single-key metadata objects above never reach: a value-kind mismatch (string vs.
    /// number), an object with a different key COUNT (not just different values), array
    /// comparison (order-sensitive, unlike object members), and the scalar
    /// true/false/null default arm.
    /// </summary>
    [Fact]
    public async Task MetadataComparisonCoversValueKindMismatchArraysAndScalars()
    {
        var fake = new TenantFake();
        using AxiamClient client = BuildClient(fake);
        fake.SeedResource("kind-mismatch", new JsonObject { ["v"] = JsonValue.Create("1") });
        fake.SeedResource("extra-key", new JsonObject { ["a"] = JsonValue.Create(1) });
        fake.SeedResource("same-array", new JsonObject
        {
            ["tags"] = new JsonArray(JsonValue.Create("a"), JsonValue.Create("b")),
        });
        fake.SeedResource("reordered-array", new JsonObject
        {
            ["tags"] = new JsonArray(JsonValue.Create("a"), JsonValue.Create("b")),
        });
        fake.SeedResource("same-scalars", new JsonObject
        {
            ["on"] = JsonValue.Create(true),
            ["off"] = JsonValue.Create(false),
            ["nothing"] = null,
        });

        ManagementPlan plan = await client.Management.Manifest.PlanAsync(ManagementManifest.Builder()
            // Value-kind mismatch: server has a STRING "1", manifest states a NUMBER 1.
            .Resource("km", "kind-mismatch", "site", JsonElement.Parse("""{"v":1}"""))
            // Same key count is not required for a match to matter — this one differs by
            // an extra key already covered by ManagementManifestTests; here we check the
            // narrower "same value, extra key" shape sends as Update too.
            .Resource("ek", "extra-key", "site", JsonElement.Parse("""{"a":1,"b":2}"""))
            // Arrays: identical order compares equal.
            .Resource("sa", "same-array", "site", JsonElement.Parse("""{"tags":["a","b"]}"""))
            // Arrays: same elements, different order is DRIFT (order-sensitive).
            .Resource("ra", "reordered-array", "site", JsonElement.Parse("""{"tags":["b","a"]}"""))
            // Scalars: true/false/null round-trip as equal via the default arm.
            .Resource("ss", "same-scalars", "site", JsonElement.Parse("""{"on":true,"off":false,"nothing":null}"""))
            .Build());

        Dictionary<string, PlanChange> byKey = plan.Actions
            .Where(a => a.Target == PlanTarget.Resource)
            .ToDictionary(a => a.Key, a => a.Change);
        Assert.Equal(PlanChange.Update, byKey["km"]); // value-kind mismatch is drift
        Assert.Equal(PlanChange.Update, byKey["ek"]); // extra key is drift
        Assert.Equal(PlanChange.NoChange, byKey["sa"]); // identical array is not drift
        Assert.Equal(PlanChange.Update, byKey["ra"]); // reordered array IS drift
        Assert.Equal(PlanChange.NoChange, byKey["ss"]); // true/false/null round-trip
    }

    /// <summary>A stated <c>{}</c> equals what the server stores for none; an unstated
    /// metadata is silent whatever the server holds (&#167;27.6 rule 3).</summary>
    [Fact]
    public async Task AnEmptyOrUnstatedMetadataIsNotDrift()
    {
        var fake = new TenantFake();
        using AxiamClient client = BuildClient(fake);
        fake.SeedResource("bare", new JsonObject());
        fake.SeedResource("rich", new JsonObject { ["hand"] = JsonValue.Create("made") });

        JsonElement emptyMeta = JsonElement.Parse("{}");
        ManagementManifest manifest = ManagementManifest.Builder()
            .Resource("a", "bare", "site", emptyMeta)
            .Resource("b", "rich", "site")
            .Build();

        ManagementPlan plan = await client.Management.Manifest.PlanAsync(manifest);
        Assert.True(plan.IsConverged, "a stated {} and an unstated metadata are not drift");
    }

    // ------------------------------------------------------------------------------
    // §27.6.1 item 2 — two-shape bindings
    // ------------------------------------------------------------------------------

    /// <summary>
    /// A resource-scoped binding with <c>inherit: false</c> sends <c>resource_id</c> and
    /// <c>inherit: false</c>; the same binding inheriting sends NO <c>inherit</c> key. This
    /// is the regression test for the "sending inherit: true explicitly" mutation: a
    /// wire-inherit computation that skipped the <c>inherit ? null : false</c> collapse
    /// would add an <c>inherit</c> key to <c>assigns[1]</c> below.
    /// </summary>
    [Fact]
    public async Task AScopedBindingSendsInheritOnlyWhenFalse()
    {
        var fake = new TenantFake();
        using AxiamClient client = BuildClient(fake);
        ManagementManifest manifest = ManagementManifest.Builder()
            .Resource("site", "site-1", "site")
            .Role("resident", "Resident", "Lives here")
            .Role("guest", "Guest", "Visits")
            .Group("g", "Residents", "All residents")
            .GroupRole("g", "resident", "site", inherit: false)
            .GroupRole("g", "guest", "site")
            .Build();

        ApplyReport report = await client.Management.Manifest.ApplyAsync(manifest);
        Assert.True(report.IsComplete, report.Failure?.Outcome.Message);

        List<JsonNode?> assigns = Writes(fake)
            .Where(r => r.Path.StartsWith("/api/v1/roles/", StringComparison.Ordinal)
                        && r.Path.EndsWith("/groups", StringComparison.Ordinal))
            .Select(BodyOf)
            .ToList();
        Assert.Equal(2, assigns.Count);
        Assert.False(assigns[0]!["inherit"]!.GetValue<bool>());
        Assert.NotNull(assigns[0]!["resource_id"]);
        Assert.Equal(ArrGroupIdResourceId, Keys(assigns[1]));
        Assert.True((await client.Management.Manifest.PlanAsync(manifest)).IsConverged);
    }

    /// <summary>
    /// A changed <c>inherit</c> is unassign then assign on the same resource, and the server
    /// binding's <c>tenant_scope</c> survives the change.
    /// </summary>
    [Fact]
    public async Task AChangedInheritIsUnassignThenAssignAndKeepsTenantScope()
    {
        var fake = new TenantFake();
        using AxiamClient client = BuildClient(fake);
        Guid oldSite = fake.SeedResource("site-1");
        Guid role = fake.SeedRole("Concierge", isGlobal: false);
        Guid user = fake.SeedUser("ann");
        Guid scope = Guid.NewGuid();
        fake.SeedAssignment(new Assignment("users", role, user, oldSite, true, new[] { scope }));

        ManagementManifest manifest = ManagementManifest.Builder()
            .Resource("s1", "site-1", "site")
            .Role("concierge", "Concierge", "Concierge")
            .User("ann", "ann", "ann@example.test")
            .AssignRole("ann", "concierge", "s1", inherit: false)
            .Build();

        ManagementPlan plan = await client.Management.Manifest.PlanAsync(manifest);
        PlannedAction binding = plan.Actions.Single(a => a.Target == PlanTarget.UserRole);
        Assert.Equal(PlanChange.Update, binding.Change);

        int mark = Mark(fake);
        ApplyReport report = await client.Management.Manifest.ApplyAsync(manifest);
        Assert.True(report.IsComplete, report.Failure?.Outcome.Message);
        List<RecordedRequest> sent = RequestsSince(fake, mark).Where(r => r.Method != "GET").ToList();

        Assert.Equal(2, sent.Count);
        Assert.Equal("DELETE", sent[0].Method);
        Assert.Contains(oldSite.ToString(), sent[0].Query, StringComparison.Ordinal);
        Assert.Equal("POST", sent[1].Method);
        JsonNode? assignBody = BodyOf(sent[1]);
        Assert.Equal(
            new[] { scope.ToString() },
            assignBody!["tenant_scope"]!.AsArray().Select(t => t!.GetValue<string>()).ToArray());

        Assert.True((await client.Management.Manifest.PlanAsync(manifest)).IsConverged);
    }

    /// <summary>
    /// When the re-assignment fails, the previous binding is assigned again and the
    /// outcome names whether that restore succeeded. This is the regression test for the
    /// "skipping restore-on-failed-assign" mutation — an assign-half catch clause that
    /// rethrew instead of restoring would leave the subject holding neither binding, and
    /// the assertions on <c>held</c> below would fail.
    /// </summary>
    [Fact]
    public async Task AFailedReassignmentRestoresThePreviousBinding()
    {
        var fake = new TenantFake();
        using AxiamClient client = BuildClient(fake);
        Guid oldSite = fake.SeedResource("site-1");
        Guid role = fake.SeedRole("Concierge", isGlobal: false);
        Guid user = fake.SeedUser("ann");
        Guid scope = Guid.NewGuid();
        fake.SeedAssignment(new Assignment("users", role, user, oldSite, false, new[] { scope }));
        fake.RefuseNextAssigns = 1;

        ManagementManifest manifest = ManagementManifest.Builder()
            .Resource("s1", "site-1", "site")
            .Role("concierge", "Concierge", "Concierge")
            .User("ann", "ann", "ann@example.test")
            .AssignRole("ann", "concierge", "s1")
            .Build();

        ApplyReport report = await client.Management.Manifest.ApplyAsync(manifest);

        AppliedStep step = report.Steps.Single(s => s.Action.Target == PlanTarget.UserRole);
        Assert.Equal(ApplyStatus.Failed, step.Outcome.Status);
        Assert.Contains("refuses", step.Outcome.Message, StringComparison.Ordinal);
        Assert.Equal(true, step.Outcome.RestoreSucceeded);
        Assert.Null(step.Outcome.RestoreError); // N6.3 twin: no restore error when the restore succeeded
        Assert.False(report.IsComplete);

        Assignment held = fake.Assignments.Single(a => a.Subject == user);
        Assert.Equal(oldSite, held.ResourceId);
        Assert.False(held.Inherit, "same inherit");
        Assert.Equal(new[] { scope }, held.TenantScope);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ACancelledRebindRestoresThePreviousBinding(bool duringTheUnassign)
    {
        var fake = new TenantFake();
        using AxiamClient client = BuildClient(fake);
        Guid oldSite = fake.SeedResource("site-1");
        Guid role = fake.SeedRole("Concierge", isGlobal: false);
        Guid user = fake.SeedUser("ann");
        fake.SeedAssignment(new Assignment("users", role, user, oldSite, false, null));
        using var cancel = new CancellationTokenSource();
        if (duringTheUnassign)
        {
            fake.CancelOnUnassign = cancel;
        }
        else
        {
            fake.CancelOnAssign = cancel;
        }

        ManagementManifest manifest = ManagementManifest.Builder()
            .Resource("s1", "site-1", "site")
            .Role("concierge", "Concierge", "Concierge")
            .User("ann", "ann", "ann@example.test")
            .AssignRole("ann", "concierge", "s1")
            .Build();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => client.Management.Manifest.ApplyAsync(manifest, cancel.Token));

        Assignment held = Assert.Single(fake.Assignments, a => a.Subject == user);
        Assert.Equal(oldSite, held.ResourceId);
        Assert.False(held.Inherit);
    }

    [Fact]
    public async Task ACancelledRebindWhoseRestoreFailsSaysThatNeitherBindingIsHeld()
    {
        var fake = new TenantFake();
        using AxiamClient client = BuildClient(fake);
        Guid oldSite = fake.SeedResource("site-1");
        Guid role = fake.SeedRole("Concierge", isGlobal: false);
        Guid user = fake.SeedUser("ann");
        fake.SeedAssignment(new Assignment("users", role, user, oldSite, true, null));
        using var cancel = new CancellationTokenSource();
        fake.CancelOnAssign = cancel;
        fake.RefuseAllAssigns = true;

        ManagementManifest manifest = ManagementManifest.Builder()
            .Resource("s1", "site-1", "site")
            .Role("concierge", "Concierge", "Concierge")
            .User("ann", "ann", "ann@example.test")
            .AssignRole("ann", "concierge", "s1", inherit: false)
            .Build();

        OperationCanceledException error = await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => client.Management.Manifest.ApplyAsync(manifest, cancel.Token));

        Assert.Contains("NEITHER", error.Message, StringComparison.Ordinal);
        Assert.Equal(cancel.Token, error.CancellationToken);
        Assert.Empty(fake.Assignments);
    }

    /// <summary>
    /// When BOTH the re-assign and the restore assign fail, the outcome says the restore
    /// failed too — the subject is left holding neither binding, and the caller is told
    /// so rather than reading a false "restore succeeded". N6.3 (CONTRACT 1.52, C-12): the
    /// restore's own error is reported AS DATA (<see cref="StepOutcome.RestoreError"/>),
    /// not only folded into <see cref="StepOutcome.Message"/> — a caller inspecting the
    /// outcome programmatically must be able to read it without parsing prose.
    /// </summary>
    [Fact]
    public async Task AFailedReassignmentWhoseRestoreAlsoFailsReportsBothFailures()
    {
        var fake = new TenantFake();
        using AxiamClient client = BuildClient(fake);
        Guid oldSite = fake.SeedResource("site-1");
        Guid role = fake.SeedRole("Concierge", isGlobal: false);
        Guid user = fake.SeedUser("ann");
        fake.SeedAssignment(new Assignment("users", role, user, oldSite, true, null));
        fake.RefuseAllAssigns = true; // both the new assign AND the restore assign fail

        ManagementManifest manifest = ManagementManifest.Builder()
            .Resource("s1", "site-1", "site")
            .Role("concierge", "Concierge", "Concierge")
            .User("ann", "ann", "ann@example.test")
            .AssignRole("ann", "concierge", "s1", inherit: false)
            .Build();

        ApplyReport report = await client.Management.Manifest.ApplyAsync(manifest);

        AppliedStep step = report.Steps.Single(s => s.Action.Target == PlanTarget.UserRole);
        Assert.Equal(ApplyStatus.Failed, step.Outcome.Status);
        Assert.Equal(false, step.Outcome.RestoreSucceeded);
        Assert.Contains("FAILED", step.Outcome.Message, StringComparison.Ordinal);
        // N6.3: the restore's OWN error is data, not only a message.
        Assert.NotNull(step.Outcome.RestoreError);
        Assert.Contains("resource refuses this assignment", step.Outcome.RestoreError, StringComparison.Ordinal);
        Assert.Empty(fake.Assignments); // neither the old nor the new binding survives
    }

    private static (ManagementManifest Manifest, Assignment Seeded) Rebind(TenantFake fake, string kind)
    {
        Guid oldSite = fake.SeedResource("site-1");
        Guid role = fake.SeedRole("Concierge", isGlobal: false);
        ManifestBuilder builder = ManagementManifest.Builder()
            .Resource("s1", "site-1", "site")
            .Role("concierge", "Concierge", "Concierge");
        Guid subject;
        switch (kind)
        {
            case "users":
                subject = fake.SeedUser("ann");
                builder.User("ann", "ann", "ann@example.test").AssignRole("ann", "concierge", "s1", inherit: false);
                break;
            case "groups":
                subject = fake.SeedGroup("staff");
                builder.Group("g", "staff", "staff").GroupRole("g", "concierge", "s1", inherit: false);
                break;
            default:
                subject = fake.SeedServiceAccount("robot");
                builder.ServiceAccount("sa", "robot").AssignServiceAccountRole("sa", "concierge", "s1", inherit: false);
                break;
        }

        var seeded = new Assignment(kind, role, subject, oldSite, true, null);
        fake.SeedAssignment(seeded);
        return (builder.Build(), seeded);
    }

    private static int Posts(TenantFake fake) =>
        fake.Requests.Count(r => r.Method == "POST" && r.Path.StartsWith("/api/v1/roles/", StringComparison.Ordinal));

    /// <summary>Cancels once the server holds a request; returns the cancellation the caller got.</summary>
    private static async Task<OperationCanceledException> CancelWhenHeldAsync(
        AxiamClient client, TenantFake fake, ManagementManifest manifest, CancellationTokenSource cancel)
    {
        Task<ApplyReport> apply = client.Management.Manifest.ApplyAsync(manifest, cancel.Token);
        await fake.Held.Task.WaitAsync(TimeSpan.FromSeconds(30));
        await cancel.CancelAsync();
        fake.ReleaseUnassign.TrySetResult();
        return await Assert.ThrowsAnyAsync<OperationCanceledException>(() => apply);
    }

    [Theory]
    [InlineData("users", true)]
    [InlineData("users", false)]
    [InlineData("groups", true)]
    [InlineData("groups", false)]
    [InlineData("service-accounts", true)]
    [InlineData("service-accounts", false)]
    public async Task CancellingWhileARebindIsHeldLeavesThePreviousBinding(string kind, bool duringTheUnassign)
    {
        var fake = new TenantFake();
        using AxiamClient client = BuildClient(fake);
        (ManagementManifest manifest, Assignment seeded) = Rebind(fake, kind);
        fake.HoldUnassign = duringTheUnassign;
        fake.HoldNextAssign = !duringTheUnassign;
        using var cancel = new CancellationTokenSource();

        OperationCanceledException error = await CancelWhenHeldAsync(client, fake, manifest, cancel);

        Assert.Equal(cancel.Token, error.CancellationToken);
        Assert.Equal(seeded, Assert.Single(fake.Assignments));
    }

    /// <summary>§27.6.1: an aborted request is not undone, so the unassign's answer is waited for.</summary>
    [Fact]
    public async Task NothingIsSentUntilAHeldUnassignIsAnswered()
    {
        var fake = new TenantFake();
        using AxiamClient client = BuildClient(fake);
        (ManagementManifest manifest, Assignment seeded) = Rebind(fake, "users");
        fake.HoldUnassign = true;
        using var cancel = new CancellationTokenSource();
        Task<ApplyReport> apply = client.Management.Manifest.ApplyAsync(manifest, cancel.Token);
        await fake.Held.Task.WaitAsync(TimeSpan.FromSeconds(30));
        int sent = fake.Requests.Count;

        await cancel.CancelAsync();
        await Task.Delay(TimeSpan.FromMilliseconds(300));

        Assert.Equal(sent, fake.Requests.Count);
        Assert.False(apply.IsCompleted, "the caller waits for the answer");
        fake.ReleaseUnassign.SetResult();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => apply);
        Assert.Equal(1, Posts(fake));
        Assert.Equal(seeded, Assert.Single(fake.Assignments));
    }

    /// <summary>§27.6.1 "Two runs on one client": an abandoned apply is not overlapped.</summary>
    [Fact]
    public async Task APlanOrApplyWaitsForTheOneThatIsRunning()
    {
        var fake = new TenantFake();
        using AxiamClient client = BuildClient(fake);
        (ManagementManifest manifest, Assignment seeded) = Rebind(fake, "users");
        fake.Assignments[0] = seeded with { TenantScope = new[] { TenantId } };
        fake.HoldUnassignAfterRemoving = true;

        Task<ApplyReport> first = client.Management.Manifest.ApplyAsync(manifest);
        await fake.Held.Task.WaitAsync(TimeSpan.FromSeconds(30));
        await Assert.ThrowsAsync<TimeoutException>(() => first.WaitAsync(TimeSpan.FromMilliseconds(50)));
        int sent = fake.Requests.Count;

        using var cancel = new CancellationTokenSource();
        Task<ManagementPlan> plan = client.Management.Manifest.PlanAsync(manifest, cancel.Token);
        Task<ApplyReport> second = client.Management.Manifest.ApplyAsync(manifest);
        await Task.Delay(TimeSpan.FromMilliseconds(300));
        Assert.Equal(sent, fake.Requests.Count);
        await cancel.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => plan.WaitAsync(TimeSpan.FromSeconds(30)));

        fake.ReleaseUnassign.SetResult();
        Assert.True((await first).IsComplete);
        Assert.True((await second.WaitAsync(TimeSpan.FromSeconds(30))).IsComplete);
        Assert.Equal(new[] { TenantId }, Assert.Single(fake.Assignments).TenantScope);
    }

    /// <summary>A cancelled pair whose unassign found nothing says that the subject may hold nothing.</summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ACancelledRebindAfterA404SaysThatNeitherBindingIsHeld(bool duringTheAssign)
    {
        var fake = new TenantFake();
        using AxiamClient client = BuildClient(fake);
        (ManagementManifest manifest, Assignment seeded) = Rebind(fake, "users");
        fake.UnassignAlreadyGone = true;
        using var cancel = new CancellationTokenSource();
        OperationCanceledException error;
        if (duringTheAssign)
        {
            fake.HoldNextAssign = true;
            error = await CancelWhenHeldAsync(client, fake, manifest, cancel);
        }
        else
        {
            fake.CancelOnUnassign = cancel;
            error = await Assert.ThrowsAnyAsync<OperationCanceledException>(
                () => client.Management.Manifest.ApplyAsync(manifest, cancel.Token));
        }

        Assert.Equal(cancel.Token, error.CancellationToken);
        Assert.Contains("NEITHER", error.Message, StringComparison.Ordinal);
        Assert.Contains($"role {seeded.Role}, subject {seeded.Subject}, resource {seeded.ResourceId}", error.Message, StringComparison.Ordinal);
    }

    /// <summary>A client without a request timeout still gets a deadline for a restore.</summary>
    [Fact]
    public void ARestoreHasADeadlineExactlyWhenTheClientHasNone()
    {
        Assert.Equal(TimeSpan.FromSeconds(30), ManifestApi.RestoreDeadline(Timeout.InfiniteTimeSpan));
        Assert.Equal(Timeout.InfiniteTimeSpan, ManifestApi.RestoreDeadline(TimeSpan.FromSeconds(5)));
    }

    /// <summary>A tenant-wide binding has no resource; the outcome says so instead of leaving a gap.</summary>
    [Fact]
    public async Task ACancelledRebindOfATenantWideBindingNamesNoResource()
    {
        var fake = new TenantFake();
        using AxiamClient client = BuildClient(fake);
        Guid role = fake.SeedRole("Auditor", isGlobal: true);
        Guid user = fake.SeedUser("ann");
        fake.SeedAssignment(new Assignment("users", role, user, null, false, null));
        fake.UnassignAlreadyGone = true;
        using var cancel = new CancellationTokenSource();
        fake.CancelOnUnassign = cancel;
        ManagementManifest manifest = ManagementManifest.Builder()
            .GlobalRole("auditor", "Auditor", "Auditor")
            .User("ann", "ann", "ann@example.test")
            .AssignRole("ann", "auditor")
            .Build();

        OperationCanceledException error = await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => client.Management.Manifest.ApplyAsync(manifest, cancel.Token));

        Assert.Contains($"role {role}, subject {user}, resource none", error.Message, StringComparison.Ordinal);
    }

    /// <summary>Without a request timeout the unassign of a rebind still has its own deadline (30 s): the caller
    /// is released, told apart by whether it had given up, and a cancelled one gets its binding back.</summary>
    [Fact]
    public async Task AnUnassignNeverAnsweredIsReleasedByItsOwnDeadline()
    {
        var waiting = new TenantFake { HoldUnassign = true };
        var given = new TenantFake { HoldUnassign = true };
        using AxiamClient first = BuildClient(waiting, Timeout.InfiniteTimeSpan);
        using AxiamClient second = BuildClient(given, Timeout.InfiniteTimeSpan);
        (ManagementManifest manifest, Assignment kept) = Rebind(waiting, "users");
        (ManagementManifest cancelled, Assignment restored) = Rebind(given, "users");
        using var cancel = new CancellationTokenSource();

        Task<ApplyReport> stillWanted = first.Management.Manifest.ApplyAsync(manifest);
        Task<ApplyReport> givenUp = second.Management.Manifest.ApplyAsync(cancelled, cancel.Token);
        await given.Held.Task.WaitAsync(TimeSpan.FromSeconds(30));
        await cancel.CancelAsync();

        ApplyReport report = await stillWanted.WaitAsync(TimeSpan.FromSeconds(90));
        OperationCanceledException error = await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => givenUp.WaitAsync(TimeSpan.FromSeconds(90)));

        AppliedStep step = report.Steps.Single(s => s.Action.Target == PlanTarget.UserRole);
        Assert.Equal(ApplyStatus.Failed, step.Outcome.Status);
        Assert.Contains("not answered within the deadline", step.Outcome.Message, StringComparison.Ordinal);
        Assert.Equal(kept, Assert.Single(waiting.Assignments));
        Assert.Equal(cancel.Token, error.CancellationToken);
        Assert.Equal(restored, Assert.Single(given.Assignments));
    }

    [Fact]
    public async Task ARestoreThatIsNeverAnsweredReleasesTheCallerAtTheRequestDeadline()
    {
        var fake = new TenantFake();
        using AxiamClient client = BuildClient(fake, TimeSpan.FromSeconds(1));
        (ManagementManifest manifest, _) = Rebind(fake, "users");
        fake.HoldEveryAssign = true;
        using var cancel = new CancellationTokenSource();

        OperationCanceledException error = await CancelWhenHeldAsync(client, fake, manifest, cancel);

        Assert.Equal(cancel.Token, error.CancellationToken);
        Assert.Contains("NEITHER", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ACarriedOutAssignWhoseRestoreIsAConflictIsNotReportedAsAFailedRestore()
    {
        var fake = new TenantFake();
        using AxiamClient client = BuildClient(fake);
        (ManagementManifest manifest, Assignment seeded) = Rebind(fake, "users");
        fake.HoldAssignAfterCarryingOut = true;
        using var cancel = new CancellationTokenSource();

        OperationCanceledException error = await CancelWhenHeldAsync(client, fake, manifest, cancel);

        Assert.DoesNotContain("NEITHER", error.Message, StringComparison.Ordinal);
        Assert.False(Assert.Single(fake.Assignments).Inherit, "the new binding is in place");
        Assert.Equal(seeded.ResourceId, fake.Assignments[0].ResourceId);
    }

    /// <summary>Closing ends the pair: what is left of it is refused, and the caller gets the one error.</summary>
    [Fact]
    public async Task ClosingDuringAHeldUnassignSendsNothingMore()
    {
        var fake = new TenantFake();
        AxiamClient client = BuildClient(fake);
        (ManagementManifest manifest, _) = Rebind(fake, "users");
        fake.HoldUnassign = true;
        using var cancel = new CancellationTokenSource();
        Task<ApplyReport> apply = client.Management.Manifest.ApplyAsync(manifest, cancel.Token);
        await fake.Held.Task.WaitAsync(TimeSpan.FromSeconds(30));

        client.Dispose();
        await cancel.CancelAsync();
        OperationCanceledException error = await Assert.ThrowsAnyAsync<OperationCanceledException>(() => apply);

        Assert.Contains("NEITHER", error.Message, StringComparison.Ordinal);
        Assert.Equal(0, Posts(fake));
    }

    [Theory]
    [InlineData(400)]
    [InlineData(403)]
    [InlineData(409)]
    [InlineData(429)]
    public async Task ADefiniteRefusalOfTheUnassignIsNotRestoredEvenForACancelledCaller(int status)
    {
        var fake = new TenantFake();
        using AxiamClient client = BuildClient(fake);
        (ManagementManifest manifest, Assignment seeded) = Rebind(fake, "users");
        using var cancel = new CancellationTokenSource();
        fake.CancelThenAnswerUnassign = (cancel, status);

        await Record.ExceptionAsync(() => client.Management.Manifest.ApplyAsync(manifest, cancel.Token));

        Assert.Equal(0, Posts(fake));
        Assert.Equal(seeded, Assert.Single(fake.Assignments));
    }

    [Theory]
    [InlineData(408)]
    [InlineData(503)]
    public async Task AnUnknownOutcomeOfTheUnassignIsRestoredForACancelledCaller(int status)
    {
        var fake = new TenantFake();
        using AxiamClient client = BuildClient(fake);
        (ManagementManifest manifest, _) = Rebind(fake, "users");
        using var cancel = new CancellationTokenSource();
        fake.CancelThenAnswerUnassign = (cancel, status);

        OperationCanceledException error = await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => client.Management.Manifest.ApplyAsync(manifest, cancel.Token));

        Assert.Equal(1, Posts(fake));
        // The restore's 409 says the binding was there then, not that it stays.
        Assert.Contains("not known", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ACancellationBeforeTheUnassignIsSentSendsNothingOfTheRebind()
    {
        var fake = new TenantFake();
        using AxiamClient client = BuildClient(fake);
        (ManagementManifest manifest, Assignment seeded) = Rebind(fake, "users");
        using var cancel = new CancellationTokenSource();
        fake.CancelOnRolesList = cancel;

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => client.Management.Manifest.ApplyAsync(manifest, cancel.Token));

        Assert.DoesNotContain(fake.Requests, r => r.Method == "DELETE");
        Assert.Equal(0, Posts(fake));
        Assert.Equal(seeded, Assert.Single(fake.Assignments));
    }

    [Fact]
    public async Task AFailedRestoreAfterACancelledUnassignReachesTheCaller()
    {
        var fake = new TenantFake();
        using AxiamClient client = BuildClient(fake);
        (ManagementManifest manifest, _) = Rebind(fake, "users");
        fake.HoldUnassign = true;
        fake.RefuseAllAssigns = true;
        using var cancel = new CancellationTokenSource();

        OperationCanceledException error = await CancelWhenHeldAsync(client, fake, manifest, cancel);

        Assert.Contains("NEITHER", error.Message, StringComparison.Ordinal);
        Assert.Contains("resource refuses this assignment", error.InnerException!.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ATimedOutHalfOfARebindIsAFailedStepAndOnlyAFailedAssignIsRestored(bool unassign)
    {
        var fake = new TenantFake();
        using AxiamClient client = BuildClient(fake, TimeSpan.FromSeconds(1));
        (ManagementManifest manifest, _) = Rebind(fake, "users");
        fake.HoldUnassign = unassign;
        fake.HoldNextAssign = !unassign;

        ApplyReport report = await client.Management.Manifest.ApplyAsync(manifest);

        StepOutcome outcome = report.Steps.Single(s => s.Action.Target == PlanTarget.UserRole).Outcome;
        Assert.Equal(ApplyStatus.Failed, outcome.Status);
        Assert.Equal(unassign ? null : true, outcome.RestoreSucceeded);
        Assert.Equal(unassign ? 0 : 2, Posts(fake));
    }

    [Fact]
    public async Task ARefusedRestoreKeepsItsOwnErrorBesideTheAssignError()
    {
        var fake = new TenantFake();
        using AxiamClient client = BuildClient(fake);
        (ManagementManifest manifest, _) = Rebind(fake, "users");
        fake.RefuseNextAssigns = 1;
        fake.RefuseRestoreWithForbidden = true;

        ApplyReport report = await client.Management.Manifest.ApplyAsync(manifest);

        StepOutcome outcome = report.Steps.Single(s => s.Action.Target == PlanTarget.UserRole).Outcome;
        Assert.Contains("resource refuses this assignment", outcome.Message, StringComparison.Ordinal);
        Assert.Contains("the restore is forbidden", outcome.RestoreError, StringComparison.Ordinal);
        Assert.DoesNotContain("the restore is forbidden", outcome.Message, StringComparison.Ordinal);
    }

    /// <summary>
    /// One (subject, role, resource) listed twice is rejected with zero wire calls, naming all
    /// three — plain twice and a difference in <c>inherit</c> alone included.
    /// </summary>
    /// <summary>Two specs with one natural name are one server object: each would remove what the other lists.</summary>
    [Theory]
    [InlineData("user")]
    [InlineData("group")]
    [InlineData("role")]
    [InlineData("service account")]
    [InlineData("resource")]
    public async Task TwoSpecsWithOneNaturalNameAreRefusedWithNoWireCall(string kind)
    {
        var fake = new TenantFake();
        using AxiamClient client = BuildClient(fake);
        ManifestBuilder builder = ManagementManifest.Builder().Role("r", "Reader", "reads").Resource("s1", "site-1", "site");
        _ = kind switch
        {
            "user" => builder.User("first", "ann", "ann@example.test").User("second", "ann", "other@example.test"),
            "group" => builder.Group("first", "staff", "a").Group("second", "staff", "b"),
            "role" => builder.Role("first", "Editor", "a").Role("second", "Editor", "b"),
            "resource" => builder.Resource("first", "docs", "collection").Resource("second", "docs", "collection"),
            _ => builder.ServiceAccount("first", "robot", "a").ServiceAccount("second", "robot", "b"),
        };

        NetworkError thrown = await Assert.ThrowsAsync<NetworkError>(() => client.Management.Manifest.PlanAsync(builder.Build()));

        Assert.Contains("'first'", thrown.Message, StringComparison.Ordinal);
        Assert.Contains("'second'", thrown.Message, StringComparison.Ordinal);
        Assert.Empty(fake.Requests);
    }

    /// <summary>The server may hold several resources of one name under one parent: which one the manifest means
    /// cannot be told, so nothing is written.</summary>
    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public async Task TwoServerResourcesWithTheDeclaredNameAndParentAreRefusedBeforeAnyWrite(bool nested, bool apply)
    {
        var fake = new TenantFake();
        Guid? parent = nested ? fake.SeedResource("site-1") : null;
        fake.SeedResource("reports", parent: parent);
        fake.SeedResource("reports", parent: parent);
        using AxiamClient client = BuildClient(fake);
        ManifestBuilder builder = ManagementManifest.Builder().Role("r", "Reader", "reads").Group("g", "Staff", "s");
        _ = nested
            ? builder.Resource("s1", "site-1", "site").ChildResource("rep", "reports", "folder", "s1")
            : builder.Resource("rep", "reports", "folder");
        ManagementManifest manifest = builder.GroupRole("g", "r", "rep").Build();

        NetworkError thrown = await Assert.ThrowsAsync<NetworkError>(() => apply
            ? client.Management.Manifest.ApplyAsync(manifest)
            : (Task)client.Management.Manifest.PlanAsync(manifest));

        Assert.Contains("'reports'", thrown.Message, StringComparison.Ordinal);
        Assert.Contains("'rep'", thrown.Message, StringComparison.Ordinal);
        Assert.Empty(Writes(fake));
    }

    [Fact]
    public async Task OneNameUnderTwoParentsIsNotAmbiguous()
    {
        var fake = new TenantFake();
        Guid site = fake.SeedResource("site-1");
        fake.SeedResource("reports");
        fake.SeedResource("reports", parent: site);
        using AxiamClient client = BuildClient(fake);
        ManagementManifest manifest = ManagementManifest.Builder()
            .Resource("s1", "site-1", "site")
            .Resource("top", "reports", "site")
            .ChildResource("rep", "reports", "site", "s1")
            .Build();

        ManagementPlan plan = await client.Management.Manifest.PlanAsync(manifest);

        Assert.All(plan.Actions, a => Assert.Equal(PlanChange.NoChange, a.Change));
    }

    [Fact]
    public async Task TheSameRoleAndResourceListedTwiceIsRefusedWithNoWireCall()
    {
        var fake = new TenantFake();
        using AxiamClient client = BuildClient(fake);
        ManagementManifest manifest = ManagementManifest.Builder()
            .Resource("s1", "site-1", "site")
            .Role("resident", "Resident", "Lives here")
            .User("ann", "ann", "ann@example.test")
            .AssignRole("ann", "resident", "s1")
            .AssignRole("ann", "resident", "s1", inherit: false)
            .Build();

        NetworkError thrown = await Assert.ThrowsAsync<NetworkError>(
            () => client.Management.Manifest.PlanAsync(manifest));

        Assert.Contains("'ann'", thrown.Message, StringComparison.Ordinal);
        Assert.Contains("'resident'", thrown.Message, StringComparison.Ordinal);
        Assert.Contains("'s1'", thrown.Message, StringComparison.Ordinal);
        Assert.Contains("more than once", thrown.Message, StringComparison.Ordinal);

        ManagementManifest plainTwice = ManagementManifest.Builder()
            .Role("resident", "Resident", "Lives here")
            .Group("g", "G", "G")
            .GroupRole("g", "resident")
            .GroupRole("g", "resident")
            .Build();

        await Assert.ThrowsAsync<NetworkError>(() => client.Management.Manifest.PlanAsync(plainTwice));
        Assert.Empty(fake.Requests);
    }

    /// <summary>A binding naming a resource key no <c>Resource(...)</c> spec declares is
    /// refused before any request, naming the subject, role and resource.</summary>
    [Fact]
    public async Task ARoleBindingNamingADanglingResourceIsRefused()
    {
        var fake = new TenantFake();
        using AxiamClient client = BuildClient(fake);
        int before = Mark(fake);
        ManagementManifest manifest = ManagementManifest.Builder()
            .Role("resident", "Resident", "Lives here")
            .User("ann", "ann", "ann@example.test")
            .AssignRole("ann", "resident", "ghost-resource")
            .Build();

        NetworkError thrown = await Assert.ThrowsAsync<NetworkError>(
            () => client.Management.Manifest.PlanAsync(manifest));

        Assert.Contains("'ghost-resource'", thrown.Message, StringComparison.Ordinal);
        Assert.Contains("which no resource declares", thrown.Message, StringComparison.Ordinal);
        Assert.Equal(before, Mark(fake));
    }

    /// <summary>A global role bound with <c>inherit: false</c> is refused by the server;
    /// the manifest says so first when the role is in it.</summary>
    [Fact]
    public async Task AGlobalRoleBoundHereOnlyIsRefusedClientSide()
    {
        var fake = new TenantFake();
        using AxiamClient client = BuildClient(fake);
        int before = Mark(fake);
        ManagementManifest manifest = ManagementManifest.Builder()
            .Resource("s1", "site-1", "site")
            .GlobalRole("admin", "Admin", "Everything")
            .Group("g", "G", "G")
            .GroupRole("g", "admin", "s1", inherit: false)
            .Build();

        await Assert.ThrowsAsync<NetworkError>(() => client.Management.Manifest.PlanAsync(manifest));
        Assert.Equal(before, Mark(fake));
    }

    // ---- N6.2 (CONTRACT 1.52, C-12): "An object binding requires resource. inherit
    // without a resource is refused client-side." Not in c12-findings.md's C# section, but
    // the identical defect the C++ SDK had (management_manifest.cpp's validate() accepting
    // {role, nullopt, false}) — this SDK's builder exposes the same shape
    // (`GroupRole(groupKey, roleKey, resourceKey: null, inherit: false)`), and, before this
    // fix, ManifestValidation only refused inherit: false on a GLOBAL role with no
    // resource, not a non-global one.

    [Fact]
    public async Task ANonGlobalRoleBoundWithInheritFalseAndNoResourceIsRefusedClientSide()
    {
        var fake = new TenantFake();
        using AxiamClient client = BuildClient(fake);
        int before = Mark(fake);
        ManagementManifest manifest = ManagementManifest.Builder()
            .Role("resident", "Resident", "Lives here") // NOT global
            .Group("g", "G", "G")
            .GroupRole("g", "resident", resourceKey: null, inherit: false)
            .Build();

        NetworkError thrown = await Assert.ThrowsAsync<NetworkError>(
            () => client.Management.Manifest.PlanAsync(manifest));

        Assert.Contains("inherit: false", thrown.Message, StringComparison.Ordinal);
        Assert.Equal(before, Mark(fake)); // zero wire calls
    }


    /// <summary>A plain binding means "tenant-wide": over a scoped assignment it is an addition and a removal.</summary>
    [Fact]
    public async Task APlainBindingOverAScopedAssignmentAddsTenantWideAndRemovesTheScopedOne()
    {
        var fake = new TenantFake();
        using AxiamClient client = BuildClient(fake);
        Guid site = fake.SeedResource("site-1");
        Guid role = fake.SeedRole("Resident", isGlobal: false);
        Guid user = fake.SeedUser("ann");
        fake.SeedAssignment(new Assignment("users", role, user, site, true, null));

        ManagementManifest manifest = ManagementManifest.Builder()
            .Role("resident", "Resident", "Resident")
            .User("ann", "ann", "ann@example.test")
            .AssignRole("ann", "resident")
            .Build();

        ManagementPlan plan = await client.Management.Manifest.PlanAsync(manifest);
        Assert.Equal(
            [PlanChange.Create, PlanChange.Remove],
            plan.Actions.Where(a => a.Target == PlanTarget.UserRole).Select(a => a.Change));
    }

    /// <summary>
    /// Flipping <c>inherit</c> on a group's and a service account's binding is the same
    /// unassign-then-assign as for a user: each kind's own unassign route, then an assign
    /// carrying the new flag, and the next plan converges.
    /// </summary>
    [Fact]
    public async Task AFlippedInheritRebindsGroupsAndServiceAccountsToo()
    {
        var fake = new TenantFake();
        using AxiamClient client = BuildClient(fake);
        Guid site = fake.SeedResource("site-1");
        Guid role = fake.SeedRole("Concierge", isGlobal: false);
        Guid sa = fake.SeedServiceAccount("gate-controller");
        Guid group = fake.SeedGroup("Staff");
        fake.SeedAssignment(new Assignment("groups", role, group, site, true, null));
        fake.SeedAssignment(new Assignment("service-accounts", role, sa, site, true, null));

        ManagementManifest manifest = ManagementManifest.Builder()
            .Resource("site", "site-1", "site")
            .Role("concierge", "Concierge", "Concierge")
            .Group("staff", "Staff", "Staff")
            .GroupRole("staff", "concierge", "site", inherit: false)
            .ServiceAccount("gate", "gate-controller")
            .AssignServiceAccountRole("gate", "concierge", "site", inherit: false)
            .Build();

        int mark = Mark(fake);
        ApplyReport report = await client.Management.Manifest.ApplyAsync(manifest);
        Assert.True(report.IsComplete, report.Failure?.Outcome.Message);

        List<string> deletes = RequestsSince(fake, mark)
            .Where(r => r.Method == "DELETE")
            .Select(r => r.Path)
            .ToList();
        Assert.Equal(
            new[] { $"/api/v1/roles/{role}/groups/{group}", $"/api/v1/roles/{role}/service-accounts/{sa}" },
            deletes);
        Assert.All(fake.Assignments, a => Assert.False(a.Inherit));
        Assert.True((await client.Management.Manifest.PlanAsync(manifest)).IsConverged);
    }

    // ------------------------------------------------------------------------------
    // §27.6.1 item 3 and §27.5 rule 5 — service accounts
    // ------------------------------------------------------------------------------

    /// <summary>
    /// A service-account <c>Create</c> outcome carries <c>client_secret</c> as
    /// <c>Sensitive&lt;T&gt;</c> — and still does when a later action of the same
    /// <c>apply</c> fails. A second <c>apply</c> is <c>NoChange</c> and never rotates the
    /// secret. This is the regression test for the "discarding the created account's
    /// response" mutation — if <c>ExecuteAsync</c> dropped
    /// <c>res.CreatedServiceAccounts</c> instead of reading it back, or read it only on a
    /// COMPLETE apply, <c>CreatedServiceAccounts()</c> below would come back empty.
    /// </summary>
    [Fact]
    public async Task ACreatedServiceAccountsSecretSurvivesALaterFailureAndIsNeverRotated()
    {
        var fake = new TenantFake();
        using AxiamClient client = BuildClient(fake);
        Guid site = fake.SeedResource("site-1");
        fake.RefuseAssignAt = site;

        ManagementManifest manifest = ManagementManifest.Builder()
            .Resource("s1", "site-1", "site")
            .Role("gate", "Gate", "Opens the gate")
            .ServiceAccount("ctl", "gate-controller", "Opens the gate")
            .AssignServiceAccountRole("ctl", "gate", "s1")
            .Build();

        ApplyReport report = await client.Management.Manifest.ApplyAsync(manifest);

        Assert.False(report.IsComplete, "the binding after the account failed");
        ServiceAccountCreatedResponse created = report.CreatedServiceAccounts().Single();
        Assert.StartsWith("secret-of-", created.ClientSecret.Reveal(), StringComparison.Ordinal);
        Assert.DoesNotContain("secret-of-", created.ToString(), StringComparison.Ordinal);

        var steps = report.Steps.ToList();
        int accountAt = steps.FindIndex(s => s.Action.Target == PlanTarget.ServiceAccount);
        int bindingAt = steps.FindIndex(s => s.Action.Target == PlanTarget.ServiceAccountRole);
        Assert.True(accountAt >= 0 && bindingAt >= 0 && accountAt < bindingAt, "§27.6 rule 5: account before its binding");

        // Fix the cause and re-apply: the account is NoChange, and nothing rotates.
        fake.RefuseAssignAt = null;
        ApplyReport secondReport = await client.Management.Manifest.ApplyAsync(manifest);
        Assert.True(secondReport.IsComplete, secondReport.Failure?.Outcome.Message);
        AppliedStep account = secondReport.Steps.Single(s => s.Action.Target == PlanTarget.ServiceAccount);
        Assert.Equal(PlanChange.NoChange, account.Action.Change);
        Assert.Empty(secondReport.CreatedServiceAccounts());
        Assert.DoesNotContain(fake.Requests, r => r.Path.EndsWith("/rotate-secret", StringComparison.Ordinal));
        Assert.True((await client.Management.Manifest.PlanAsync(manifest)).IsConverged);
    }

    /// <summary>The name is the natural key and the server does not enforce it: two
    /// existing accounts with the stated name make <c>apply</c> fail before any write.</summary>
    [Fact]
    public async Task AnAmbiguousServiceAccountNameFailsPlanBeforeAnyWrite()
    {
        var fake = new TenantFake();
        using AxiamClient client = BuildClient(fake);
        fake.SeedServiceAccount("gate-controller");
        fake.SeedServiceAccount("gate-controller");

        ManagementManifest manifest = ManagementManifest.Builder()
            .ServiceAccount("ctl", "gate-controller")
            .Build();

        NetworkError thrown = await Assert.ThrowsAsync<NetworkError>(
            () => client.Management.Manifest.ApplyAsync(manifest));

        Assert.Contains("more than one existing account", thrown.Message, StringComparison.Ordinal);
        Assert.Empty(Writes(fake));
    }

    /// <summary>A stated description that drifts is a sparse <c>Update</c> of that field
    /// alone; an unstated one is silent.</summary>
    [Fact]
    public async Task OnlyAStatedDescriptionIsReconciled()
    {
        var fake = new TenantFake();
        using AxiamClient client = BuildClient(fake);
        fake.SeedServiceAccount("gate-controller");

        ManagementManifest silent = ManagementManifest.Builder()
            .ServiceAccount("ctl", "gate-controller")
            .Build();
        Assert.True((await client.Management.Manifest.PlanAsync(silent)).IsConverged);

        ManagementManifest stated = ManagementManifest.Builder()
            .ServiceAccount("ctl", "gate-controller", "Opens the gate")
            .Build();
        await client.Management.Manifest.ApplyAsync(stated);

        RecordedRequest update = Writes(fake).Single(r => r.Method == "PUT");
        Assert.Equal(ArrDescription, Keys(BodyOf(update)));
        Assert.True((await client.Management.Manifest.PlanAsync(stated)).IsConverged);
    }

    /// <summary>&#167;27.6 rule 6 over all three additions at once — the test worth more
    /// than any other in this section.</summary>
    [Fact]
    public async Task ApplyThenPlanConvergesWithEveryAddition()
    {
        var fake = new TenantFake();
        using AxiamClient client = BuildClient(fake);
        JsonElement metadata = JsonElement.Parse("""{"k":1}""");

        ManagementManifest manifest = ManagementManifest.Builder()
            .Resource("site", "site-1", "site", metadata)
            .ChildResource("flat", "flat-7", "apartment", "site")
            .Role("resident", "Resident", "Lives here")
            .Role("concierge", "Concierge", "Runs the site")
            .Group("staff", "Staff", "Staff", "concierge")
            .User("ann", "ann", "ann@example.test", Sensitive<string>.Wrap(Guid.NewGuid().ToString()))
            .AssignRole("ann", "resident", "flat", inherit: false)
            .ServiceAccount("ctl", "gate-controller")
            .AssignServiceAccountRole("ctl", "concierge", "site", inherit: false)
            .Build();

        ApplyReport report = await client.Management.Manifest.ApplyAsync(manifest);
        Assert.True(report.IsComplete, report.Failure?.Outcome.Message);

        ManagementPlan plan = await client.Management.Manifest.PlanAsync(manifest);
        Assert.True(plan.IsConverged, string.Join("; ", plan.Changes.Select(c => c.Summary)));
    }

    // ---- One role on several resources (contract 1.75, RS-1) ----------------------

    public static TheoryData<string> SubjectKinds => new() { "users", "groups", "service-accounts" };

    private sealed record Held(TenantFake Fake, AxiamClient Client, Guid Role, Guid Subject, Guid A, Guid B);

    private static Held Seed(string kind)
    {
        var fake = new TenantFake();
        Guid a = fake.SeedResource("site-a");
        Guid b = fake.SeedResource("site-b");
        Guid role = fake.SeedRole("Resident", isGlobal: false);
        Guid subject = kind switch
        {
            "users" => fake.SeedUser("subject"),
            "groups" => fake.SeedGroup("subject"),
            _ => fake.SeedServiceAccount("subject"),
        };
        return new Held(fake, BuildClient(fake), role, subject, a, b);
    }

    /// <summary>A manifest binding role <c>resident</c> once per entry; <c>null</c> is tenant-wide,
    /// a trailing <c>!</c> is <c>inherit: false</c>.</summary>
    private static ManagementManifest Binding(string kind, params string?[] resources)
    {
        ManifestBuilder builder = ManagementManifest.Builder()
            .Resource("a", "site-a", "site")
            .Resource("b", "site-b", "site")
            .Role("resident", "Resident", "Resident");
        _ = kind switch
        {
            "users" => builder.User("s", "subject", "subject@example.test"),
            "groups" => builder.Group("s", "subject", "subject"),
            _ => builder.ServiceAccount("s", "subject"),
        };
        foreach (string? entry in resources)
        {
            bool inherit = entry?.EndsWith('!') != true;
            string? resource = entry?.TrimEnd('!');
            _ = kind switch
            {
                "users" => builder.AssignRole("s", "resident", resource, inherit),
                "groups" => builder.GroupRole("s", "resident", resource, inherit),
                _ => builder.AssignServiceAccountRole("s", "resident", resource, inherit),
            };
        }

        return builder.Build();
    }

    private static List<PlannedAction> RoleSteps(ManagementPlan plan) => plan.Actions
        .Where(a => a.Target is PlanTarget.UserRole or PlanTarget.GroupRole or PlanTarget.ServiceAccountRole)
        .ToList();

    private static List<RecordedRequest> Writes(Held held) => held.Fake.Requests.Where(r => r.Method != "GET").ToList();

    [Theory]
    [MemberData(nameof(SubjectKinds))]
    public async Task TwoResourcesAndTenantWideAreThreeAssignmentsThatConverge(string kind)
    {
        Held held = Seed(kind);
        using AxiamClient client = held.Client;
        ManagementManifest manifest = Binding(kind, null, "a", "b");

        Assert.Equal(3, RoleSteps(await client.Management.Manifest.PlanAsync(manifest)).Count(a => a.Change == PlanChange.Create));
        ApplyReport report = await client.Management.Manifest.ApplyAsync(manifest);

        Assert.True(report.IsComplete, report.Failure?.Outcome.Message);
        Assert.Equal(3, Writes(held).Count);
        Assert.All(RoleSteps(await client.Management.Manifest.PlanAsync(manifest)), a => Assert.Equal(PlanChange.NoChange, a.Change));
    }

    [Theory]
    [MemberData(nameof(SubjectKinds))]
    public async Task AMoveAddsBeforeItRemoves(string kind)
    {
        Held held = Seed(kind);
        using AxiamClient client = held.Client;
        held.Fake.SeedAssignment(new Assignment(kind, held.Role, held.Subject, held.A, true, null));
        ManagementManifest manifest = Binding(kind, "b");

        Assert.Equal(
            [PlanChange.Create, PlanChange.Remove],
            RoleSteps(await client.Management.Manifest.PlanAsync(manifest)).Select(a => a.Change));
        Assert.Empty(Writes(held));

        ApplyReport report = await client.Management.Manifest.ApplyAsync(manifest);

        Assert.True(report.IsComplete, report.Failure?.Outcome.Message);
        Assert.Contains(report.Steps, s => s.Outcome.Status == ApplyStatus.Removed);
        List<RecordedRequest> sent = Writes(held);
        Assert.Equal(["POST", "DELETE"], sent.Select(r => r.Method));
        Assert.Equal(held.B.ToString(), BodyOf(sent[0])!["resource_id"]!.GetValue<string>());
        Assert.Contains(held.A.ToString(), sent[1].Query, StringComparison.Ordinal);
    }

    [Theory]
    [MemberData(nameof(SubjectKinds))]
    public async Task ARefusedAdditionRemovesNothing(string kind)
    {
        Held held = Seed(kind);
        using AxiamClient client = held.Client;
        held.Fake.SeedAssignment(new Assignment(kind, held.Role, held.Subject, held.A, true, null));
        held.Fake.RefuseAssignAt = held.B;

        ApplyReport report = await client.Management.Manifest.ApplyAsync(Binding(kind, "b"));

        Assert.False(report.IsComplete);
        Assert.Equal(["POST"], Writes(held).Select(r => r.Method));
        Assert.Equal(held.A, Assert.Single(held.Fake.Assignments).ResourceId);
    }

    [Theory]
    [MemberData(nameof(SubjectKinds))]
    public async Task ARefusedRemovalStopsAndSaysTheAssignmentRemains(string kind)
    {
        Held held = Seed(kind);
        using AxiamClient client = held.Client;
        held.Fake.SeedAssignment(new Assignment(kind, held.Role, held.Subject, held.A, true, null));
        held.Fake.RefuseUnassign = true;

        ApplyReport report = await client.Management.Manifest.ApplyAsync(Binding(kind, "b"));

        Assert.Equal(["POST", "DELETE"], Writes(held).Select(r => r.Method));
        Assert.Contains("remains", report.Failure!.Outcome.Message, StringComparison.Ordinal);
        Assert.Contains("'a'", report.Failure.Outcome.Message, StringComparison.Ordinal);
    }

    // ---- S2-R6: a 404 on an unassign ----------------------------------------------

    [Theory]
    [MemberData(nameof(SubjectKinds))]
    public async Task A404OnARemoveCountsAsDoneAndTheRunGoesOn(string kind)
    {
        Held held = Seed(kind);
        using AxiamClient client = held.Client;
        held.Fake.SeedAssignment(new Assignment(kind, held.Role, held.Subject, held.A, true, null));
        held.Fake.SeedAssignment(new Assignment(kind, held.Role, held.Subject, null, true, null));
        held.Fake.UnassignAlreadyGone = true;

        ApplyReport report = await client.Management.Manifest.ApplyAsync(Binding(kind, "b"));

        Assert.True(report.IsComplete, report.Failure?.Outcome.Message);
        Assert.Equal(["POST", "DELETE", "DELETE"], Writes(held).Select(r => r.Method));
        Assert.Equal(2, report.Steps.Count(s => s.Outcome.Status == ApplyStatus.Removed));
    }

    [Theory]
    [MemberData(nameof(SubjectKinds))]
    public async Task A404OnAnUpdateGoesOnToTheAssign(string kind)
    {
        Held held = Seed(kind);
        using AxiamClient client = held.Client;
        held.Fake.SeedAssignment(new Assignment(kind, held.Role, held.Subject, held.A, true, null));
        held.Fake.UnassignAlreadyGone = true;

        ApplyReport report = await client.Management.Manifest.ApplyAsync(Binding(kind, "a!"));

        Assert.True(report.IsComplete, report.Failure?.Outcome.Message);
        Assert.Equal(["DELETE", "POST"], Writes(held).Select(r => r.Method));
        Assert.False(Assert.Single(held.Fake.Assignments).Inherit);
    }

    [Theory]
    [MemberData(nameof(SubjectKinds))]
    public async Task AnUpdateWhoseAssignFailsAfterA404RestoresNothing(string kind)
    {
        Held held = Seed(kind);
        using AxiamClient client = held.Client;
        held.Fake.SeedAssignment(new Assignment(kind, held.Role, held.Subject, held.A, true, null));
        held.Fake.UnassignAlreadyGone = true;
        held.Fake.RefuseNextAssigns = 1;

        ApplyReport report = await client.Management.Manifest.ApplyAsync(Binding(kind, "a!"));

        Assert.Equal(["DELETE", "POST"], Writes(held).Select(r => r.Method));
        Assert.Equal(ApplyStatus.Failed, report.Failure!.Outcome.Status);
        Assert.Null(report.Failure.Outcome.RestoreSucceeded);
        Assert.Empty(held.Fake.Assignments);
    }

    // Review F1: only AXIAM's own 404 (a JSON object whose "error" is "not_found") says the
    // assignment is gone. A proxy's or an ingress's 404 removed nothing.
    [Theory]
    [MemberData(nameof(SubjectKinds))]
    public async Task AForeign404DoesNotCountAsRemoved(string kind)
    {
        foreach (string page in new[]
        {
            "<html>default backend - 404</html>", "", "{\"error\":\"no_route\"}", "[\"not_found\"]", "{\"error\":404}",
        })
        {
            foreach (string binding in new[] { "b", "a!" })
            {
                Held held = Seed(kind);
                using AxiamClient client = held.Client;
                held.Fake.SeedAssignment(new Assignment(kind, held.Role, held.Subject, held.A, true, null));
                if (binding == "b")
                {
                    held.Fake.SeedAssignment(new Assignment(kind, held.Role, held.Subject, held.B, true, null));
                }

                held.Fake.UnassignAlreadyGone = true;
                held.Fake.NotFoundBody = page;

                ApplyReport report = await client.Management.Manifest.ApplyAsync(Binding(kind, binding));

                Assert.False(report.IsComplete, $"{binding}: '{page}'");
                Assert.Equal(["DELETE"], Writes(held).Select(r => r.Method));
            }
        }
    }

    // Review F7: after a 404 the run removed nothing, so a failed assign leaves the subject with
    // neither binding, and the failure says so.
    [Theory]
    [MemberData(nameof(SubjectKinds))]
    public async Task AFailedAssignAfterA404SaysNeitherBindingIsHeld(string kind)
    {
        Held held = Seed(kind);
        using AxiamClient client = held.Client;
        held.Fake.SeedAssignment(new Assignment(kind, held.Role, held.Subject, held.A, true, null));
        held.Fake.UnassignAlreadyGone = true;
        held.Fake.RefuseNextAssigns = 1;

        ApplyReport report = await client.Management.Manifest.ApplyAsync(Binding(kind, "a!"));

        Assert.Contains(
            "the previous assignment was already gone; the subject holds no such binding",
            report.Failure!.Outcome.Message, StringComparison.Ordinal);
    }

    [Theory]
    [MemberData(nameof(SubjectKinds))]
    public async Task ADirectUnassignStillReportsThe404(string kind)
    {
        Held held = Seed(kind);
        using AxiamClient client = held.Client;
        var roles = client.Management.Roles;

        await Assert.ThrowsAsync<NotFoundError>(() => kind switch
        {
            "users" => roles.UnassignFromUserAsync(held.Role, held.Subject, held.A.ToString()),
            "groups" => roles.UnassignFromGroupAsync(held.Role, held.Subject, held.A.ToString()),
            _ => roles.UnassignFromServiceAccountAsync(held.Role, held.Subject, held.A.ToString()),
        });
    }

    [Theory]
    [MemberData(nameof(SubjectKinds))]
    public async Task UnlistedAssignmentsOfANamedRoleAreRemoved_TenantWideFirst_AndOtherRolesAreLeftAlone(string kind)
    {
        Held held = Seed(kind);
        using AxiamClient client = held.Client;
        Guid other = held.Fake.SeedRole("Other", isGlobal: false);
        Guid gone = held.Fake.SeedResource("site-c");
        held.Fake.SeedAssignment(new Assignment(kind, held.Role, held.Subject, held.A, true, null));
        held.Fake.SeedAssignment(new Assignment(kind, held.Role, held.Subject, held.B, true, null));
        held.Fake.SeedAssignment(new Assignment(kind, held.Role, held.Subject, null, true, null));
        held.Fake.SeedAssignment(new Assignment(kind, held.Role, held.Subject, gone, true, null));
        held.Fake.SeedAssignment(new Assignment(kind, other, held.Subject, held.A, true, null));

        ManagementManifest manifest = Binding(kind, "b");
        List<PlannedAction> removals = RoleSteps(await client.Management.Manifest.PlanAsync(manifest))
            .Where(a => a.Change == PlanChange.Remove).ToList();
        Assert.Equal(3, removals.Count);
        Assert.Contains(gone.ToString(), string.Join(";", removals.Select(a => a.Summary)), StringComparison.Ordinal);

        Assert.True((await client.Management.Manifest.ApplyAsync(manifest)).IsComplete);

        Assert.DoesNotContain("resource_id", Writes(held)[0].Query, StringComparison.Ordinal);
        Assert.All(Writes(held), r => Assert.Equal("DELETE", r.Method));
        Assert.Equal(
            [(held.Role, (Guid?)held.B), (other, held.A)],
            held.Fake.Assignments.Select(a => (a.Role, a.ResourceId)));
    }

    [Theory]
    [MemberData(nameof(SubjectKinds))]
    public async Task ASubjectWithNoRolesLosesNothing(string kind)
    {
        Held held = Seed(kind);
        using AxiamClient client = held.Client;
        held.Fake.SeedAssignment(new Assignment(kind, held.Role, held.Subject, held.A, true, null));

        Assert.True((await client.Management.Manifest.ApplyAsync(Binding(kind))).IsComplete);

        Assert.Single(held.Fake.Assignments);
    }

    [Theory]
    [MemberData(nameof(SubjectKinds))]
    public async Task AChangedInheritOnOneOfTwoTouchesOnlyThatOne(string kind)
    {
        Held held = Seed(kind);
        using AxiamClient client = held.Client;
        held.Fake.SeedAssignment(new Assignment(kind, held.Role, held.Subject, held.A, true, null));
        held.Fake.SeedAssignment(new Assignment(kind, held.Role, held.Subject, held.B, true, null));

        Assert.Equal(
            [PlanChange.NoChange, PlanChange.Update],
            RoleSteps(await client.Management.Manifest.PlanAsync(Binding(kind, "a", "b!"))).Select(a => a.Change));
    }

    [Theory]
    [MemberData(nameof(SubjectKinds))]
    public async Task ANewAssignmentCarriesTheTenantScopeAllHeldOnesShare(string kind)
    {
        Held held = Seed(kind);
        using AxiamClient client = held.Client;
        Guid one = Guid.NewGuid();
        Guid two = Guid.NewGuid();
        held.Fake.SeedAssignment(new Assignment(kind, held.Role, held.Subject, held.A, true, [one, two]));
        held.Fake.SeedAssignment(new Assignment(kind, held.Role, held.Subject, null, true, [two, one]));
        ManagementManifest manifest = Binding(kind, null, "a", "b");

        PlannedAction create = RoleSteps(await client.Management.Manifest.PlanAsync(manifest)).Single(a => a.Change == PlanChange.Create);
        Assert.Contains(one.ToString(), create.Summary, StringComparison.Ordinal);
        Assert.True((await client.Management.Manifest.ApplyAsync(manifest)).IsComplete);

        Assert.Equal(
            new[] { one, two }.Order(),
            BodyOf(Writes(held).Single())!["tenant_scope"]!.AsArray().Select(t => Guid.Parse(t!.GetValue<string>())).Order());
    }

    [Theory]
    [MemberData(nameof(SubjectKinds))]
    public async Task AnAdditionToAHolderWithoutTenantScopeSendsNone(string kind)
    {
        Held held = Seed(kind);
        using AxiamClient client = held.Client;
        held.Fake.SeedAssignment(new Assignment(kind, held.Role, held.Subject, held.A, true, null));

        Assert.True((await client.Management.Manifest.ApplyAsync(Binding(kind, "a", "b"))).IsComplete);

        Assert.False(BodyOf(Writes(held).Single())!.AsObject().ContainsKey("tenant_scope"));
    }

    [Theory]
    [MemberData(nameof(SubjectKinds))]
    public async Task DifferingTenantScopesRefuseAnAdditionButNotARemoval(string kind)
    {
        Held held = Seed(kind);
        using AxiamClient client = held.Client;
        held.Fake.SeedAssignment(new Assignment(kind, held.Role, held.Subject, held.A, true, [Guid.NewGuid()]));
        held.Fake.SeedAssignment(new Assignment(kind, held.Role, held.Subject, null, true, null));

        NetworkError refused = await Assert.ThrowsAsync<NetworkError>(
            () => client.Management.Manifest.PlanAsync(Binding(kind, null, "a", "b")));
        Assert.Contains("'resident'", refused.Message, StringComparison.Ordinal);
        Assert.Contains("'subject'", refused.Message, StringComparison.Ordinal);
        Assert.Empty(Writes(held));

        Assert.Equal(
            [PlanChange.NoChange, PlanChange.Remove],
            RoleSteps(await client.Management.Manifest.PlanAsync(Binding(kind, "a"))).Select(a => a.Change));
    }

    [Fact]
    public async Task ARoleTheUserOnlyInheritsFromAGroupIsNeitherMatchedNorRemoved()
    {
        Held held = Seed("users");
        using AxiamClient client = held.Client;
        held.Fake.SeedAssignment(new Assignment("users", held.Role, held.Subject, held.A, true, null) { Source = "group" });

        Assert.Equal([PlanChange.Create], RoleSteps(await client.Management.Manifest.PlanAsync(Binding("users", "a"))).Select(a => a.Change));
    }

    [Fact]
    public async Task AResourceTheSameManifestCreatesReplacesATenantWideAssignmentNotListed()
    {
        Held held = Seed("users");
        using AxiamClient client = held.Client;
        held.Fake.SeedAssignment(new Assignment("users", held.Role, held.Subject, null, true, null));
        ManagementManifest manifest = ManagementManifest.Builder()
            .Resource("new", "site-new", "site")
            .Role("resident", "Resident", "Resident")
            .User("s", "subject", "subject@example.test")
            .AssignRole("s", "resident", "new")
            .Build();

        Assert.Equal(
            [PlanChange.Create, PlanChange.Remove],
            RoleSteps(await client.Management.Manifest.PlanAsync(manifest)).Select(a => a.Change));
    }

    /// <summary>
    /// A guard on the fake itself: it refuses a second assignment of the same role to the
    /// same subject, the server property the "bound twice" rule is about — so the tests
    /// above are not passing against a fake more permissive than the real server.
    /// </summary>
    [Fact]
    public async Task TheFakeEnforcesOneAssignmentPerSubjectRoleAndResource()
    {
        var fake = new TenantFake();
        Guid role = fake.SeedRole("R", isGlobal: false);
        Guid user = fake.SeedUser("u");
        using var http = new HttpClient(fake) { BaseAddress = Base };

        var statuses = new List<int>();
        for (int i = 0; i < 2; i++)
        {
            HttpResponseMessage response = await http.PostAsync(
                $"/api/v1/roles/{role}/users",
                new StringContent($$"""{"user_id":"{{user}}"}""", Encoding.UTF8, "application/json"));
            statuses.Add((int)response.StatusCode);
        }

        Assert.Equal(ArrN, statuses);
    }

    // ================================================================================
    // The fake tenant
    [Theory]
    [MemberData(nameof(SubjectKinds))]
    public async Task AnEmptyTenantScopeTheServerHoldsIsNeverCarriedAsAbsent(string kind)
    {
        // Carrying it as absent would reach every tenant; sending it would be refused.
        Held held = Seed(kind);
        using AxiamClient client = held.Client;
        held.Fake.SeedAssignment(new Assignment(kind, held.Role, held.Subject, held.A, true, []));

        NetworkError added = await Assert.ThrowsAsync<NetworkError>(
            () => client.Management.Manifest.PlanAsync(Binding(kind, "a", "b")));
        Assert.Contains("empty tenant_scope", added.Message, StringComparison.Ordinal);
        Assert.Empty(Writes(held));
        Assert.Equal(
            [PlanChange.NoChange],
            RoleSteps(await client.Management.Manifest.PlanAsync(Binding(kind, "a"))).Select(a => a.Change));
    }

    // ================================================================================

    private sealed record Assignment(
        string Kind, Guid Role, Guid Subject, Guid? ResourceId, bool Inherit, IReadOnlyList<Guid>? TenantScope)
    {
        public string Source { get; init; } = "direct";
    }

    /// <summary>
    /// A small stateful fake of one tenant's management API, just enough of it to prove
    /// &#167;27.6's convergence property end to end. See the remark on
    /// <see cref="ManifestAdditionsTests"/> for why this exists alongside
    /// <see cref="ManagementTestBase"/> rather than instead of it.
    /// </summary>
    private sealed class TenantFake : HttpMessageHandler
    {
        private const string Now = "2026-09-24T00:00:00Z";

        internal readonly List<JsonObject> Resources = new();
        internal readonly List<JsonObject> Roles = new();
        internal readonly List<JsonObject> Groups = new();
        internal readonly List<JsonObject> Users = new();
        internal readonly List<JsonObject> ServiceAccounts = new();
        internal readonly List<Assignment> Assignments = new();
        internal readonly List<RecordedRequest> Requests = new();

        /// <summary>Refuses an assign that names this resource, with a 400 — the fault the
        /// binding-update restore is tested against.</summary>
        internal Guid? RefuseAssignAt;

        /// <summary>Refuses this many assigns, then accepts again.</summary>
        internal int RefuseNextAssigns;

        /// <summary>Cancels the caller's token while the next assign is in flight.</summary>
        internal CancellationTokenSource? CancelOnAssign;

        /// <summary>Carries the next unassign out, then cancels the caller's token before it is answered.</summary>
        internal CancellationTokenSource? CancelOnUnassign;

        /// <summary>Refuses every unassign.</summary>
        internal bool RefuseUnassign;

        /// <summary>Completes when the server is holding a request it will not answer.</summary>
        internal readonly TaskCompletionSource Held = new(TaskCreationOptions.RunContinuationsAsynchronously);

        /// <summary>Holds the next unassign until <see cref="ReleaseUnassign"/> completes.</summary>
        internal bool HoldUnassign;

        /// <summary>The same, with the removal already visible to reads.</summary>
        internal bool HoldUnassignAfterRemoving;

        internal readonly TaskCompletionSource ReleaseUnassign = new(TaskCreationOptions.RunContinuationsAsynchronously);

        /// <summary>Holds the next assign without carrying it out.</summary>
        internal bool HoldNextAssign;

        /// <summary>Holds every assign: the restore never answers either.</summary>
        internal bool HoldEveryAssign;

        /// <summary>Carries the next assign out and never answers it.</summary>
        internal bool HoldAssignAfterCarryingOut;

        /// <summary>Cancels the caller, then answers the unassign with this status, removing nothing.</summary>
        internal (CancellationTokenSource Cancel, int Status)? CancelThenAnswerUnassign;

        /// <summary>Cancels the caller while the plan reads a subject's roles, and answers normally.</summary>
        internal CancellationTokenSource? CancelOnRolesList;

        /// <summary>Refuses the second assign (the restore) with a <c>403</c> of its own.</summary>
        internal bool RefuseRestoreWithForbidden;

        private int _assigns;

        private async Task HoldAsync(CancellationToken cancellationToken)
        {
            Held.TrySetResult();
            await Task.Delay(Timeout.Infinite, cancellationToken).ConfigureAwait(false);
        }

        /// <summary>Every unassign finds the assignment already gone: <c>404</c> (contract 1.75).</summary>
        internal bool UnassignAlreadyGone;

        /// <summary>With a <c>404</c>: a body that is not AXIAM's own.</summary>
        internal string? NotFoundBody;

        /// <summary>Refuses EVERY assign, regardless of resource — used to prove the
        /// restore-also-fails branch of a rebind (RestoreSucceeded: false).</summary>
        internal bool RefuseAllAssigns;

        private static JsonValue Str(string s) => JsonValue.Create(s)!;

        private static JsonValue? StrOrNull(string? s) => s is null ? null : JsonValue.Create(s);

        private static JsonValue Bool(bool b) => JsonValue.Create(b)!;

        private static JsonValue GuidNode(Guid g) => JsonValue.Create(g.ToString())!;

        private static JsonValue? GuidOrNull(Guid? g) => g is null ? null : JsonValue.Create(g.Value.ToString());

        private static Guid? NodeGuid(JsonNode? node) => node is null ? null : Guid.Parse(node.GetValue<string>());

        internal Guid SeedResource(
            string name, JsonObject? metadata = null, Guid? parent = null, string resourceType = "site")
        {
            Guid id = Guid.NewGuid();
            Resources.Add(new JsonObject
            {
                ["id"] = GuidNode(id),
                ["tenant_id"] = GuidNode(TenantId),
                ["name"] = Str(name),
                ["resource_type"] = Str(resourceType),
                ["parent_id"] = GuidOrNull(parent),
                ["metadata"] = (metadata ?? new JsonObject()).DeepClone(),
                ["created_at"] = Str(Now),
                ["updated_at"] = Str(Now),
            });
            return id;
        }

        internal Guid SeedRole(string name, bool isGlobal)
        {
            Guid id = Guid.NewGuid();
            Roles.Add(new JsonObject
            {
                ["id"] = GuidNode(id),
                ["tenant_id"] = GuidNode(TenantId),
                ["name"] = Str(name),
                ["description"] = Str(name),
                ["is_global"] = Bool(isGlobal),
                ["created_at"] = Str(Now),
                ["updated_at"] = Str(Now),
            });
            return id;
        }

        internal Guid SeedUser(string username)
        {
            Guid id = Guid.NewGuid();
            Users.Add(UserJson(id, username));
            return id;
        }

        internal Guid SeedGroup(string name)
        {
            Guid id = Guid.NewGuid();
            Groups.Add(new JsonObject
            {
                ["id"] = GuidNode(id),
                ["tenant_id"] = GuidNode(TenantId),
                ["name"] = Str(name),
                ["description"] = Str(name),
                ["metadata"] = new JsonObject(),
                ["created_at"] = Str(Now),
                ["updated_at"] = Str(Now),
            });
            return id;
        }

        internal Guid SeedServiceAccount(string name)
        {
            Guid id = Guid.NewGuid();
            ServiceAccounts.Add(SaJson(id, name, null));
            return id;
        }

        internal void SeedAssignment(Assignment a) => Assignments.Add(a);

        private static JsonObject UserJson(Guid id, string username) => new()
        {
            ["id"] = GuidNode(id),
            ["tenant_id"] = GuidNode(TenantId),
            ["username"] = Str(username),
            ["email"] = Str($"{username}@example.test"),
            ["status"] = Str("Active"),
            ["mfa_enabled"] = Bool(false),
            ["email_verified"] = Bool(true),
            ["metadata"] = new JsonObject(),
            ["failed_login_attempts"] = JsonValue.Create(0)!,
            ["is_locked"] = Bool(false),
            ["created_at"] = Str(Now),
            ["updated_at"] = Str(Now),
        };

        private static JsonObject SaJson(Guid id, string name, string? description) => new()
        {
            ["id"] = GuidNode(id),
            ["tenant_id"] = GuidNode(TenantId),
            ["name"] = Str(name),
            ["description"] = StrOrNull(description),
            ["client_id"] = Str($"client-{id}"),
            ["status"] = Str("Active"),
            ["created_at"] = Str(Now),
            ["updated_at"] = Str(Now),
        };

        private static JsonObject Page(IEnumerable<JsonObject> items)
        {
            List<JsonObject> list = items.ToList();
            return new JsonObject
            {
                ["items"] = new JsonArray(list.Select(i => (JsonNode)i.DeepClone()).ToArray()),
                ["total"] = JsonValue.Create(list.Count)!,
                ["offset"] = JsonValue.Create(0)!,
                ["limit"] = JsonValue.Create(200)!,
            };
        }

        private static Guid? ParseQueryGuid(string rawQuery, string key)
        {
            foreach (string pair in rawQuery.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
            {
                int eq = pair.IndexOf('=', StringComparison.Ordinal);
                if (eq > 0 && Uri.UnescapeDataString(pair[..eq]) == key)
                {
                    return Guid.TryParse(Uri.UnescapeDataString(pair[(eq + 1)..]), out Guid g) ? g : null;
                }
            }

            return null;
        }

        protected override async Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken)
        {
            string path = request.RequestUri!.AbsolutePath;
            string method = request.Method.Method;
            string query = request.RequestUri.Query;
            string bodyText = request.Content is null
                ? string.Empty
                : await request.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
            Requests.Add(new RecordedRequest(method, path, query, bodyText));
            JsonNode? body = bodyText.Length > 0 ? JsonNode.Parse(bodyText) : null;

            string[] segments = path.StartsWith("/api/v1/", StringComparison.Ordinal)
                ? path["/api/v1/".Length..].Split('/', StringSplitOptions.RemoveEmptyEntries)
                : Array.Empty<string>();

            static HttpResponseMessage Json(int status, JsonNode? node) => new((HttpStatusCode)status)
            {
                Content = new StringContent(node?.ToJsonString() ?? string.Empty, Encoding.UTF8, "application/json"),
            };

            static HttpResponseMessage Text(int status, string text) =>
                new((HttpStatusCode)status) { Content = new StringContent(text) };

            static HttpResponseMessage Empty(int status) => new((HttpStatusCode)status);

            switch (method, segments)
            {
                case ("GET", ["resources"]):
                    return Json(200, Page(Resources));

                case ("GET", ["resources", _, "scopes"]):
                    return Json(200, new JsonArray());

                case ("POST", ["resources"]):
                {
                    Guid id = Guid.NewGuid();
                    JsonNode? metadata = body!["metadata"];
                    var created = new JsonObject
                    {
                        ["id"] = GuidNode(id),
                        ["tenant_id"] = GuidNode(TenantId),
                        ["name"] = body["name"]!.DeepClone(),
                        ["resource_type"] = body["resource_type"]!.DeepClone(),
                        ["parent_id"] = body["parent_id"]?.DeepClone(),
                        // The server stores {} for a resource created without any.
                        ["metadata"] = metadata is null ? new JsonObject() : metadata.DeepClone(),
                        ["created_at"] = Str(Now),
                        ["updated_at"] = Str(Now),
                    };
                    Resources.Add(created);
                    return Json(201, created.DeepClone());
                }

                case ("PUT", ["resources", var rid]):
                {
                    JsonObject r = Resources.First(x => x["id"]!.GetValue<string>() == rid);
                    if (body is JsonObject rbo)
                    {
                        foreach (string field in new[] { "metadata", "resource_type" })
                        {
                            if (rbo.ContainsKey(field))
                            {
                                r[field] = rbo[field]?.DeepClone();
                            }
                        }
                    }

                    return Json(200, r.DeepClone());
                }

                case ("GET", ["permissions"]):
                    return Json(200, Page(Array.Empty<JsonObject>()));

                case ("GET", ["roles"]):
                    return Json(200, Page(Roles));

                case ("POST", ["roles"]):
                {
                    Guid id = Guid.NewGuid();
                    var created = new JsonObject
                    {
                        ["id"] = GuidNode(id),
                        ["tenant_id"] = GuidNode(TenantId),
                        ["name"] = body!["name"]!.DeepClone(),
                        ["description"] = body["description"]!.DeepClone(),
                        ["is_global"] = body["is_global"] is { } g ? g.DeepClone() : Bool(false),
                        ["created_at"] = Str(Now),
                        ["updated_at"] = Str(Now),
                    };
                    Roles.Add(created);
                    return Json(201, created.DeepClone());
                }

                case ("GET", ["roles", _, "permissions"]):
                    return Json(200, new JsonArray());

                case ("GET", [var kindSubj, var subjId, "roles"])
                    when kindSubj is "users" or "groups" or "service-accounts":
                {
                    Guid subject = Guid.Parse(subjId);
                    CancelOnRolesList?.Cancel();
                    var rows = new JsonArray();
                    foreach (Assignment a in Assignments.Where(a => a.Subject == subject && a.Kind == kindSubj))
                    {
                        JsonObject role = Roles.First(r => r["id"]!.GetValue<string>() == a.Role.ToString());
                        var row = new JsonObject
                        {
                            ["role"] = role.DeepClone(),
                            ["resource_id"] = GuidOrNull(a.ResourceId),
                            ["inherit"] = Bool(a.Inherit),
                        };
                        if (kindSubj == "users")
                        {
                            row["source"] = a.Source; // required on a user's row since contract 1.74
                        }

                        if (a.TenantScope is { } ts)
                        {
                            row["tenant_scope"] = new JsonArray(ts.Select(t => (JsonNode)GuidNode(t)).ToArray());
                        }

                        rows.Add(row);
                    }

                    return Json(200, rows);
                }

                case ("POST", ["roles", var roleIdStr, var kindAssign])
                    when kindAssign is "users" or "groups" or "service-accounts":
                {
                    Guid roleId = Guid.Parse(roleIdStr);
                    string subjectField = kindAssign switch
                    {
                        "users" => "user_id",
                        "groups" => "group_id",
                        _ => "service_account_id",
                    };
                    Guid subject = Guid.Parse(body![subjectField]!.GetValue<string>());
                    Guid? resourceId = NodeGuid(body["resource_id"]);
                    if (CancelOnAssign is { } onAssign)
                    {
                        CancelOnAssign = null;
                        onAssign.Cancel();
                        cancellationToken.ThrowIfCancellationRequested();
                    }

                    if (RefuseRestoreWithForbidden && ++_assigns > 1)
                    {
                        return Text(403, "the restore is forbidden");
                    }

                    if (HoldEveryAssign || HoldNextAssign)
                    {
                        HoldNextAssign = false;
                        await HoldAsync(cancellationToken).ConfigureAwait(false);
                    }

                    if (RefuseAllAssigns || RefuseNextAssigns-- > 0 || (resourceId is not null && resourceId == RefuseAssignAt))
                    {
                        return Text(400, "resource refuses this assignment");
                    }

                    // One assignment per subject, role and resource.
                    if (Assignments.Any(a => a.Role == roleId && a.Subject == subject && a.ResourceId == resourceId))
                    {
                        return Text(409, "already assigned");
                    }

                    bool inherit = body["inherit"] is { } iv && iv.GetValueKind() != JsonValueKind.Null
                        ? iv.GetValue<bool>()
                        : true;
                    IReadOnlyList<Guid>? tenantScope = body["tenant_scope"] is JsonArray ta
                        ? ta.Select(t => Guid.Parse(t!.GetValue<string>())).ToList()
                        : null;
                    Assignments.Add(new Assignment(kindAssign, roleId, subject, resourceId, inherit, tenantScope));
                    if (HoldAssignAfterCarryingOut)
                    {
                        HoldAssignAfterCarryingOut = false;
                        await HoldAsync(cancellationToken).ConfigureAwait(false);
                    }

                    return Empty(204);
                }

                case ("DELETE", ["roles", var roleIdStr2, var kindUnassign, var subjectIdStr])
                    when kindUnassign is "users" or "groups" or "service-accounts":
                {
                    Guid roleId = Guid.Parse(roleIdStr2);
                    Guid subject = Guid.Parse(subjectIdStr);
                    if (RefuseUnassign)
                    {
                        return Text(400, "unassign refused");
                    }

                    if (CancelThenAnswerUnassign is { } answered)
                    {
                        answered.Cancel.Cancel();
                        return Text(answered.Status, "unassign answered");
                    }

                    Guid? resourceId = ParseQueryGuid(query, "resource_id");
                    int before = Assignments.Count;
                    if (HoldUnassign)
                    {
                        // As a server does: it goes on with the removal and answers when it is done.
                        HoldUnassign = false;
                        Held.TrySetResult();
                        await ReleaseUnassign.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
                    }

                    Assignments.RemoveAll(a => a.Role == roleId && a.Subject == subject && a.ResourceId == resourceId);
                    if (HoldUnassignAfterRemoving)
                    {
                        HoldUnassignAfterRemoving = false;
                        Held.TrySetResult();
                        await ReleaseUnassign.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
                    }


                    if (CancelOnUnassign is { } onUnassign)
                    {
                        CancelOnUnassign = null;
                        onUnassign.Cancel();
                        cancellationToken.ThrowIfCancellationRequested();
                    }

                    return Assignments.Count == before || UnassignAlreadyGone
                        ? Text(404, NotFoundBody ?? "{\"error\":\"not_found\",\"message\":\"gone\"}")
                        : Empty(204);
                }

                case ("GET", ["groups"]):
                    return Json(200, Page(Groups));

                case ("GET", ["groups", _, "members"]):
                    return Json(200, Page(Array.Empty<JsonObject>()));

                case ("POST", ["groups"]):
                {
                    Guid id = Guid.NewGuid();
                    var created = new JsonObject
                    {
                        ["id"] = GuidNode(id),
                        ["tenant_id"] = GuidNode(TenantId),
                        ["name"] = body!["name"]!.DeepClone(),
                        ["description"] = body["description"]!.DeepClone(),
                        ["metadata"] = new JsonObject(),
                        ["created_at"] = Str(Now),
                        ["updated_at"] = Str(Now),
                    };
                    Groups.Add(created);
                    return Json(201, created.DeepClone());
                }

                case ("GET", ["users"]):
                    return Json(200, Page(Users));

                case ("POST", ["users"]):
                {
                    JsonObject created = UserJson(Guid.NewGuid(), body!["username"]!.GetValue<string>());
                    Users.Add(created);
                    return Json(201, created.DeepClone());
                }

                case ("GET", ["service-accounts"]):
                    return Json(200, Page(ServiceAccounts));

                case ("POST", ["service-accounts"]):
                {
                    Guid id = Guid.NewGuid();
                    string? description = body!["description"]?.GetValue<string>();
                    JsonObject created = SaJson(id, body["name"]!.GetValue<string>(), description);
                    ServiceAccounts.Add(created);
                    var withSecret = (JsonObject)created.DeepClone();
                    // Returned here, and by nothing else.
                    withSecret["client_secret"] = Str($"secret-of-{id}");
                    return Json(201, withSecret);
                }

                case ("PUT", ["service-accounts", var saId]):
                {
                    JsonObject a = ServiceAccounts.First(x => x["id"]!.GetValue<string>() == saId);
                    if (body is JsonObject sbo && sbo.ContainsKey("description"))
                    {
                        a["description"] = sbo["description"]?.DeepClone();
                    }

                    return Json(200, a.DeepClone());
                }

                default:
                    return Text(599, $"fake: unhandled {method} {path}");
            }
        }
    }
}
