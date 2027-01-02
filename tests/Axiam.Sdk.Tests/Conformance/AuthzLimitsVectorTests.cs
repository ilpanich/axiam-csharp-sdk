using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using Axiam.Sdk.Core;
using Axiam.Sdk.Options;
using Axiam.Sdk.Rest;
using Axiam.Sdk.Tests.Fixtures;
using Xunit;

namespace Axiam.Sdk.Tests.Conformance;

/// <summary>The <c>authz_limits</c> group (CONTRACT.md &#167;11.2 rule 15). This SDK splits a long batch.</summary>
public sealed class AuthzLimitsVectorTests
{
    private static readonly Uri BaseUrl = new("https://axiam.test");

    public static TheoryData<string> Names => Vectors.Names("authz_limits");

    [Theory]
    [MemberData(nameof(Names))]
    public async Task AnOverLongNameIsRefused_NeverCutNorRetried(string name)
    {
        JsonElement c = Vectors.Case("authz_limits", name);
        string value = c.GetProperty("value").GetString()!;
        bool accepted = Vectors.Accepts(c);
        // The server decides: it answers 400 above 256 bytes, and the SDK sends the name as it is.
        var handler = new Handler(accepted ? null : HttpStatusCode.BadRequest);
        using AxiamClient client = Client(handler);

        Task<bool> check = client.Authz.CheckAccessAsync(value, Guid.NewGuid(), value);

        if (accepted)
        {
            Assert.True(await check);
        }
        else
        {
            await Assert.ThrowsAsync<NetworkError>(() => check);
        }

        using JsonDocument body = JsonDocument.Parse(Assert.Single(handler.Bodies));
        Assert.Equal(value, body.RootElement.GetProperty("action").GetString());
        Assert.Equal(value, body.RootElement.GetProperty("scope").GetString());
    }

    public static TheoryData<int> BatchSizes =>
        [.. Vectors.Groups.GetProperty("authz_limits").GetProperty("batches").EnumerateArray().Select(b => b.GetProperty("items").GetInt32())];

    [Theory]
    [MemberData(nameof(BatchSizes))]
    public async Task ALongBatchIsSplitInOrder(int items)
    {
        JsonElement batch = Vectors.Groups.GetProperty("authz_limits").GetProperty("batches").EnumerateArray()
            .Single(b => b.GetProperty("items").GetInt32() == items);
        var handler = new Handler(null);
        using AxiamClient client = Client(handler);
        AuthzRestClient.AccessCheck[] checks =
            [.. Enumerable.Range(0, items).Select(i => new AuthzRestClient.AccessCheck($"a{i}", Guid.NewGuid()))];

        IReadOnlyList<AccessDecision> decisions = await client.Authz.BatchCheckDecisionsAsync(checks);

        Assert.Equal(checks.Select(c => c.Action), decisions.Select(d => d.Reason));
        Assert.Equal(
            batch.GetProperty("split_into").EnumerateArray().Select(n => n.GetInt32()),
            handler.Bodies.Select(b => JsonDocument.Parse(b).RootElement.GetProperty("checks").GetArrayLength()));
    }

    [Fact]
    public async Task OneFailedPartFailsTheWholeCall()
    {
        var handler = new Handler(HttpStatusCode.BadRequest) { FailFrom = 2 };
        using AxiamClient client = Client(handler);
        AuthzRestClient.AccessCheck[] checks =
            [.. Enumerable.Range(0, 250).Select(i => new AuthzRestClient.AccessCheck($"a{i}", Guid.NewGuid()))];

        await Assert.ThrowsAsync<NetworkError>(() => client.Authz.BatchCheckAsync(checks));
        Assert.Equal(2, handler.Bodies.Count);
    }

    private static AxiamClient Client(Handler handler) => AxiamClient.CreateForTesting(
        BaseUrl, "acme", new AxiamClientOptions { BaseUrl = BaseUrl, TenantId = "acme" }, handler).SignedIn();

    private sealed class Handler(HttpStatusCode? failure) : HttpMessageHandler
    {
        public List<string> Bodies { get; } = [];

        public int FailFrom { get; init; } = 1;

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Bodies.Add(await request.Content!.ReadAsStringAsync(cancellationToken));
            if (failure is { } status && Bodies.Count >= FailFrom)
            {
                return new HttpResponseMessage(status) { Content = new StringContent("{}", Encoding.UTF8, "application/json") };
            }

            using JsonDocument body = JsonDocument.Parse(Bodies[^1]);
            string answer = body.RootElement.TryGetProperty("checks", out JsonElement checks)
                ? JsonSerializer.Serialize(new
                {
                    results = checks.EnumerateArray().Select(c => new { allowed = true, reason = c.GetProperty("action").GetString() }),
                })
                : """{"allowed":true}""";
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(answer, Encoding.UTF8, "application/json") };
        }
    }
}
