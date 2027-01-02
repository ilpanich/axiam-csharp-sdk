using System.Net;
using System.Text;
using System.Text.Json;
using Axiam.Sdk.Auth;
using Axiam.Sdk.Core;
using Xunit;

namespace Axiam.Sdk.Tests.Conformance;

/// <summary>The <c>revocation_feed</c> group and the timing tests of CONTRACT.md &#167;10.4.</summary>
public sealed class RevocationFeedVectorTests
{
    private static readonly Uri BaseUrl = new("https://axiam.test");
    private static readonly string Sid = "99999999-9999-4999-8999-999999999999";

    public static TheoryData<string> CaseNames => Vectors.Names("revocation_feed");

    [Theory]
    [MemberData(nameof(CaseNames))]
    public async Task Vector(string name)
    {
        JsonElement c = Vectors.Case("revocation_feed", name);
        string held = Document(Vectors.Group("revocation_feed").GetProperty("held_sid").GetString()!);
        int calls = 0;
        var feed = new RevocationFeed(Client(_ => Task.FromResult(++calls == 1
            ? Answer(HttpStatusCode.OK, held)
            : Answer((HttpStatusCode)c.GetProperty("status").GetInt32(), c.GetProperty("body").GetString()!))), BaseUrl);

        await feed.RefreshAsync();
        await feed.RefreshAsync();

        foreach (JsonElement sid in c.GetProperty("revoked").EnumerateArray())
        {
            Assert.True(await feed.IsRevokedAsync(sid.GetString()), $"{name}: {sid} is revoked");
        }

        foreach (JsonElement sid in c.GetProperty("admitted").EnumerateArray())
        {
            Assert.False(await feed.IsRevokedAsync(sid.GetString()), $"{name}: {sid} is admitted");
        }

        Assert.True(c.GetProperty("set").GetString() is "replaced" or "kept", "unknown set value");
    }

    [Fact]
    public async Task GuardsOnAStaleSetAreAnsweredAtOnceAndShareOneRequest()
    {
        var release = new TaskCompletionSource<HttpResponseMessage>();
        int calls = 0;
        var feed = new RevocationFeed(Client(_ => Interlocked.Increment(ref calls) == 1
            ? Task.FromResult(Answer(HttpStatusCode.OK, Document(Sid)))
            : release.Task), BaseUrl);
        await feed.RefreshAsync();
        feed.TimeProvider = () => DateTimeOffset.UtcNow.AddMinutes(1);

        bool[] answers = await Task.WhenAll(Enumerable.Range(0, 20).Select(_ => feed.IsRevokedAsync(Sid)))
            .WaitAsync(TimeSpan.FromSeconds(3));

        Assert.All(answers, Assert.True);
        await Until(() => Volatile.Read(ref calls) == 2);
        Task joined = feed.RefreshAsync();
        release.SetResult(Answer(HttpStatusCode.OK, Document()));
        await joined;
        Assert.Equal(2, calls);
    }

    [Fact]
    public async Task GuardsBeforeTheFirstAnswerShareItAndACancelledOneStopsNothing()
    {
        var release = new TaskCompletionSource<HttpResponseMessage>();
        int calls = 0;
        var feed = new RevocationFeed(Client(_ =>
        {
            Interlocked.Increment(ref calls);
            return release.Task;
        }), BaseUrl);
        using var first = new CancellationTokenSource();

        Task<bool> cancelled = feed.IsRevokedAsync(Sid, first.Token);
        Task<bool>[] others = Enumerable.Range(0, 20).Select(_ => feed.IsRevokedAsync(Sid)).ToArray();
        await first.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => cancelled);
        release.SetResult(Answer(HttpStatusCode.OK, Document(Sid)));

        Assert.All(await Task.WhenAll(others), Assert.True);
        Assert.Equal(1, calls);
    }

    [Fact]
    public async Task AFeedThatSendsNothingHoldsNoGuardLongerThanTheTimeout()
    {
        var feed = new RevocationFeed(Client(_ => new TaskCompletionSource<HttpResponseMessage>().Task), BaseUrl);

        Assert.False(await feed.IsRevokedAsync(Sid).WaitAsync(RevocationFeed.FetchTimeout + TimeSpan.FromSeconds(5)));
    }

    [Fact]
    public async Task TheHeldSetAgesOutAfterItsTtl()
    {
        var feed = new RevocationFeed(Client(_ => Task.FromResult(Answer(HttpStatusCode.OK, Document(Sid)))), BaseUrl);
        await feed.RefreshAsync();
        Assert.True(await feed.IsRevokedAsync(Sid));

        // The refetch this starts is not waited for, so the answer is the aged set's.
        feed.TimeProvider = () => DateTimeOffset.UtcNow.AddSeconds(901);

        Assert.False(await feed.IsRevokedAsync(Sid));
    }

    [Fact]
    public async Task AnUnchangedAnswerKeepsTheSetAndRetryAfterPostponesThePoll()
    {
        var conditional = new List<string>();
        int calls = 0;
        var feed = new RevocationFeed(Client(request =>
        {
            conditional.Add(request.Headers.IfNoneMatch.ToString());
            HttpResponseMessage response = ++calls switch
            {
                1 => Answer(HttpStatusCode.OK, Document(Sid)),
                2 => Answer(HttpStatusCode.NotModified, string.Empty),
                _ => Answer(HttpStatusCode.TooManyRequests, string.Empty),
            };
            response.Headers.ETag = new System.Net.Http.Headers.EntityTagHeaderValue("\"v1\"");
            response.Headers.RetryAfter = new System.Net.Http.Headers.RetryConditionHeaderValue(TimeSpan.FromSeconds(120));
            return Task.FromResult(response);
        }), BaseUrl);

        await feed.RefreshAsync();
        await feed.RefreshAsync();
        Assert.True(await feed.IsRevokedAsync(Sid));
        await feed.RefreshAsync();

        DateTimeOffset later = DateTimeOffset.UtcNow.AddSeconds(60);
        feed.TimeProvider = () => later;
        await feed.IsRevokedAsync(Sid);
        await Task.Delay(100);

        Assert.Equal(["", "\"v1\"", "\"v1\""], conditional);
    }

    [Fact]
    public async Task ThreeFailuresAreReportedOnceAndSoIsTheNextSuccess()
    {
        var events = new List<RevocationFeedEvent>();
        int calls = 0;
        var handler = new Handler(_ => Task.FromResult(++calls <= 4
            ? Answer(HttpStatusCode.InternalServerError, string.Empty)
            : Answer(HttpStatusCode.OK, Document())));
        var options = new Axiam.Sdk.Options.AxiamClientOptions
        {
            BaseUrl = BaseUrl,
            TenantId = "acme",
            TelemetryHook = e =>
            {
                if (e is RevocationFeedEvent feedEvent)
                {
                    events.Add(feedEvent);
                }
            },
        };
        using AxiamClient client = AxiamClient.CreateForTesting(BaseUrl, "acme", options, handler);
        var feed = new RevocationFeed(client);

        for (int i = 0; i < 6; i++)
        {
            await feed.RefreshAsync();
        }

        Assert.Equal(
            [(3, false), (0, true)],
            events.Select(e => (e.ConsecutiveFailures, e.Recovered)));
    }

    private static async Task Until(Func<bool> condition)
    {
        for (int i = 0; i < 500 && !condition(); i++)
        {
            await Task.Delay(10);
        }

        Assert.True(condition());
    }

    private static string Document(params string[] sids) => JsonSerializer.Serialize(new
    {
        alg = "SHA-256",
        issued_at = 1798761600,
        ttl = 900,
        revoked = sids.Select(RevocationFeed.EntryFor),
    });

    private static HttpResponseMessage Answer(HttpStatusCode status, string body) =>
        new(status) { Content = new StringContent(body, Encoding.UTF8, "application/json") };

    private static HttpClient Client(Func<HttpRequestMessage, Task<HttpResponseMessage>> answer) => new(new Handler(answer));

    private sealed class Handler(Func<HttpRequestMessage, Task<HttpResponseMessage>> answer) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken) => answer(request);
    }
}
