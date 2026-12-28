using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Axiam.Sdk.Auth;
using Axiam.Sdk.Core;
using Xunit;

namespace Axiam.Sdk.Tests;

/// <summary>
/// SC#2 regression suite (CONTRACT.md &#167;9, D-10): proves <see cref="RefreshGuard"/>
/// collapses N concurrent callers into exactly one underlying refresh, and that a failed
/// refresh is propagated to every waiter without ever being cached as a "poisoned"
/// result for the next call.
/// </summary>
[Trait("Category", "Fast")]
public class RefreshGuardSingleFlightTests
{
    private const string Tenant = "acme";

    private static TokenPair FreshTokenPair(int sequence) =>
        new(
            Sensitive.Of($"access-{sequence}"),
            Sensitive.Of($"refresh-{sequence}"),
            DateTimeOffset.UtcNow.AddMinutes(15));

    /// <summary>
    /// SC#2: 5 concurrent tasks calling the guard against an expired token trigger
    /// exactly 1 underlying refresh; all 5 receive the identical fresh <see cref="TokenPair"/>
    /// instance (proving result sharing, not 5 independent — merely equal-looking — refreshes).
    /// </summary>
    [Fact]
    public async Task FiveConcurrentCallers_TriggerExactlyOneRefresh_AndShareTheSameResult()
    {
        int callCount = 0;
        TokenPair produced = FreshTokenPair(sequence: 1);

        var guard = new RefreshGuard(async ct =>
        {
            Interlocked.Increment(ref callCount);
            // Small delay widens the concurrency window so all 5 callers genuinely
            // queue up on the gate before the first refresh resolves.
            await Task.Delay(50, ct);
            return produced;
        });

        // ToArray() forces synchronous invocation of RefreshIfNeededAsync for all 5
        // callers before any of them observes the delegate's Task.Delay yielding —
        // this is what genuinely exercises the SemaphoreSlim queuing behavior rather
        // than 5 fully sequential calls.
        Task<TokenPair>[] tasks = Enumerable.Range(0, 5)
            .Select(_ => guard.RefreshIfNeededAsync())
            .ToArray();

        TokenPair[] results = await Task.WhenAll(tasks);

        Assert.Equal(1, callCount);
        Assert.All(results, r => Assert.Same(produced, r));
    }

    /// <summary>
    /// When the refresh delegate throws, the failing call observes that exception
    /// AND <c>_inFlight</c> is cleared — a follow-up call re-invokes the delegate
    /// rather than reusing a cached fault (&#167;9.3: no retry loop, but also no
    /// permanently-poisoned guard).
    /// </summary>
    [Fact]
    public async Task FailedRefresh_PropagatesException_AndIsNeverCachedForTheNextCall()
    {
        int callCount = 0;
        var guard = new RefreshGuard(async ct =>
        {
            Interlocked.Increment(ref callCount);
            await Task.Delay(10, ct);
            throw new AuthError("refresh rejected");
        });

        AuthError first = await Assert.ThrowsAsync<AuthError>(() => guard.RefreshIfNeededAsync());
        Assert.Equal("refresh rejected", first.Message);
        Assert.Equal(1, callCount);

        // Non-vacuous: if the guard had cached the fault, this second call would
        // still throw but callCount would remain 1. It must increment to 2, proving
        // the delegate was genuinely re-invoked, not short-circuited on a cached
        // faulted Task.
        AuthError second = await Assert.ThrowsAsync<AuthError>(() => guard.RefreshIfNeededAsync());
        Assert.Equal("refresh rejected", second.Message);
        Assert.Equal(2, callCount);
    }

    /// <summary>
    /// &#167;9 rule 2: all waiters queued behind a failing refresh receive that one call's failure, and the
    /// fault is not cached: the next call starts a new refresh.
    /// </summary>
    [Fact]
    public async Task ConcurrentCallers_AllObserveTheSameRefreshFailure()
    {
        int callCount = 0;
        var response = new TaskCompletionSource<TokenPair>();
        var guard = new RefreshGuard(_ =>
        {
            Interlocked.Increment(ref callCount);
            return response.Task;
        });

        Task<TokenPair>[] tasks = Enumerable.Range(0, 5)
            .Select(_ => guard.RefreshIfNeededAsync())
            .ToArray();
        response.SetException(new AuthError("refresh rejected"));

        foreach (Task<TokenPair> task in tasks)
        {
            AuthError error = await Assert.ThrowsAsync<AuthError>(() => task);
            Assert.Equal("refresh rejected", error.Message);
        }

        Assert.Equal(1, callCount);
        await Assert.ThrowsAsync<AuthError>(() => guard.RefreshIfNeededAsync());
        Assert.Equal(2, callCount);
    }

    /// <summary>
    /// &#167;9 rule 6(d): a caller arriving after a refresh has settled gets its own wire call, and that call's
    /// outcome, not the earlier one's.
    /// </summary>
    [Fact]
    public async Task ACallerArrivingAfterSettlement_GetsASecondWireCall_AndItsOutcome()
    {
        int callCount = 0;
        var guard = new RefreshGuard(_ => Task.FromResult(FreshTokenPair(Interlocked.Increment(ref callCount))));

        TokenPair first = await guard.RefreshIfNeededAsync();
        TokenPair second = await guard.RefreshIfNeededAsync();

        Assert.Equal(2, callCount);
        Assert.Equal("access-1", first.AccessToken.Reveal());
        Assert.Equal("access-2", second.AccessToken.Reveal());
    }

    /// <summary>&#167;9 rule 8 (contract 1.75): a cancelled caller neither aborts the shared refresh nor keeps the guard.</summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ACancelledCallerDoesNotDecideTheRefreshForTheOthers(bool cancelTheLeader)
    {
        int callCount = 0;
        var response = new TaskCompletionSource<TokenPair>();
        var guard = new RefreshGuard(ct =>
        {
            Interlocked.Increment(ref callCount);
            return response.Task.WaitAsync(ct);
        });
        using var cancelled = new CancellationTokenSource();

        Task<TokenPair> leader = guard.RefreshIfNeededAsync(cancelTheLeader ? cancelled.Token : CancellationToken.None);
        Task<TokenPair> waiter = guard.RefreshIfNeededAsync(cancelTheLeader ? CancellationToken.None : cancelled.Token);
        await cancelled.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => cancelTheLeader ? leader : waiter);

        TokenPair produced = FreshTokenPair(sequence: 1);
        response.SetResult(produced);
        Assert.Same(produced, await (cancelTheLeader ? waiter : leader));
        Assert.Equal(1, callCount);

        // The guard is not left held, and a later caller gets a refresh of its own (6d).
        await guard.RefreshIfNeededAsync();
        Assert.Equal(2, callCount);
    }

    [Fact]
    public async Task ClosingWithARefreshInFlightGivesNoCallerAnObjectDisposedException()
    {
        for (int round = 0; round < 50; round++)
        {
            var guard = new RefreshGuard(async ct =>
            {
                using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct);
                await Task.Delay(Timeout.Infinite, linked.Token);
                return FreshTokenPair(1);
            });
            Task<Exception?>[] callers = Enumerable.Range(0, 8)
                .Select(_ => Task.Run(() => Record.ExceptionAsync(() => guard.RefreshIfNeededAsync())))
                .ToArray();
            Task closing = Task.Run(() =>
            {
                guard.Dispose();
                guard.Dispose();
            });

            await closing.WaitAsync(TimeSpan.FromSeconds(30));
            foreach (Exception? error in await Task.WhenAll(callers).WaitAsync(TimeSpan.FromSeconds(30)))
            {
                Assert.IsType<AuthError>(error);
            }

            await Assert.ThrowsAsync<AuthError>(() => guard.RefreshIfNeededAsync());
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ACallMadeWhileTheGuardIsClosingGetsAuthError(bool refreshAnswersAtOnce)
    {
        var guard = new RefreshGuard(async ct =>
        {
            if (!refreshAnswersAtOnce)
            {
                await Task.Delay(Timeout.Infinite, ct);
            }

            return FreshTokenPair(1);
        });
        Task<TokenPair>? during = null;
        guard.WhileClosingForTesting = () => during = guard.RefreshIfNeededAsync();

        guard.Dispose();

        await Assert.ThrowsAsync<AuthError>(() => during!.WaitAsync(TimeSpan.FromSeconds(30)));
    }
}
