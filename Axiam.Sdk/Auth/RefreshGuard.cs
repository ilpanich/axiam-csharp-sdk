using System.Threading;
using System.Threading.Tasks;
using Axiam.Sdk.Core;

namespace Axiam.Sdk.Auth;

/// <summary>
/// Single-flight token-refresh guard (D-10, CONTRACT.md &#167;9): guarantees exactly
/// one in-flight refresh call at a time, regardless of how many concurrent callers
/// observe an expired/near-expiry access token. One instance is constructed per
/// <c>AxiamClient</c> and shared across the REST and gRPC transports (D-10's
/// "one guard across REST + gRPC on one client" requirement) — never a second
/// instance per transport.
/// </summary>
/// <remarks>
/// Correctness invariants (CONTRACT.md &#167;9):
/// <list type="bullet">
/// <item><description>Concurrent callers join the refresh in flight and receive that one call's outcome.</description></item>
/// <item><description>A failed refresh is never handed to a later caller: the next one starts a new call
/// (&#167;9.3: no retry loop inside the guard itself).</description></item>
/// <item><description>A settled refresh is not handed out again as current (rule 6(d)). The one exception is a
/// request refused with an earlier token than the one that refresh issued: it is replayed with the settled
/// result instead of rotating the refresh token once per late <c>401</c>.</description></item>
/// </list>
/// </remarks>
public sealed class RefreshGuard : IDisposable
{
    private static readonly TimeSpan FreshnessMargin = TimeSpan.FromSeconds(5);

    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly Func<CancellationToken, Task<TokenPair>> _doRefresh;
    private readonly CancellationTokenSource _closed = new();

    // Taken once: the source is disposed on close, and its Token property would then throw to a
    // caller that passed the closed check just before. The token itself stays usable.
    private readonly CancellationToken _closedToken;
    // Set before anything else a close does, so that no caller sees an open guard from then on.
    private volatile bool _disposed;
    private Task<TokenPair>? _inFlight;
    private int _changes;
    private int _epoch;

    // §9 rules 8 and 9: which login or logout was issued last, and in which call flow. A response is committed to
    // the session under CommitGate, so that a change or a close cannot come between the check and the write.
    private long _latestChange;
    private readonly AsyncLocal<long?> _changeOfThisFlow = new();

    internal object CommitGate { get; } = new();

    /// <summary>The login or logout the calling flow belongs to, or <c>null</c> outside one.</summary>
    internal long? ChangeOfThisFlow => _changeOfThisFlow.Value;

    internal bool IsClosed => _disposed;

    internal bool IsLatestChange(long change) => !IsClosed && change == Volatile.Read(ref _latestChange);

    /// <summary>CONTRACT.md &#167;9 rule 9: asked before each request of a sign-in. One that a later sign-in, a logout
    /// or a close has overtaken sends nothing more.</summary>
    internal void RequireLatestChange()
    {
        if (ChangeOfThisFlow is { } own && !IsLatestChange(own))
        {
            throw new AuthError("a later logout, login or close replaced this sign-in");
        }
    }

    // Test seam (InternalsVisibleTo): awaited after a refresh's outcome has been accepted and before the
    // caller gets it, so that a test can place a login between the guard's return and the replay.
    internal Func<Task>? AfterRefreshForTesting { get; set; }

    // Test seam: run by Dispose between marking the guard closed and aborting the refresh in flight.
    internal Action? WhileClosingForTesting { get; set; }

    /// <summary>Constructs a <see cref="RefreshGuard"/> around the given refresh delegate.</summary>
    /// <param name="doRefresh">
    /// Performs the actual token-refresh call (e.g. <c>POST /api/v1/auth/refresh</c>).
    /// Invoked at most once per in-flight refresh, regardless of how many concurrent
    /// callers invoke <see cref="RefreshIfNeededAsync"/> (&#167;9 single-flight guarantee).
    /// </param>
    public RefreshGuard(Func<CancellationToken, Task<TokenPair>> doRefresh)
    {
        _doRefresh = doRefresh ?? throw new ArgumentNullException(nameof(doRefresh));
        _closedToken = _closed.Token;
    }

    /// <summary>
    /// The session generation: it changes with every login, logout and close, and not with a refresh. A request
    /// captures it before it is first sent (CONTRACT.md &#167;9 rule 8). Negative while the session is changing
    /// or the guard is closed, which <see cref="IsCurrent"/> never accepts.
    /// </summary>
    internal int Generation
    {
        get
        {
            // The epoch first: a change that starts after this read either leaves _changes raised or has raised
            // the epoch again by the time it ends.
            int epoch = Volatile.Read(ref _epoch);
            return Volatile.Read(ref _changes) > 0 || IsClosed ? -1 : epoch;
        }
    }

    /// <summary>Whether the session is still the one <paramref name="generation"/> was captured from.</summary>
    internal bool IsCurrent(int generation) => generation >= 0 && generation == Generation;

    /// <summary>
    /// The refresh for a request sent in <paramref name="generation"/> with <paramref name="refused"/> as its
    /// access token: refuses with <see cref="AuthError"/>, without a refresh, when the session has changed since.
    /// A settled refresh serves it only if that issued a different token from the refused one.
    /// </summary>
    internal async Task<TokenPair> RefreshForRequestAsync(int generation, string? refused, CancellationToken cancellationToken)
    {
        if (!IsCurrent(generation))
        {
            throw Superseded();
        }

        TokenPair pair = await RefreshAsync(refused, cancellationToken).ConfigureAwait(false);
        return IsCurrent(generation) ? pair : throw Superseded();
    }

    /// <summary>
    /// Refreshes: joins the refresh in flight, or starts one. A refresh that has already settled is not handed
    /// out again (CONTRACT.md &#167;9 rule 6(d)), so a call made after it goes to the wire.
    /// </summary>
    public Task<TokenPair> RefreshIfNeededAsync(CancellationToken cancellationToken = default) =>
        RefreshAsync(refused: null, cancellationToken);

    private async Task<TokenPair> RefreshAsync(string? refused, CancellationToken cancellationToken)
    {
        Task<TokenPair> refresh;
        int epoch;
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            // Read before _changes, which SupersedeAsync raises first: no interleaving escapes both.
            epoch = Volatile.Read(ref _epoch);
            if (Volatile.Read(ref _changes) > 0 || IsClosed)
            {
                throw Superseded();
            }

            // Join the refresh in flight. A settled one serves only a request that was refused with an EARLIER
            // token than the one it issued (a late 401), and only while that is still fresh. Anything else —
            // none yet, a failed one, a stale one, a caller with no refused token — starts exactly one new
            // refresh; a failure is never cached (CONTRACT.md §9.3).
            if (_inFlight is not { } current || (current.IsCompleted && !Supersedes(current, refused)))
            {
                // §9 rule 8: no caller's token. The call is shared, so one caller giving up must neither
                // abort it nor decide its outcome for the others.
                _inFlight = _doRefresh(_closedToken);
            }

            refresh = _inFlight;
        }
        finally
        {
            _gate.Release();
        }

        // Awaited outside the gate; cancelling stops only this caller's wait.
        TokenPair pair;
        try
        {
            pair = await refresh.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception) when ((epoch != Volatile.Read(ref _epoch) || IsClosed) && !cancellationToken.IsCancellationRequested)
        {
            throw Superseded();
        }

        if (epoch != Volatile.Read(ref _epoch) || IsClosed)
        {
            throw Superseded();
        }

        if (AfterRefreshForTesting is { } hook)
        {
            await hook().ConfigureAwait(false);
        }

        return pair;
    }

    /// <summary>
    /// CONTRACT.md &#167;9 rule 8: called before a login or a logout. Waits out a refresh in flight, so that
    /// whatever it writes is written before the new request is sent; its callers fail with
    /// <see cref="AuthError"/>, as does anyone asking for a refresh until the result is disposed.
    /// </summary>
    internal Task<IDisposable> SupersedeAsync(CancellationToken cancellationToken)
    {
        lock (CommitGate)
        {
            // Not an async method: the value has to flow to the caller, which sends the change's requests.
            _changeOfThisFlow.Value = ++_latestChange;
            Interlocked.Increment(ref _changes);
            Interlocked.Increment(ref _epoch);
        }

        return WaitOutRefreshAsync(cancellationToken);
    }

    private async Task<IDisposable> WaitOutRefreshAsync(CancellationToken cancellationToken)
    {
        var change = new Change(this);
        try
        {
            await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
            Task<TokenPair>? live = _inFlight;
            _gate.Release();
            if (live is not null)
            {
                change.Running = live.IsCompleted ? null : live;
                await ((Task)live.WaitAsync(cancellationToken)).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
                cancellationToken.ThrowIfCancellationRequested();

                // Nothing can have replaced it: no refresh starts while _changes is raised.
                _inFlight = null;
            }

            return change;
        }
        catch
        {
            change.Dispose();
            throw;
        }
    }

    private static bool Supersedes(Task<TokenPair> settled, string? refused) =>
        refused is not null
        && settled.IsCompletedSuccessfully
        && !string.Equals(settled.Result.AccessToken.Reveal(), refused, StringComparison.Ordinal)
        && settled.Result.ExpiresAt > DateTimeOffset.UtcNow + FreshnessMargin;

    private static AuthError Superseded() =>
        new("the session was replaced or closed while this call was waiting for a token refresh");

    internal sealed class Change(RefreshGuard guard) : IDisposable
    {
        /// <summary>The refresh that was still on the wire when this change waited for it, or <c>null</c>.</summary>
        internal Task<TokenPair>? Running { get; set; }

        public void Dispose()
        {
            // A new generation at the end too: a request captured while the change ran belongs to neither side.
            Interlocked.Increment(ref guard._epoch);
            Interlocked.Decrement(ref guard._changes);
        }
    }

    /// <summary>Closes the guard: a refresh in flight is aborted and its callers fail with <see cref="AuthError"/>.</summary>
    public void Dispose()
    {
        lock (CommitGate)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            Interlocked.Increment(ref _epoch);
        }

        WhileClosingForTesting?.Invoke();
        _closed.Cancel();
        _closed.Dispose();
        // The gate is not disposed: a caller queued on it would never be woken, and a later one gets this
        // guard's AuthError instead of an ObjectDisposedException. It holds nothing that needs releasing.
    }
}
