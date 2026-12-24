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
/// Correctness invariants (mirrors the Java sibling's <c>RefreshGuard</c> double-check-
/// after-lock structure, adapted to <see cref="SemaphoreSlim"/> + <see cref="Task{T}"/>
/// per CONTRACT.md &#167;9's locked C# mechanism):
/// <list type="bullet">
/// <item>
/// <description>
/// The refresh delegate is deliberately awaited WHILE still holding the gate. This is
/// what makes every concurrent caller queue on <c>_gate.WaitAsync</c>: the first caller
/// to acquire the gate assigns <c>_inFlight</c> and awaits it before releasing; any
/// caller that later acquires the gate finds <c>_inFlight</c> already completed (and,
/// if still fresh, reuses it) instead of starting a redundant refresh (SC#2: 5
/// concurrent callers against an expired token ⇒ exactly 1 underlying refresh).
/// </description>
/// </item>
/// <item>
/// <description>
/// On failure, <c>_inFlight</c> is cleared before rethrowing so a failed refresh is
/// NEVER cached for the next caller — the next call always starts a fresh refresh
/// attempt (&#167;9.3: no retry loop inside the guard itself; the caller must
/// re-authenticate from scratch).
/// </description>
/// </item>
/// <item>
/// <description>
/// A subsequent call reuses an already-completed result only when it is still fresh
/// (more than <see cref="FreshnessMargin"/> from expiry) — never a stale or faulted one.
/// </description>
/// </item>
/// </list>
/// </remarks>
public sealed class RefreshGuard : IDisposable
{
    private static readonly TimeSpan FreshnessMargin = TimeSpan.FromSeconds(5);

    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly Func<CancellationToken, Task<TokenPair>> _doRefresh;
    private readonly CancellationTokenSource _closed = new();
    private Task<TokenPair>? _inFlight;
    private int _changes;
    private int _epoch;

    // Test seam (InternalsVisibleTo): awaited after a refresh's outcome has been accepted and before the
    // caller gets it, so that a test can place a login between the guard's return and the replay.
    internal Func<Task>? AfterRefreshForTesting { get; set; }

    /// <summary>Constructs a <see cref="RefreshGuard"/> around the given refresh delegate.</summary>
    /// <param name="doRefresh">
    /// Performs the actual token-refresh call (e.g. <c>POST /api/v1/auth/refresh</c>).
    /// Invoked at most once per in-flight refresh, regardless of how many concurrent
    /// callers invoke <see cref="RefreshIfNeededAsync"/> (&#167;9 single-flight guarantee).
    /// </param>
    public RefreshGuard(Func<CancellationToken, Task<TokenPair>> doRefresh)
    {
        _doRefresh = doRefresh ?? throw new ArgumentNullException(nameof(doRefresh));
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
            return Volatile.Read(ref _changes) > 0 || _closed.IsCancellationRequested ? -1 : epoch;
        }
    }

    /// <summary>Whether the session is still the one <paramref name="generation"/> was captured from.</summary>
    internal bool IsCurrent(int generation) => generation >= 0 && generation == Generation;

    /// <summary>
    /// <see cref="RefreshIfNeededAsync(CancellationToken)"/> for a request sent in <paramref name="generation"/>:
    /// refuses with <see cref="AuthError"/>, without a refresh, when the session has changed since.
    /// </summary>
    internal async Task<TokenPair> RefreshForRequestAsync(int generation, CancellationToken cancellationToken)
    {
        if (!IsCurrent(generation))
        {
            throw Superseded();
        }

        TokenPair pair = await RefreshIfNeededAsync(cancellationToken).ConfigureAwait(false);
        return IsCurrent(generation) ? pair : throw Superseded();
    }

    /// <summary>
    /// Called by both the reactive (401 / gRPC <c>UNAUTHENTICATED</c>) and proactive
    /// (near-expiry, JWKS-driven) refresh paths. Guarantees exactly one underlying
    /// refresh call regardless of how many callers invoke this concurrently.
    /// </summary>
    public async Task<TokenPair> RefreshIfNeededAsync(CancellationToken cancellationToken = default)
    {
        Task<TokenPair> refresh;
        int epoch;
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            // Read before _changes, which SupersedeAsync raises first: no interleaving escapes both.
            epoch = Volatile.Read(ref _epoch);
            if (Volatile.Read(ref _changes) > 0 || _closed.IsCancellationRequested)
            {
                throw Superseded();
            }

            // Join the refresh in flight, or a completed one that is still fresh. Anything else — none
            // yet, a failed one, a stale one — starts exactly one new refresh; a failure is never
            // cached (CONTRACT.md §9.3).
            if (_inFlight is not { } current ||
                (current.IsCompleted &&
                 !(current.IsCompletedSuccessfully && current.Result.ExpiresAt > DateTimeOffset.UtcNow + FreshnessMargin)))
            {
                // §9 rule 8: no caller's token. The call is shared, so one caller giving up must neither
                // abort it nor decide its outcome for the others.
                _inFlight = _doRefresh(_closed.Token);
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
        catch (Exception) when (epoch != Volatile.Read(ref _epoch) && !cancellationToken.IsCancellationRequested)
        {
            throw Superseded();
        }

        if (epoch != Volatile.Read(ref _epoch))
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
    internal async Task<IDisposable> SupersedeAsync(CancellationToken cancellationToken)
    {
        Interlocked.Increment(ref _changes);
        Interlocked.Increment(ref _epoch);
        var change = new Change(this);
        try
        {
            await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
            Task<TokenPair>? live = _inFlight;
            _gate.Release();
            if (live is not null)
            {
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

    private static AuthError Superseded() =>
        new("the session was replaced or closed while this call was waiting for a token refresh");

    private sealed class Change(RefreshGuard guard) : IDisposable
    {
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
        Interlocked.Increment(ref _epoch);
        _closed.Cancel();
        _gate.Dispose();
    }
}
