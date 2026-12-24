using System.Threading;
using System.Threading.Tasks;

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
    private Task<TokenPair>? _inFlight;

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
    /// Called by both the reactive (401 / gRPC <c>UNAUTHENTICATED</c>) and proactive
    /// (near-expiry, JWKS-driven) refresh paths. Guarantees exactly one underlying
    /// refresh call regardless of how many callers invoke this concurrently.
    /// </summary>
    public async Task<TokenPair> RefreshIfNeededAsync(CancellationToken cancellationToken = default)
    {
        Task<TokenPair> refresh;
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            // Join the refresh in flight, or a completed one that is still fresh. Anything else — none
            // yet, a failed one, a stale one — starts exactly one new refresh; a failure is never
            // cached (CONTRACT.md §9.3).
            if (_inFlight is not { } current ||
                (current.IsCompleted &&
                 !(current.IsCompletedSuccessfully && current.Result.ExpiresAt > DateTimeOffset.UtcNow + FreshnessMargin)))
            {
                // §9 rule 8: no caller's token. The call is shared, so one caller giving up must neither
                // abort it nor decide its outcome for the others.
                _inFlight = _doRefresh(CancellationToken.None);
            }

            refresh = _inFlight;
        }
        finally
        {
            _gate.Release();
        }

        // Awaited outside the gate; cancelling stops only this caller's wait.
        return await refresh.WaitAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Disposes the underlying <see cref="SemaphoreSlim"/> gate.</summary>
    public void Dispose() => _gate.Dispose();
}
