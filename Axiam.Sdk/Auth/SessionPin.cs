namespace Axiam.Sdk.Auth;

/// <summary>
/// Ties the requests of one multi-request operation (a page walk, a manifest plan or apply, the §16 retries of
/// one call, a polling loop) to the session it started under: after a login, a logout or a close the next request
/// is not sent.
/// </summary>
internal sealed class SessionPin : IDisposable
{
    private static readonly AsyncLocal<SessionPin?> Current = new();

    private RefreshGuard? _guard;
    private int _generation;

    private SessionPin()
    {
    }

    /// <summary>Opens a pin for the calling async method and what it awaits; an enclosing pin stays in force.</summary>
    internal static SessionPin? Open() => Current.Value is null ? Current.Value = new SessionPin() : null;

    /// <summary>As <see cref="Open()"/>, bound to the session of this moment: for an operation that waits before
    /// its first request.</summary>
    internal static SessionPin? Open(RefreshGuard guard)
    {
        SessionPin? pin = Open();
        Check(guard);
        return pin;
    }

    /// <summary>
    /// Ties the rest of the calling async method to the session of <paramref name="generation"/>, captured before
    /// an id was read from that session: the id goes out only under its credentials (&#167;27.4 rule 3).
    /// </summary>
    internal static void Hold(RefreshGuard guard, int generation)
    {
        _ = Open(); // ends with the calling method's flow
        Check(guard, generation);
    }

    /// <summary>Lifts the pin while the caller's own code runs: its calls are not part of the operation.</summary>
    internal static async Task OutsideAsync(Func<Task> callersCode)
    {
        Current.Value = null; // in this method's flow only: the caller's pin is as it was on return
        await callersCode().ConfigureAwait(false);
    }

    /// <summary>Before a polling loop returns: a grant answered after the session has changed is dropped.</summary>
    internal static void Check(RefreshGuard guard) => Check(guard, guard.Generation);

    internal static void Check(RefreshGuard guard, int generation)
    {
        if (Current.Value is not { } pin)
        {
            return;
        }

        if (Interlocked.CompareExchange(ref pin._guard, guard, null) is null)
        {
            pin._generation = generation;
        }
        else if (pin._guard == guard && !guard.IsCurrent(pin._generation))
        {
            throw new Core.AuthError(
                "the session changed or was closed while this operation was running; it was stopped and returns nothing");
        }
    }

    public void Dispose() => Current.Value = null;
}
