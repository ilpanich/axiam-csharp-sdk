namespace Axiam.Sdk.Auth;

/// <summary>
/// Ties the requests of one multi-request operation (a page walk, a manifest plan or apply) to the session its
/// first request was sent under: after a login, a logout or a close the next request is not sent.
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
                "the session changed or was closed while this operation was running; no further request was sent");
        }
    }

    public void Dispose() => Current.Value = null;
}
