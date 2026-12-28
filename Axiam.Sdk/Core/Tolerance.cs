namespace Axiam.Sdk.Core;

/// <summary>Freshness tolerances. One with no bound switches its check off, so it is refused rather than
/// honoured or silently replaced by the default.</summary>
internal static class Tolerance
{
    /// <summary><see cref="Timeout.InfiniteTimeSpan"/>, or longer than every time a claim can name
    /// (<see cref="TimeSpan.MaxValue"/> is the usual spelling).</summary>
    // Far above any real tolerance, and small enough that adding it to a time, twice, cannot overflow.
    private static readonly TimeSpan Max = TimeSpan.FromDays(3650);

    public static bool IsUnbounded(TimeSpan value) =>
        value == Timeout.InfiniteTimeSpan || value > Max;

    /// <exception cref="ArgumentOutOfRangeException">The tolerance has no bound.</exception>
    public static void RefuseUnbounded(TimeSpan? value, string paramName)
    {
        if (value is { } given && IsUnbounded(given))
        {
            throw new ArgumentOutOfRangeException(paramName, "a freshness tolerance must be finite");
        }
    }
}
