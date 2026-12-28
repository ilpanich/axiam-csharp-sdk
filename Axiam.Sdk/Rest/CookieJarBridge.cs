using System.Net;

namespace Axiam.Sdk.Rest;

/// <summary>
/// Copies the cookies of one <see cref="CookieContainer"/> into another, both scoped to the same origin: a logout
/// takes its own copy of the session it ends, so that nothing it does afterwards touches the client's jar.
/// </summary>
internal static class CookieJarBridge
{
    /// <summary>
    /// Copies every cookie <paramref name="from"/> holds for <paramref name="baseUri"/>
    /// into <paramref name="to"/>.
    /// </summary>
    /// <param name="from">The jar to read from.</param>
    /// <param name="to">The jar to add into.</param>
    /// <param name="baseUri">The origin both jars are scoped to.</param>
    public static void Copy(CookieContainer from, CookieContainer to, Uri baseUri)
    {
        ArgumentNullException.ThrowIfNull(from);
        ArgumentNullException.ThrowIfNull(to);
        ArgumentNullException.ThrowIfNull(baseUri);

        // Both paths: GetCookies returns only what matches the URL, and axiam_refresh is scoped to the
        // refresh path.
        foreach (Uri uri in new[] { baseUri, new Uri(baseUri, AxiamHttpMessageHandler.RefreshPath) })
        {
            foreach (Cookie cookie in from.GetCookies(uri))
            {
                to.Add(baseUri, cookie);
            }
        }
    }
}
