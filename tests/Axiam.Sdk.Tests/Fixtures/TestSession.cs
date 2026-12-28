using System.Net;
using System.Reflection;

namespace Axiam.Sdk.Tests.Fixtures;

/// <summary>
/// A session for a client that talks to a fake transport, which sets no cookie: the SDK refuses an
/// authenticated call from a client that holds no credential (CONTRACT.md &#167;9 rule 9).
/// </summary>
public static class TestSession
{
    /// <summary>Puts an access cookie into the client's jar and returns the client.</summary>
    public static AxiamClient SignedIn(this AxiamClient client)
    {
        // By reflection: the ASP.NET Core test assembly links this file and sees no internals.
        object Field(string name) =>
            typeof(AxiamClient).GetField(name, BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(client)!;
        ((CookieContainer)Field("_cookieContainer")).Add((Uri)Field("_baseUrl"), new Cookie("axiam_access", "test-session"));
        return client;
    }

    /// <summary>Adds the access cookie the server sets when a sign-in succeeds: without one the SDK does not
    /// accept the answer.</summary>
    public static HttpResponseMessage WithSession(this HttpResponseMessage response, string access = "test-session")
    {
        response.Headers.Add("Set-Cookie", $"axiam_access={access}; Path=/; HttpOnly");
        return response;
    }
}
