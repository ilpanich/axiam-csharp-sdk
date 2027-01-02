using System.Net;
using Axiam.Sdk.Management;

namespace Axiam.Sdk.Core;

/// <summary>
/// CONTRACT.md &#167;6 "<c>https</c> only" (contract 1.77): every address the SDK sends a request to is
/// <c>https</c>, or <c>http</c> on a loopback host. There is no opt-out.
/// </summary>
internal static class UrlPolicy
{
    /// <summary><c>localhost</c>, an IPv4 address in <c>127.0.0.0/8</c> or <c>[::1]</c>.</summary>
    internal static bool IsLoopback(Uri uri) => uri.HostNameType switch
    {
        UriHostNameType.IPv4 => IPAddress.TryParse(uri.Host, out IPAddress? v4) && v4.GetAddressBytes()[0] == 127,
        UriHostNameType.IPv6 => IPAddress.TryParse(uri.IdnHost, out IPAddress? v6) && v6.Equals(IPAddress.IPv6Loopback),
        _ => string.Equals(uri.IdnHost, "localhost", StringComparison.OrdinalIgnoreCase),
    };

    /// <summary>Refuses <paramref name="uri"/> by the name of the option or document member that holds it.
    /// The address is not echoed: it may carry credentials.</summary>
    /// <exception cref="ValidationError">It is not <c>https</c>, nor <c>http</c> on a loopback host.</exception>
    internal static void Require(Uri? uri, string name)
    {
        if (uri is { IsAbsoluteUri: true, Host.Length: > 0 } &&
            (uri.Scheme == Uri.UriSchemeHttps || (uri.Scheme == Uri.UriSchemeHttp && IsLoopback(uri))))
        {
            return;
        }

        const string why = "must be an https URL (http only on a loopback host)";
        throw new ValidationError($"{name} {why}; no request was sent (CONTRACT.md §6)", new[] { new FieldError(name, why) });
    }

    /// <inheritdoc cref="Require(Uri?, string)"/>
    internal static void Require(string? url, string name) =>
        Require(Uri.TryCreate(url, UriKind.Absolute, out Uri? uri) ? uri : null, name);
}
