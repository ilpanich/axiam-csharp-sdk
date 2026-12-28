using System.Text.Json;

namespace Axiam.Sdk.Core;

/// <summary>
/// Reads the claims of a JWT this client already trusts (it just received it from the
/// server over TLS) without verifying the signature. Never use it on a token from a
/// third party; verification lives in the JWKS verifier.
/// </summary>
internal static class JwtClaims
{
    /// <summary>
    /// Decodes the payload segment of <paramref name="jwt"/>, or returns <see langword="null"/>
    /// when the token is not three segments or the payload is not base64url JSON.
    /// </summary>
    internal static JsonElement? DecodeUnverified(string jwt)
    {
        string[] parts = jwt.Split('.');
        if (parts.Length != 3)
        {
            return null;
        }

        try
        {
            byte[] payloadBytes = Base64UrlDecode(parts[1]);
            using JsonDocument doc = JsonDocument.Parse(payloadBytes);
            return doc.RootElement.Clone();
        }
        catch
        {
            return null;
        }
    }

    /// <summary>The last second of the year 9999, the largest time <see cref="DateTimeOffset"/> holds.</summary>
    internal const double MaxTimeSeconds = 253402300799d;

    /// <summary>Whether <paramref name="claims"/> states <paramref name="name"/>; JSON <c>null</c> states nothing.</summary>
    internal static bool Has(JsonElement claims, string name) =>
        claims.TryGetProperty(name, out JsonElement value) && value.ValueKind != JsonValueKind.Null;

    /// <summary>
    /// Reads a time claim (RFC 7519 NumericDate) from the raw payload: a finite JSON number from 0 to
    /// the year 9999, in whole seconds. Every time claim of every token goes through here before any
    /// arithmetic or conversion, so a huge value can neither wrap into the past nor throw.
    /// </summary>
    internal static bool TryReadTime(JsonElement claims, string name, out long seconds)
    {
        seconds = 0;
        if (!claims.TryGetProperty(name, out JsonElement element) || element.ValueKind != JsonValueKind.Number ||
            !element.TryGetDouble(out double value) || !(value >= 0 && value <= MaxTimeSeconds))
        {
            return false;
        }

        // RFC 7519 allows a fraction. Round so that the token never lives longer: exp down, nbf and iat up.
        seconds = (long)(name == "exp" ? Math.Floor(value) : Math.Ceiling(value));
        return true;
    }

    /// <summary>A time claim that is present and is not a time, <c>null</c> included: refused, never read as
    /// absent.</summary>
    internal static bool IsMalformedTime(JsonElement claims, string name) =>
        claims.TryGetProperty(name, out _) && !TryReadTime(claims, name, out _);

    private static byte[] Base64UrlDecode(string s)
    {
        string padded = s.Replace('-', '+').Replace('_', '/');
        switch (padded.Length % 4)
        {
            case 2: padded += "=="; break;
            case 3: padded += "="; break;
        }
        return Convert.FromBase64String(padded);
    }
}
