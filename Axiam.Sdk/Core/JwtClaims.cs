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
