using System;
using System.Security.Cryptography;
using System.Text;

namespace Axiam.Sdk.Amqp;

/// <summary>
/// HMAC-SHA256 verify-before-handler primitive for inbound AMQP messages
/// (<c>sdks/CONTRACT.md</c> §8, D-11).
///
/// <para>
/// <b>The signature is checked over the received bytes, never over a re-serialization.</b> The canonical Rust
/// signer (<c>crates/axiam-amqp/src/messages.rs</c>, <c>split_trailing_signature</c> on the verifying side) signs the
/// <c>serde_json</c> compact serialization of the message with <c>hmac_signature</c> absent and then appends
/// <c>,"hmac_signature":"&lt;hex&gt;"</c> as the LAST member. This class cuts that trailing member out of the
/// delivery body and HMACs the remaining bytes exactly as they arrived, so the result does not depend on how any
/// JSON library in this process would print what it parsed (<c>System.Text.Json</c> escapes <c>&amp; &lt; &gt; '</c>
/// and non-ASCII text, and writes <c>\u001F</c> where serde_json writes <c>\u001f</c>: a genuine message whose
/// fields hold them failed verification when the body was re-serialized).
/// </para>
///
/// <para>
/// <b>What is verified is what the handler reads (audit C2).</b> The consumer hands its handler the very bytes
/// that were verified. To make that equivalence hold, a body is refused unless it is one JSON object with
/// unambiguous keys (no key twice at any depth, no two top-level keys differing only by case, nothing after the
/// closing brace) and ends in the trailing signature member: the one reading of the signed bytes is then the only
/// reading any parser can take.
/// </para>
/// </summary>
public static class Hmac
{
    /// <summary>CONTRACT.md &#167;8 rule 1: HMAC accepts a key of zero bytes, so an unconfigured key would verify
    /// whatever anybody signed with the empty one. It is refused.</summary>
    internal static void RequireKey(byte[] signingKey, string name)
    {
        ArgumentNullException.ThrowIfNull(signingKey, name);
        if (signingKey.Length == 0)
        {
            throw new ArgumentException($"{name} is empty: set the tenant's AMQP signing key (CONTRACT.md §8)", name);
        }
    }

    /// <summary>
    /// Returns <c>true</c> iff <paramref name="body"/> ends in a <c>hmac_signature</c> member whose value is
    /// HMAC-SHA256(<paramref name="signingKey"/>, the body with that trailing member removed), computed via a
    /// constant-time comparison over the bytes as received.
    ///
    /// <para>
    /// Never throws: malformed JSON, a body that is not one object with unambiguous keys, a missing, null, non-hex or
    /// not-trailing signature, or one that is not exactly 64 hex digits all verify as <c>false</c> — matching §8.3's strict-mode
    /// default that rejects (rather than silently accepts) an unparseable or absent signature.
    /// </para>
    /// </summary>
    /// <param name="signingKey">The per-tenant AMQP HMAC signing secret (§8.1).</param>
    /// <param name="body">The raw AMQP delivery body bytes.</param>
    /// <returns><c>true</c> if the signature is valid, <c>false</c> otherwise.</returns>
    public static bool Verify(byte[] signingKey, byte[] body)
    {
        RequireKey(signingKey, nameof(signingKey));
        try
        {
            if (SignedJson.HasAmbiguousKeys(body))
            {
                return false; // not one object with unambiguous keys, or content after it
            }

            if (!SignedJson.TryCutTrailingSignature(body, 64, out byte[]? canonical, out string? signatureHex))
            {
                return false; // §8.3 strict mode: missing, malformed or non-trailing signature = reject
            }

            byte[] expected = Convert.FromHexString(signatureHex!);
            byte[] computed = HMACSHA256.HashData(signingKey, canonical!);

            return computed.Length == expected.Length
                && CryptographicOperations.FixedTimeEquals(computed, expected);
        }
        catch
        {
            // Bad hex / bad key -> reject, never throw. Attacker-controlled input must never crash the consumer.
            return false;
        }
    }
}
