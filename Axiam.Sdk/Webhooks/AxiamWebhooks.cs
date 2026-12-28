using System.Globalization;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Axiam.Sdk.Core;

namespace Axiam.Sdk.Webhooks;

/// <summary>
/// Verifies the <c>X-Axiam-Signature</c> header AXIAM attaches to every webhook delivery
/// (CONTRACT.md &#167;13, T-145): <c>t=&lt;unix_seconds&gt;,v1=&lt;hex&gt;,v2=&lt;hex&gt;</c>, keyed with
/// the webhook secret's raw UTF-8 bytes, where <c>v1</c> is <c>HMAC-SHA256</c> over
/// <c>&lt;t&gt;.&lt;raw_body&gt;</c> and <c>v2</c> is <c>HMAC-SHA-512</c> over
/// <c>axiam-webhook-v2\n&lt;t&gt;\n&lt;X-Axiam-Delivery&gt;\n&lt;X-Axiam-Event&gt;\n&lt;raw_body&gt;</c>.
/// <c>v2</c> covers the delivery id and the event type; <c>v1</c> covers neither. After a secret
/// change a version may occur twice. A server older than AXIAM 1.8.0 sends <c>v1</c> only.
/// </summary>
/// <remarks>
/// The SDK ships no deduplication store. Key on the webhook plus
/// <see cref="WebhookEvent.DeliveryId"/>, only from a result verified with <c>v2</c>; keep it at
/// least as long as the webhook retries and never less than 24 hours; mark it done after the work
/// succeeded; answer a done key with <c>2xx</c> and one still in progress with <c>503</c>; never key on
/// the signature, <c>t</c> or the body. With a <c>v1</c> result there is
/// no safe key.
/// </remarks>
public static class AxiamWebhooks
{
    /// <summary>
    /// The default freshness window (CONTRACT.md &#167;13.2): a signature whose <c>t=</c> is
    /// more than this far in the past OR the future (relative to the
    /// <c>timeProvider</c> clock — see <c>Verify</c>) is rejected.
    /// </summary>
    public static readonly TimeSpan DefaultTolerance = TimeSpan.FromSeconds(300);

    /// <summary>
    /// Verifies a webhook delivery's <c>X-Axiam-Signature</c> header against
    /// <paramref name="body"/> and returns the parsed <see cref="WebhookEvent"/> on success.
    /// </summary>
    /// <param name="secret">
    /// The webhook's plaintext signing secret (CONTRACT.md &#167;7 <see cref="Sensitive{T}"/>).
    /// Its raw UTF-8 bytes are the HMAC key. Wrap a bare string with
    /// <see cref="Sensitive{T}.Wrap"/>.
    /// </param>
    /// <param name="signatureHeader">
    /// The raw, unparsed <c>X-Axiam-Signature</c> header value. This form is given no delivery id
    /// or event type, so it checks <c>v1</c>; use the overload that takes
    /// <see cref="WebhookVerifyOptions"/> to check <c>v2</c>.
    /// </param>
    /// <param name="body">
    /// The <b>exact raw bytes</b> received off the wire, before any JSON parsing. Re-serializing
    /// a parsed body (different key order/whitespace) changes these bytes and breaks the MAC —
    /// callers MUST buffer and pass the untouched request body. In ASP.NET Core this means
    /// enabling <c>HttpRequest.EnableBuffering()</c> (or reading the body stream directly)
    /// before any model binder has had a chance to parse and re-serialize it.
    /// </param>
    /// <param name="tolerance">
    /// The freshness window; <c>null</c> or a non-positive value falls back to
    /// <see cref="DefaultTolerance"/> (300 seconds). Rejects a <c>t=</c> more than this far in
    /// the past OR the future — a two-sided check, so a future-dated timestamp is rejected just
    /// like a stale one (clock-skew abuse).
    /// </param>
    /// <param name="timeProvider">
    /// Test/injection seam for "now"; defaults to <see cref="TimeProvider.System"/>. Pass a
    /// fake <see cref="TimeProvider"/> to deterministically exercise the freshness check.
    /// </param>
    /// <returns>The verified, parsed <see cref="WebhookEvent"/>.</returns>
    /// <exception cref="WebhookVerificationException">
    /// The secret is empty; or the header is malformed (no <c>v1</c> or <c>v2</c>, more than one <c>t</c>, non-numeric
    /// <c>t</c>, or empty), no supplied <c>v1</c> matches the recomputed MAC, or <c>t</c> falls outside the
    /// freshness tolerance. The exception message is always a fixed, generic reason string —
    /// never the expected signature or the secret (CONTRACT.md &#167;13.3 rule 6).
    /// </exception>
    [OverloadResolutionPriority(1)] // keeps a literal `null` or `default` bound to this form
    public static WebhookEvent Verify(
        Sensitive<string> secret,
        string signatureHeader,
        ReadOnlySpan<byte> body,
        TimeSpan? tolerance = null,
        TimeProvider? timeProvider = null)
        => VerifyCore(secret, signatureHeader, body, null, null, false, tolerance, timeProvider);

    /// <summary>
    /// Verifies a webhook delivery, checking <c>v2</c> when the header carries it and
    /// <paramref name="options"/> supplies both <see cref="WebhookVerifyOptions.DeliveryId"/> and
    /// <see cref="WebhookVerifyOptions.EventType"/>. Then only <c>v2</c> decides: a mismatch fails
    /// even where a <c>v1</c> matches (CONTRACT.md &#167;13.3 rule 9).
    /// </summary>
    /// <param name="secret">The webhook's plaintext signing secret.</param>
    /// <param name="signatureHeader">The raw <c>X-Axiam-Signature</c> header value.</param>
    /// <param name="body">The exact raw bytes received off the wire.</param>
    /// <param name="options">The two received header values, the <c>v2</c> policy and the tolerance.</param>
    /// <param name="timeProvider">The clock; defaults to <see cref="TimeProvider.System"/>.</param>
    /// <returns>The verified <see cref="WebhookEvent"/>.</returns>
    /// <exception cref="WebhookVerificationException">The delivery could not be verified.</exception>
    public static WebhookEvent Verify(
        Sensitive<string> secret,
        string signatureHeader,
        ReadOnlySpan<byte> body,
        WebhookVerifyOptions options,
        TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        return VerifyCore(
            secret, signatureHeader, body, options.DeliveryId, options.EventType, options.RequireV2,
            options.Tolerance, timeProvider);
    }

    private static WebhookEvent VerifyCore(
        Sensitive<string> secret,
        string signatureHeader,
        ReadOnlySpan<byte> body,
        string? deliveryId,
        string? eventType,
        bool requireV2,
        TimeSpan? tolerance,
        TimeProvider? timeProvider)
    {
        ArgumentNullException.ThrowIfNull(signatureHeader);

        // §13.3 rule 8: HMAC accepts an empty key, so an unconfigured secret would verify whatever
        // anybody signed with it.
        if (string.IsNullOrEmpty(secret.Reveal()))
        {
            throw new WebhookVerificationException("The webhook secret is empty; configure the secret the webhook was registered with.");
        }

        if (tolerance is { } given && Tolerance.IsUnbounded(given))
        {
            throw new WebhookVerificationException("The webhook tolerance must be finite.");
        }

        TimeSpan effectiveTolerance = tolerance is { } t && t > TimeSpan.Zero ? t : DefaultTolerance;
        TimeProvider clock = timeProvider ?? TimeProvider.System;

        // 1-2. Parse the header: exactly one `t` of digits only, and at least one `v1` or `v2`
        // (a header with neither is always a failure, never "nothing to check").
        if (!TryParseHeader(signatureHeader, out string timestampRaw, out List<string> v1Values, out List<string> v2Values))
        {
            throw new WebhookVerificationException("Malformed X-Axiam-Signature header.");
        }

        if (!long.TryParse(timestampRaw, NumberStyles.None, CultureInfo.InvariantCulture, out long timestamp))
        {
            throw new WebhookVerificationException("Malformed X-Axiam-Signature header: non-numeric timestamp.");
        }

        // 3. Freshness — two-sided: reject stale AND future-dated timestamps.
        long ageSeconds = clock.GetUtcNow().ToUnixTimeSeconds() - timestamp;
        double toleranceSeconds = effectiveTolerance.TotalSeconds;
        if (ageSeconds > toleranceSeconds || ageSeconds < -toleranceSeconds)
        {
            throw new WebhookVerificationException("Webhook timestamp outside the freshness tolerance window.");
        }

        // 4. `v2` decides when it can be checked (§13.3 rule 9).
        if (v2Values.Count > 0 && deliveryId is not null && eventType is not null)
        {
            if (!IsSignedValue(deliveryId, 128) || !IsSignedValue(eventType, 255)
                || !AnyMatches(v2Values, ComputeV2(secret, timestampRaw, deliveryId, eventType, body)))
            {
                throw new WebhookVerificationException("Webhook signature verification failed.");
            }

            return new WebhookEvent(timestamp, body.ToArray(), eventType, deliveryId)
            {
                SignatureVersion = WebhookSignatureVersion.V2,
            };
        }

        // 5. Otherwise `v1`, unless the receiver requires `v2`.
        if (requireV2)
        {
            throw new WebhookVerificationException(
                "A v2 signature is required, and this delivery has none that can be checked.");
        }

        if (!AnyMatches(v1Values, ComputeMac(secret, timestampRaw, body)))
        {
            throw new WebhookVerificationException("Webhook signature verification failed.");
        }

        // 6. Success. Nothing from an unsigned header is returned.
        byte[] bodyCopy = body.ToArray();
        return new WebhookEvent(timestamp, bodyCopy, ParseEventType(bodyCopy), DeliveryId: null);
    }

    /// <summary>Constant-time compare of the decoded bytes of each candidate with <paramref name="computed"/>.</summary>
    private static bool AnyMatches(List<string> candidates, byte[] computed)
    {
        bool matched = false;
        foreach (string candidate in candidates)
        {
            byte[] received;
            try
            {
                received = Convert.FromHexString(candidate);
            }
            catch (FormatException)
            {
                continue; // not valid hex -> this candidate can never match; fail closed for it
            }

            // FixedTimeEquals answers false for a wrong length.
            matched |= CryptographicOperations.FixedTimeEquals(computed, received);
        }

        return matched;
    }

    /// <summary>Visible ASCII (0x21-0x7E), 1 to <paramref name="maximum"/> bytes: no value can shift a line of the <c>v2</c> input.</summary>
    private static bool IsSignedValue(string value, int maximum)
        => value.Length >= 1 && value.Length <= maximum && !value.AsSpan().ContainsAnyExceptInRange('!', '~');

    private static byte[] ComputeV2(
        Sensitive<string> secret, string timestampRaw, string deliveryId, string eventType, ReadOnlySpan<byte> body)
    {
        byte[] prefix = Encoding.ASCII.GetBytes($"axiam-webhook-v2\n{timestampRaw}\n{deliveryId}\n{eventType}\n");
        byte[] signedMessage = new byte[prefix.Length + body.Length];
        prefix.CopyTo(signedMessage.AsSpan());
        body.CopyTo(signedMessage.AsSpan(prefix.Length));

        return HMACSHA512.HashData(Encoding.UTF8.GetBytes(secret.Reveal()), signedMessage);
    }

    /// <summary>
    /// Computes HMAC-SHA256(<paramref name="secret"/>'s raw UTF-8 bytes, ASCII
    /// <c>"&lt;timestampRaw&gt;.&lt;body&gt;"</c>) — the exact construction
    /// <c>crates/axiam-api-rest/src/webhook.rs</c>'s <c>compute_signature_v2</c> uses.
    /// </summary>
    private static byte[] ComputeMac(Sensitive<string> secret, string timestampRaw, ReadOnlySpan<byte> body)
    {
        byte[] secretBytes = Encoding.UTF8.GetBytes(secret.Reveal());
        byte[] timestampBytes = Encoding.ASCII.GetBytes(timestampRaw);

        byte[] signedMessage = new byte[timestampBytes.Length + 1 + body.Length];
        timestampBytes.CopyTo(signedMessage.AsSpan());
        signedMessage[timestampBytes.Length] = (byte)'.';
        body.CopyTo(signedMessage.AsSpan(timestampBytes.Length + 1));

        return HMACSHA256.HashData(secretBytes, signedMessage);
    }

    /// <summary>
    /// Parses the comma-separated <c>key=value</c> pairs of an <c>X-Axiam-Signature</c> header.
    /// Returns <c>false</c> (caller must reject) unless exactly one <c>t</c> and at least one
    /// <c>v1</c> or <c>v2</c> were found. A <c>v1</c> or <c>v2</c> with an unusable value is kept:
    /// it matches nothing, and a present <c>v2</c> is never fallen back from. Unknown keys are
    /// ignored for forward compatibility.
    /// </summary>
    private static bool TryParseHeader(
        string header, out string timestampRaw, out List<string> v1Values, out List<string> v2Values)
    {
        timestampRaw = string.Empty;
        v1Values = new List<string>();
        v2Values = new List<string>();
        bool hasTimestamp = false;

        foreach (string rawPart in header.Split(','))
        {
            // An element without "=" is a key with an empty value; spaces and tabs around a key and a value
            // are removed; unknown keys, the empty one included, are ignored.
            int eq = rawPart.IndexOf('=');
            string key = (eq < 0 ? rawPart : rawPart[..eq]).Trim(' ', '\t');
            string value = eq < 0 ? string.Empty : rawPart[(eq + 1)..].Trim(' ', '\t');

            if (key.Equals("t", StringComparison.Ordinal))
            {
                if (hasTimestamp || value.Length == 0)
                {
                    return false; // exactly one non-empty `t` is required
                }

                hasTimestamp = true;
                timestampRaw = value;
            }
            else if (key.Equals("v1", StringComparison.Ordinal))
            {
                v1Values.Add(value);
            }
            else if (key.Equals("v2", StringComparison.Ordinal))
            {
                v2Values.Add(value);
            }
        }

        // A header with no known signature is ALWAYS a failure.
        return hasTimestamp && (v1Values.Count > 0 || v2Values.Count > 0);
    }

    /// <summary>
    /// Best-effort read of the verified body's <c>"event"</c> member. Never throws and never
    /// affects the verification result.
    /// </summary>
    private static string? ParseEventType(byte[] body)
    {
        try
        {
            using JsonDocument document = JsonDocument.Parse(body);
            JsonElement root = document.RootElement;
            return root.ValueKind == JsonValueKind.Object
                && root.TryGetProperty("event", out JsonElement element)
                && element.ValueKind == JsonValueKind.String
                    ? element.GetString()
                    : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }
}
