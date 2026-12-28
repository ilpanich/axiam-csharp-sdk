namespace Axiam.Sdk.Webhooks;

/// <summary>Which signature of <c>X-Axiam-Signature</c> was verified (CONTRACT.md &#167;13.3 rule 10).</summary>
public enum WebhookSignatureVersion
{
    /// <summary><c>HMAC-SHA256</c> over <c>t</c> and the body. Covers neither the delivery id nor the event type.</summary>
    V1 = 1,

    /// <summary><c>HMAC-SHA-512</c> over <c>t</c>, the delivery id, the event type and the body.</summary>
    V2 = 2,
}
