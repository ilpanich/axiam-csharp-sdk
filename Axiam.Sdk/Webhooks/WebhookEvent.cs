namespace Axiam.Sdk.Webhooks;

/// <summary>
/// A webhook delivery whose <c>X-Axiam-Signature</c> has already been verified by
/// <see cref="AxiamWebhooks"/> (CONTRACT.md &#167;13). Only signed data is returned (&#167;13.3
/// rule 10): after <see cref="WebhookSignatureVersion.V2"/>, <see cref="EventType"/> and
/// <see cref="DeliveryId"/> are the signed header values; after
/// <see cref="WebhookSignatureVersion.V1"/>, <see cref="EventType"/> is the body's <c>event</c>
/// member (or <c>null</c>) and <see cref="DeliveryId"/> is <c>null</c>.
/// </summary>
/// <param name="Timestamp">
/// The unix-seconds timestamp from the signature header's <c>t=</c> field (already checked
/// against the freshness tolerance).
/// </param>
/// <param name="Body">
/// The exact raw body bytes that were verified — a defensive copy, safe to retain past the
/// call.
/// </param>
/// <param name="EventType">The signed event type, see above.</param>
/// <param name="DeliveryId">
/// The signed <c>X-Axiam-Delivery</c> value, after <c>v2</c> only: the at-least-once dedup key
/// (&#167;13.3 rule 7).
/// </param>
public sealed record WebhookEvent(
    long Timestamp,
    byte[] Body,
    string? EventType,
    string? DeliveryId)
{
    /// <summary>Which signature was verified.</summary>
    public WebhookSignatureVersion SignatureVersion { get; init; } = WebhookSignatureVersion.V1;
}
