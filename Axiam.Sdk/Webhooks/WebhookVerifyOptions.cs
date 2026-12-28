namespace Axiam.Sdk.Webhooks;

/// <summary>
/// The inputs of the <c>v2</c> webhook signature and the policy around it (CONTRACT.md
/// &#167;13.3 rule 9, contract 1.75).
/// </summary>
public sealed class WebhookVerifyOptions
{
    /// <summary>
    /// The <c>X-Axiam-Delivery</c> header exactly as received; <c>null</c> when not supplied.
    /// </summary>
    public string? DeliveryId { get; init; }

    /// <summary>The <c>X-Axiam-Event</c> header exactly as received; <c>null</c> when not supplied.</summary>
    public string? EventType { get; init; }

    /// <summary>
    /// Refuse a delivery that cannot be checked with <c>v2</c>: no <c>v2</c> in the header, or
    /// <see cref="DeliveryId"/> or <see cref="EventType"/> not supplied. Off by default; switch it
    /// on once the server is AXIAM 1.8.0 or later. Without it, somebody who captured a delivery can strip the
    /// new signature and replay the body for up to five minutes under another delivery id.
    /// </summary>
    public bool RequireV2 { get; init; }

    /// <summary>
    /// The two-sided freshness window; <c>null</c> or a non-positive value means
    /// <see cref="AxiamWebhooks.DefaultTolerance"/>.
    /// </summary>
    public TimeSpan? Tolerance { get; init; }
}
