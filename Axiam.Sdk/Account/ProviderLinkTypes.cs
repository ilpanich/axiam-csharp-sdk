using System.Text.Json.Serialization;
using Axiam.Sdk.Core;

namespace Axiam.Sdk.Account;

// CONTRACT.md §38 — linking a sign-in provider to an existing account. The wire shapes of
// `openapi.json`: MyFederationLinksResponse, LinkedProviderResponse, LinkableProviderResponse,
// StartFederationLinkResponse and FederationLinkResultResponse.

/// <summary>
/// One provider already linked to the signed-in account (<c>LinkedProviderResponse</c>).
/// </summary>
public sealed record LinkedProvider
{
    /// <summary>The link's id — what <c>UnlinkProviderAsync</c> takes.</summary>
    [JsonPropertyName("id")]
    public required Guid Id { get; init; }

    /// <summary>The federation configuration the link goes through.</summary>
    [JsonPropertyName("federation_config_id")]
    public required Guid FederationConfigId { get; init; }

    /// <summary>The provider's display name.</summary>
    [JsonPropertyName("provider_name")]
    public required string ProviderName { get; init; }

    /// <summary>
    /// The provider's kind (<c>google</c>, <c>apple</c>, ...), an open enumeration
    /// (&#167;27.13 rule 2): a kind this SDK has never heard of is carried as the string.
    /// </summary>
    [JsonPropertyName("provider_kind")]
    public required string ProviderKind { get; init; }

    /// <summary>
    /// The identity the link is to: the email the provider reported, or its subject masked to
    /// the last four characters. Show it to the person before calling the link done
    /// (&#167;38.1 rules 3 and 13).
    /// </summary>
    [JsonPropertyName("external_account")]
    public required string ExternalAccount { get; init; }

    /// <summary>The email the provider reported, when it reported one.</summary>
    [JsonPropertyName("external_email")]
    public string? ExternalEmail { get; init; }

    /// <summary>When the link was made (RFC 3339, as the server wrote it).</summary>
    [JsonPropertyName("created_at")]
    public required string CreatedAt { get; init; }
}

/// <summary>
/// One provider the signed-in account may link (<c>LinkableProviderResponse</c>).
/// </summary>
public sealed record LinkableProvider
{
    /// <summary>The federation configuration id — what <c>StartProviderLinkAsync</c> takes.</summary>
    [JsonPropertyName("id")]
    public required Guid Id { get; init; }

    /// <summary>The provider's display name.</summary>
    [JsonPropertyName("provider_name")]
    public required string ProviderName { get; init; }

    /// <summary>The provider's kind; an open enumeration, carried as the server's string.</summary>
    [JsonPropertyName("provider_kind")]
    public required string ProviderKind { get; init; }

    /// <summary>The federation protocol (<c>oidc</c>, <c>saml</c>); an open enumeration.</summary>
    [JsonPropertyName("protocol")]
    public required string Protocol { get; init; }

    /// <summary>Whether the browser flow (<c>StartProviderLinkAsync</c>) can link it.</summary>
    [JsonPropertyName("linkable_in_browser")]
    public required bool LinkableInBrowser { get; init; }

    /// <summary>Whether a native ID-token link can link it.</summary>
    [JsonPropertyName("linkable_with_native_token")]
    public required bool LinkableWithNativeToken { get; init; }
}

/// <summary>
/// What <c>ListMyProviderLinksAsync</c> answers: the links the account has and the providers
/// it could still link.
/// </summary>
public sealed record MyProviderLinks
{
    /// <summary>The account's links.</summary>
    [JsonPropertyName("links")]
    public required IReadOnlyList<LinkedProvider> Links { get; init; }

    /// <summary>The providers the account may link.</summary>
    [JsonPropertyName("providers")]
    public required IReadOnlyList<LinkableProvider> Providers { get; init; }
}

/// <summary>
/// The start of a browser link (<c>StartFederationLinkResponse</c>). The application — not
/// the SDK — sends the browser to <see cref="AuthorizeUrl"/> (&#167;38.1 rule 11).
/// </summary>
public sealed record ProviderLinkStart
{
    /// <summary>Where to send the browser. Not wrapped: it carries no secret the page lacks.</summary>
    [JsonPropertyName("authorize_url")]
    public required string AuthorizeUrl { get; init; }

    /// <summary>
    /// The single-use state; the provider returns it at the <c>redirect_uri</c> callback and the
    /// application passes it, with the <c>code</c>, to <c>CompleteProviderLinkAsync</c>.
    /// </summary>
    [JsonPropertyName("state")]
    public required string State { get; init; }

    /// <summary>How many seconds the state stays valid.</summary>
    [JsonPropertyName("expires_in_secs")]
    public required long ExpiresInSecs { get; init; }
}

/// <summary>
/// The outcome of completing a link (<c>FederationLinkResultResponse</c>). An
/// <see cref="AlreadyLinked"/> result is a <b>success</b>, not an error (&#167;38.1 rule 12).
/// </summary>
public sealed record ProviderLinkResult
{
    /// <summary>The link; <c>Link.ExternalAccount</c> is what to show the person (rule 13).</summary>
    [JsonPropertyName("link")]
    public required LinkedProvider Link { get; init; }

    /// <summary><c>true</c> when the identity was already linked to this account; nothing changed.</summary>
    [JsonPropertyName("already_linked")]
    public required bool AlreadyLinked { get; init; }
}

internal sealed record StartProviderLinkBody
{
    [JsonPropertyName("federation_config_id")]
    public required Guid FederationConfigId { get; init; }

    [JsonPropertyName("redirect_uri")]
    public required string RedirectUri { get; init; }

    [JsonPropertyName("current_password")]
    public required Sensitive<string> CurrentPassword { get; init; }

    [JsonPropertyName("invitation_token")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public Sensitive<string>? InvitationToken { get; init; }
}

internal sealed record CompleteProviderLinkBody
{
    [JsonPropertyName("state")]
    public required string State { get; init; }

    [JsonPropertyName("code")]
    public required Sensitive<string> Code { get; init; }
}

internal sealed record UnlinkProviderBody
{
    [JsonPropertyName("current_password")]
    public required Sensitive<string> CurrentPassword { get; init; }
}
