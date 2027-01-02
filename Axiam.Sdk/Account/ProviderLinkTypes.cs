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

    /// <summary>
    /// Whether a new sign-in at this provider can confirm a change (contract 1.75). <c>null</c>,
    /// from an older server, means unknown.
    /// </summary>
    [JsonPropertyName("can_step_up")]
    public bool? CanStepUp { get; init; }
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

    /// <summary>
    /// How the account confirms a change (contract 1.75): <c>password</c>, <c>provider</c>,
    /// <c>unavailable</c> or a method added later; <c>null</c> from an older server.
    /// </summary>
    [JsonPropertyName("step_up")]
    public string? StepUp { get; init; }

    /// <summary>
    /// With <c>unavailable</c>: how the account can get a password (<c>reset_mail</c>,
    /// <c>verify_email_first</c>, <c>administrator</c> or a route added later).
    /// </summary>
    [JsonPropertyName("first_password")]
    public string? FirstPassword { get; init; }

    /// <summary>
    /// <c>true</c> when a provider manages the accounts it signs in: the account changes none of its links
    /// itself, and those calls are refused with reason code <c>managed_by_provider</c>. Only an
    /// administrator can change them (an invitation still works, so nothing is refused locally).
    /// <c>false</c> from a server that does not send it.
    /// </summary>
    [JsonPropertyName("managed")]
    public bool Managed { get; init; }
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

/// <summary>
/// What confirms a change to the account's provider links or sign-in factors (CONTRACT.md
/// &#167;5.2 rule 4, &#167;38): the current password or the step-up token of
/// <c>CompleteProviderLinkStepUpAsync</c>, exactly one of the two, and beside it the proof of a
/// second factor when the account has one (<see cref="WithSecondFactor"/>). It shows none of them.
/// </summary>
public sealed class LinkProof
{
    private LinkProof(string member, Sensitive<string> value)
    {
        Member = member;
        Value = value;
    }

    internal string Member { get; }

    internal Sensitive<string> Value { get; }

    private SecondFactorProof? SecondFactor { get; init; }

    /// <summary>
    /// This proof with that of a second factor beside it, sent as <c>factor_proof</c> (contract
    /// 1.77). Without it an account that has a second factor is answered
    /// <see cref="SecondFactorRequired"/>.
    /// </summary>
    /// <param name="secondFactor">The second factor's proof.</param>
    /// <returns>A proof that carries both.</returns>
    public LinkProof WithSecondFactor(SecondFactorProof secondFactor)
    {
        ArgumentNullException.ThrowIfNull(secondFactor);
        return new LinkProof(Member, Value) { SecondFactor = secondFactor };
    }

    internal void AddTo(IDictionary<string, object?> body)
    {
        body[Member] = Value.Reveal();
        if (SecondFactor is not null)
        {
            body["factor_proof"] = SecondFactor.Wire();
        }
    }

    /// <summary>The caller's current password, sent as <c>current_password</c>.</summary>
    /// <param name="password">The password.</param>
    /// <returns>The proof.</returns>
    public static LinkProof Password(Sensitive<string> password) => new("current_password", password);

    /// <summary>The token of a step-up at a provider, sent as <c>step_up_token</c>.</summary>
    /// <param name="token">The token.</param>
    /// <returns>The proof.</returns>
    public static LinkProof StepUpToken(Sensitive<string> token) => new("step_up_token", token);

    /// <inheritdoc />
    public override string ToString() => "LinkProof[SENSITIVE]";
}

/// <summary>
/// The answer to <c>CompleteProviderLinkStepUpAsync</c>: the token that takes the password's
/// place, as <see cref="LinkProof.StepUpToken"/>.
/// </summary>
public sealed record ProviderLinkStepUp
{
    /// <summary>The token, good for one start, unlink or accept.</summary>
    [JsonPropertyName("step_up_token")]
    public required Sensitive<string> StepUpToken { get; init; }

    /// <summary>Seconds until it expires.</summary>
    [JsonPropertyName("expires_in_secs")]
    public required long ExpiresInSecs { get; init; }
}

/// <summary>
/// Who the link offer of a refused sign-in would link, as the provider reported it (CONTRACT.md
/// &#167;38.3). Show the person both <see cref="ExternalName"/> (when present) and
/// <see cref="ExternalAccount"/>: the address is that of the existing account too, so alone it
/// does not show whose provider account this is. An offer does not mean that the account has a
/// password.
/// </summary>
public sealed record ProviderLinkOffer
{
    /// <summary>The provider's display name.</summary>
    [JsonPropertyName("provider_name")]
    public required string ProviderName { get; init; }

    /// <summary>The provider's kind; an open enumeration.</summary>
    [JsonPropertyName("provider_kind")]
    public required string ProviderKind { get; init; }

    /// <summary>The provider.</summary>
    [JsonPropertyName("federation_config_id")]
    public Guid? FederationConfigId { get; init; }

    /// <summary>The account at the provider.</summary>
    [JsonPropertyName("external_account")]
    public required string ExternalAccount { get; init; }

    /// <summary>The provider's name for the person, when it gave one.</summary>
    [JsonPropertyName("external_name")]
    public string? ExternalName { get; init; }

    /// <summary>The address, to fill in on the sign-in page.</summary>
    [JsonPropertyName("email")]
    public required string Email { get; init; }

    /// <summary>The organization to sign in to.</summary>
    [JsonPropertyName("org_slug")]
    public required string OrgSlug { get; init; }

    /// <summary>The tenant, or <c>null</c> for the organization's own scope.</summary>
    [JsonPropertyName("tenant_slug")]
    public string? TenantSlug { get; init; }

    /// <summary>Seconds until the offer expires.</summary>
    [JsonPropertyName("expires_in_secs")]
    public required long ExpiresInSecs { get; init; }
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
