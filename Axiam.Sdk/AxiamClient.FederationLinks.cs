using System.Text.Json;
using Axiam.Sdk.Account;
using Axiam.Sdk.Core;
using Axiam.Sdk.Management;

namespace Axiam.Sdk;

// CONTRACT.md §38 — linking a sign-in provider to an account that already exists, from the
// browser flow. Hand-written beside the §25 account operations: the registry excludes these
// (§27.0), but they are not a different transport. They go through the same request path as
// the §27 surface, so the §4 cookie jar that carries the binding cookie from `start` to
// `complete` (rule 10), the §3 CSRF header and the §5 tenant header apply unchanged, and the
// §27 error classification gives 404 -> NotFoundError and 409 -> ConflictError.
//
// Not bound here, by contract: the native ID-token link (row 3) is a MAY for this SDK.
// Contract 1.75 adds the step-up, the choice of proof and the link offers, at the end of the file.
public sealed partial class AxiamClient
{
    private const string FederationLinksPath = "/api/v1/users/me/federation-links";

    /// <summary>
    /// <c>GET /api/v1/users/me/federation-links</c> (CONTRACT.md &#167;38) — the providers linked to
    /// the signed-in account, and the ones it may still link.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>A console sign-in, and nothing else</b> (&#167;38.1 rule 9). Every link operation needs the
    /// token of <see cref="LoginAsync"/> or another first-party sign-in; a token AXIAM minted for
    /// an OAuth2 client — from the &#167;12, &#167;14, &#167;33 or &#167;37 flows — is refused
    /// <see cref="AuthzError"/> (403). The SDK does not try another credential it holds. An app that
    /// signed its user in with a provider ID token cannot link a second provider; it sends the user
    /// to the AXIAM console.
    /// </para>
    /// <para>
    /// An unknown <c>protocol</c> or <c>provider_kind</c> decodes as the server's string.
    /// </para>
    /// </remarks>
    /// <param name="cancellationToken">Cancels the request.</param>
    /// <exception cref="AuthError">401: no session, or it is not valid.</exception>
    /// <exception cref="AuthzError">403: not a console sign-in.</exception>
    public async Task<MyProviderLinks> ListMyProviderLinksAsync(CancellationToken cancellationToken = default)
    {
        System.Text.Json.JsonElement? node = await ManagementRequests.SendAsync(
            "account.list_my_provider_links",
            HttpMethod.Get,
            FederationLinksPath,
            FederationLinksPath,
            null,
            null,
            cancellationToken,
            retryable: false).ConfigureAwait(false);
        return ManagementSupport.Decode<MyProviderLinks>("account.list_my_provider_links", node);
    }

    /// <summary>
    /// <c>POST /api/v1/users/me/federation-links/start</c> (CONTRACT.md &#167;38) — begin linking
    /// a provider; answers where to send the browser.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>The SDK does not run the browser leg</b> (&#167;38.1 rule 11). The application sends the
    /// browser to <see cref="ProviderLinkStart.AuthorizeUrl"/>; at the <paramref name="redirectUri"/>
    /// callback it passes the returned <see cref="ProviderLinkStart.State"/> and the <c>code</c> to
    /// <see cref="CompleteProviderLinkAsync(string, Sensitive{string}, CancellationToken)"/>. The SDK opens nothing, follows no redirect and makes
    /// no PKCE or nonce — the server holds them. <paramref name="redirectUri"/> must be on the
    /// deployment's SPA origin list and is passed through verbatim, never validated here.
    /// </para>
    /// <para>
    /// <b>One cookie jar from start to completion</b> (rule 10). The response sets the
    /// browser-binding cookie and <see cref="CompleteProviderLinkAsync(string, Sensitive{string}, CancellationToken)"/> is refused (401) without
    /// it, so start and complete the link through <b>this same client</b>.
    /// </para>
    /// <para>
    /// <b>Step-up.</b> <paramref name="currentPassword"/> is required, verified before any
    /// provider round-trip. It is never cached or replayed, and a 401 on this request is not
    /// re-sent behind a refresh (rule 12). Nothing here is retried on 400, 401, 403, 409 or 429.
    /// </para>
    /// </remarks>
    /// <param name="federationConfigId">The federation configuration to link (<see cref="LinkableProvider.Id"/>).</param>
    /// <param name="redirectUri">Where the provider sends the browser back; passed verbatim.</param>
    /// <param name="currentPassword">The caller's current password.</param>
    /// <param name="invitationToken">The token from an administrator's invitation, when there is one.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    /// <exception cref="NetworkError">400: missing password, bad redirect URI, provider not linkable this way, bad invitation.</exception>
    /// <exception cref="AuthError">401: wrong password.</exception>
    /// <exception cref="AuthzError">403: not a console sign-in, or the account has no password to step up with.</exception>
    /// <exception cref="NotFoundError">404: the provider is not in this tenant.</exception>
    public async Task<ProviderLinkStart> StartProviderLinkAsync(
        Guid federationConfigId,
        string redirectUri,
        Sensitive<string> currentPassword,
        Sensitive<string>? invitationToken = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(redirectUri);
        string body = ManagementSupport.EncodeBody("account.start_provider_link", new StartProviderLinkBody
        {
            FederationConfigId = federationConfigId,
            RedirectUri = redirectUri,
            CurrentPassword = currentPassword,
            InvitationToken = invitationToken,
        });
        System.Text.Json.JsonElement? node = await ManagementRequests.SendAsync(
            "account.start_provider_link",
            HttpMethod.Post,
            $"{FederationLinksPath}/start",
            $"{FederationLinksPath}/start",
            null,
            body,
            cancellationToken).ConfigureAwait(false);
        return ManagementSupport.Decode<ProviderLinkStart>("account.start_provider_link", node);
    }

    /// <summary>
    /// <c>POST /api/v1/users/me/federation-links/complete</c> (CONTRACT.md &#167;38) — finish a link
    /// at the <c>redirect_uri</c> callback.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Call it on the <b>same client</b> that called <see cref="StartProviderLinkAsync"/>: the
    /// browser-binding cookie that call set travels from this client's cookie jar, and the server
    /// answers 401 without it (&#167;38.1 rule 10).
    /// </para>
    /// <para>
    /// A result with <see cref="ProviderLinkResult.AlreadyLinked"/> <c>true</c> is a success, not an
    /// error. Show <c>Link.ExternalAccount</c> to the person (rule 13). A 409 is not turned into an
    /// unlink and re-link.
    /// </para>
    /// </remarks>
    /// <param name="state">The <see cref="ProviderLinkStart.State"/> the start returned.</param>
    /// <param name="code">The provider's authorization code from the callback.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    /// <exception cref="AuthError">401: unknown, spent, foreign or expired state, or the binding cookie is missing.</exception>
    /// <exception cref="AuthzError">403: not a console sign-in. 409 (<see cref="ConflictError"/>): the identity is linked to another account.</exception>
    public async Task<ProviderLinkResult> CompleteProviderLinkAsync(
        string state,
        Sensitive<string> code,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(state);
        string body = ManagementSupport.EncodeBody(
            "account.complete_provider_link", new CompleteProviderLinkBody { State = state, Code = code });
        System.Text.Json.JsonElement? node = await ManagementRequests.SendAsync(
            "account.complete_provider_link",
            HttpMethod.Post,
            $"{FederationLinksPath}/complete",
            $"{FederationLinksPath}/complete",
            null,
            body,
            cancellationToken).ConfigureAwait(false);
        return ManagementSupport.Decode<ProviderLinkResult>("account.complete_provider_link", node);
    }

    /// <summary>
    /// <c>DELETE /api/v1/users/me/federation-links/{link_id}</c> (CONTRACT.md &#167;38) — remove one of
    /// the signed-in account's own links.
    /// </summary>
    /// <remarks>
    /// The request carries <c>{"current_password": ...}</c> as the JSON body of the
    /// <c>DELETE</c>. A link is not removed when it is the account's last way in (409,
    /// <see cref="ConflictError"/>), and the account holder is mailed.
    /// </remarks>
    /// <param name="linkId">The link to remove (<see cref="LinkedProvider.Id"/>).</param>
    /// <param name="currentPassword">The caller's current password.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    /// <exception cref="NotFoundError">404: the link is not the caller's.</exception>
    public async Task UnlinkProviderAsync(
        Guid linkId,
        Sensitive<string> currentPassword,
        CancellationToken cancellationToken = default)
    {
        string body = ManagementSupport.EncodeBody(
            "account.unlink_provider", new UnlinkProviderBody { CurrentPassword = currentPassword });
        await ManagementRequests.SendAsync(
            "account.unlink_provider",
            HttpMethod.Delete,
            $"{FederationLinksPath}/{{link_id}}",
            $"{FederationLinksPath}/{linkId}",
            null,
            body,
            cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// <see cref="CompleteProviderLinkAsync(string, Sensitive{string}, CancellationToken)"/> for an application whose callback page is at the address
    /// the configuration names for the provider (contract 1.77, &#167;12.1 rule 12e).
    /// </summary>
    /// <param name="state">The state the start returned.</param>
    /// <param name="code">The provider's authorization code.</param>
    /// <param name="callbackConfigId">The provider whose callback address the browser came back to, or <c>null</c>.</param>
    /// <param name="iss">The <c>iss</c> parameter of that return, as it came, or <c>null</c>.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    public Task<ProviderLinkResult> CompleteProviderLinkAsync(
        string state, Sensitive<string> code, Guid? callbackConfigId, string? iss,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(state);
        var body = new Dictionary<string, object?> { ["state"] = state, ["code"] = code.Reveal() };
        AddCallback(body, callbackConfigId, iss);
        return LinkPostAsync<ProviderLinkResult>(
            "account.complete_provider_link", "/complete", body, cancellationToken);
    }

    /// <summary>
    /// <see cref="CompleteProviderLinkStepUpAsync(string, Sensitive{string}, CancellationToken)"/> for an application whose callback page is at the address
    /// the configuration names for the provider (contract 1.77, &#167;12.1 rule 12e).
    /// </summary>
    /// <param name="state">The state the start returned.</param>
    /// <param name="code">The provider's authorization code.</param>
    /// <param name="callbackConfigId">The provider whose callback address the browser came back to, or <c>null</c>.</param>
    /// <param name="iss">The <c>iss</c> parameter of that return, as it came, or <c>null</c>.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    public Task<ProviderLinkStepUp> CompleteProviderLinkStepUpAsync(
        string state, Sensitive<string> code, Guid? callbackConfigId, string? iss,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(state);
        var body = new Dictionary<string, object?> { ["state"] = state, ["code"] = code.Reveal() };
        AddCallback(body, callbackConfigId, iss);
        return LinkPostAsync<ProviderLinkStepUp>(
            "account.complete_provider_link_step_up", "/step-up/complete", body, cancellationToken);
    }

    private const string LinkOfferPath = "/api/v1/auth/federation/link-offer";

    /// <summary>
    /// <c>POST /api/v1/users/me/federation-links/step-up/start</c> (contract 1.75): a new sign-in
    /// at a provider that is already linked, to confirm a change without a password.
    /// </summary>
    /// <remarks>
    /// Send the browser to <see cref="ProviderLinkStart.AuthorizeUrl"/> and finish with
    /// <see cref="CompleteProviderLinkStepUpAsync(string, Sensitive{string}, CancellationToken)"/> <b>on this same client</b>: the start sets the
    /// browser-binding cookie. Sent once.
    /// </remarks>
    /// <param name="linkId">The link whose provider to sign in at.</param>
    /// <param name="redirectUri">The callback, passed verbatim.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    /// <exception cref="AuthzError">403: <c>step_up_unavailable</c>, with a <c>ReasonCode</c>.</exception>
    public async Task<ProviderLinkStart> StartProviderLinkStepUpAsync(
        Guid linkId, string redirectUri, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(redirectUri);
        var body = new Dictionary<string, object?> { ["link_id"] = linkId.ToString(), ["redirect_uri"] = redirectUri };
        return await LinkPostAsync<ProviderLinkStart>(
            "account.start_provider_link_step_up", "/step-up/start", body, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// <c>POST /api/v1/users/me/federation-links/step-up/complete</c> (contract 1.75): the token to
    /// pass, as <see cref="LinkProof.StepUpToken"/>, to one change. Sent once.
    /// </summary>
    /// <param name="state">The state the step-up start returned.</param>
    /// <param name="code">The provider's authorization code.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    public async Task<ProviderLinkStepUp> CompleteProviderLinkStepUpAsync(
        string state, Sensitive<string> code, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(state);
        var body = new Dictionary<string, object?> { ["state"] = state, ["code"] = code.Reveal() };
        return await LinkPostAsync<ProviderLinkStepUp>(
            "account.complete_provider_link_step_up", "/step-up/complete", body, cancellationToken)
            .ConfigureAwait(false);
    }

    /// <summary>
    /// <see cref="StartProviderLinkAsync"/> with a <see cref="LinkProof"/> in place of the
    /// password (contract 1.75). Sent once.
    /// </summary>
    /// <param name="federationConfigId">The provider to link.</param>
    /// <param name="redirectUri">The callback, passed verbatim.</param>
    /// <param name="proof">The password or the step-up token.</param>
    /// <param name="invitationToken">An administrator's invitation token, when there is one.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    public async Task<ProviderLinkStart> StartProviderLinkWithProofAsync(
        Guid federationConfigId,
        string redirectUri,
        LinkProof proof,
        Sensitive<string>? invitationToken = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(redirectUri);
        ArgumentNullException.ThrowIfNull(proof);
        var body = new Dictionary<string, object?>
        {
            ["federation_config_id"] = federationConfigId.ToString(),
            ["redirect_uri"] = redirectUri,
        };
        proof.AddTo(body);
        if (invitationToken is { } invitation)
        {
            body["invitation_token"] = invitation.Reveal();
        }

        return await LinkPostAsync<ProviderLinkStart>(
            "account.start_provider_link_with_proof", "/start", body, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// <see cref="UnlinkProviderAsync"/> with a <see cref="LinkProof"/> in place of the password
    /// (contract 1.75). Sent once.
    /// </summary>
    /// <param name="linkId">The link to remove.</param>
    /// <param name="proof">The password or the step-up token.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    public async Task UnlinkProviderWithProofAsync(
        Guid linkId, LinkProof proof, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(proof);
        var body = new Dictionary<string, object?>();
        proof.AddTo(body);
        await ManagementRequests.SendAsync(
            "account.unlink_provider_with_proof",
            HttpMethod.Delete,
            $"{FederationLinksPath}/{{link_id}}",
            $"{FederationLinksPath}/{linkId}",
            null,
            JsonSerializer.Serialize(body),
            cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// <c>POST /api/v1/auth/federation/link-offer</c> (contract 1.75, &#167;38.3): who the offer of a
    /// refused sign-in would link. No session is needed, but the offer works only on the client
    /// (cookie jar) of that sign-in.
    /// </summary>
    /// <param name="offer"><see cref="AuthzError.LinkOffer"/>.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    /// <exception cref="AuthError">401 with <c>ReasonCode</c> <c>link_offer_invalid</c>: the offer is gone.</exception>
    public async Task<ProviderLinkOffer> GetProviderLinkOfferAsync(
        Sensitive<string> offer, CancellationToken cancellationToken = default)
    {
        const string operation = "account.get_provider_link_offer";
        using HttpResponseMessage response =
            await PostOfferAsync(operation, LinkOfferPath, offer, cancellationToken).ConfigureAwait(false);
        JsonElement node = await ReadJsonAsync(response, cancellationToken).ConfigureAwait(false);
        return ManagementSupport.Decode<ProviderLinkOffer>(operation, node);
    }

    /// <summary>
    /// <c>POST /api/v1/auth/federation/link-offer/decline</c> (contract 1.75): drop the offer.
    /// Succeeds too when it is already gone. No session is needed.
    /// </summary>
    /// <param name="offer">The offer.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    public async Task DeclineProviderLinkOfferAsync(
        Sensitive<string> offer, CancellationToken cancellationToken = default)
    {
        using HttpResponseMessage response = await PostOfferAsync(
            "account.decline_provider_link_offer", $"{LinkOfferPath}/decline", offer, cancellationToken)
            .ConfigureAwait(false);
    }

    /// <summary>
    /// <c>POST /api/v1/users/me/federation-links/offer/complete</c> (contract 1.75): link the
    /// offered identity to the signed-in account.
    /// </summary>
    /// <remarks>
    /// Call it after an ordinary sign-in (MFA included) on the client of the refused sign-in. Pass a
    /// proof when a <c>403</c> asks for it (<c>ReasonCode</c> <c>current_password</c>, or
    /// <c>ErrorCode</c> <c>step_up_required</c>). A <c>409</c> with
    /// <c>signed_in_to_another_account</c> leaves the offer usable. Sent once; show the person
    /// <c>Link.ExternalAccount</c>.
    /// </remarks>
    /// <param name="offer">The offer.</param>
    /// <param name="proof">The password or step-up token, or <c>null</c> to send none.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    public async Task<ProviderLinkResult> AcceptProviderLinkOfferAsync(
        Sensitive<string> offer, LinkProof? proof = null, CancellationToken cancellationToken = default)
    {
        var body = new Dictionary<string, object?> { ["offer"] = offer.Reveal() };
        proof?.AddTo(body);

        return await LinkPostAsync<ProviderLinkResult>(
            "account.accept_provider_link_offer", "/offer/complete", body, cancellationToken).ConfigureAwait(false);
    }

    private async Task<T> LinkPostAsync<T>(
        string operation, string suffix, Dictionary<string, object?> body, CancellationToken cancellationToken)
    {
        System.Text.Json.JsonElement? node = await ManagementRequests.SendAsync(
            operation,
            HttpMethod.Post,
            FederationLinksPath + suffix,
            FederationLinksPath + suffix,
            null,
            JsonSerializer.Serialize(body),
            cancellationToken).ConfigureAwait(false);
        return ManagementSupport.Decode<T>(operation, node);
    }

    // The two offer routes need no session, so they do not go through the management transport,
    // which refuses without one.
    private async Task<HttpResponseMessage> PostOfferAsync(
        string operation, string path, Sensitive<string> offer, CancellationToken cancellationToken)
    {
        EnsureNotDisposed();
        HttpResponseMessage response = await PostJsonAsync(
            path, new Dictionary<string, object?> { ["offer"] = offer.Reveal() }, cancellationToken)
            .ConfigureAwait(false);
        if (response.IsSuccessStatusCode)
        {
            return response;
        }

        using (response)
        {
            throw await ManagementTransport.ClassifyAsync(operation, response, cancellationToken).ConfigureAwait(false);
        }
    }
}
