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
    /// <see cref="CompleteProviderLinkAsync"/>. The SDK opens nothing, follows no redirect and makes
    /// no PKCE or nonce — the server holds them. <paramref name="redirectUri"/> must be on the
    /// deployment's SPA origin list and is passed through verbatim, never validated here.
    /// </para>
    /// <para>
    /// <b>One cookie jar from start to completion</b> (rule 10). The response sets the
    /// browser-binding cookie and <see cref="CompleteProviderLinkAsync"/> is refused (401) without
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
}
