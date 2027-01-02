using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using Axiam.Sdk.Auth;
using Axiam.Sdk.Core;

namespace Axiam.Sdk.Rest;

/// <summary>
/// Cross-cutting REST transport concerns shared by every request an <c>AxiamClient</c>
/// sends (CONTRACT.md &#167;3/&#167;5/&#167;9): injects <c>X-Tenant-Id</c> (&#167;5) and, when a
/// session exists, <c>Authorization: Bearer &lt;access&gt;</c> read from the shared
/// cookie jar; reads the <c>axiam_csrf</c> cookie the server sets and echoes it as the
/// <c>X-CSRF-Token</c> request header on subsequent state-changing requests (&#167;3 cookie
/// double-submit — the real AXIAM server only ever delivers the CSRF value via a cookie,
/// never a response header, so the cookie-jar read is the load-bearing path; the
/// response-header capture is kept as defense-in-depth); and drives a single
/// reactive 401&#8594;refresh&#8594;retry through the shared <see cref="RefreshGuard"/> — never
/// a second, independent guard, and never a retry loop (&#167;9.3).
/// </summary>
/// <remarks>
/// Registered as the outermost link of <c>AxiamClient</c>'s <see cref="HttpClient"/>
/// handler chain, with the SDK's own <see cref="HttpClientHandler"/> (cookie jar +
/// TLS policy, <c>AxiamHttpClientFactory.CreatePrimaryHandler</c>) as
/// <see cref="DelegatingHandler.InnerHandler"/>.
/// </remarks>
public sealed class AxiamHttpMessageHandler : DelegatingHandler
{
    /// <summary>
    /// The refresh endpoint's own request path — exempted from the reactive
    /// 401&#8594;refresh retry below so a refresh call can never recursively re-enter
    /// <see cref="RefreshGuard.RefreshIfNeededAsync"/> on itself and deadlock on its own
    /// in-flight task (mirrors the Java sibling's <c>AuthInterceptor</c>/
    /// <c>AuthAuthenticator</c> refresh-path exemption).
    /// </summary>
    public const string RefreshPath = "/api/v1/auth/refresh";

    /// <summary>
    /// Auth endpoints whose own 401 is a domain outcome (bad credentials, bad TOTP,
    /// already-invalid session), NOT an expired-access-token signal — exempted from the
    /// reactive 401&#8594;refresh&#8594;retry below alongside <see cref="RefreshPath"/> so a
    /// failed login/MFA/logout can never trigger an unrelated background token refresh
    /// (which, if a stale-but-valid token were present, could silently mutate session
    /// state) and never wastes a guard acquisition. Mirrors the Java/Go siblings'
    /// auth-endpoint exemptions referenced in this file's comments.
    /// </summary>
    private const string LoginPath = "/api/v1/auth/login";
    private const string MfaVerifyPath = "/api/v1/auth/mfa/verify";
    private const string LogoutPath = "/api/v1/auth/logout";
    private const string OpaqueLoginStartPath = "/api/v1/auth/opaque/login/start";

    /// <summary>
    /// CONTRACT.md &#167;12.3 rule 3 / &#167;12.1 note 5: a <c>401</c> from
    /// <c>/oauth2/introspect</c> or <c>/oauth2/revoke</c> is a client-credential failure
    /// (<c>OAuthProtocolError</c>), not a session expiry — retrying a cookie-session
    /// refresh cannot fix a bad <c>client_secret</c>, so these paths (and
    /// <c>/oauth2/token</c>, which documents no <c>401</c> at all but is included
    /// defensively) are exempted from the reactive refresh below exactly like the
    /// pre-existing auth endpoints below.
    /// </summary>
    private const string OAuth2TokenPath = "/oauth2/token";
    private const string OAuth2IntrospectPath = "/oauth2/introspect";
    private const string OAuth2RevokePath = "/oauth2/revoke";

    /// <summary>
    /// CONTRACT.md &#167;33.4: a <c>401</c> from the CIBA backchannel authentication endpoint is a
    /// client-authentication answer, never a session expiry.
    /// </summary>
    private const string OAuth2BcAuthorizePath = "/oauth2/bc-authorize";

    /// <summary>
    /// CONTRACT.md &#167;14.1 rule 4 and &#167;14.6 (contract 1.62): a <c>401 invalid_client</c> from the
    /// device authorization endpoint is a failed client authentication, never a session expiry,
    /// and "does not enter the &#167;9 refresh guard" - the same answer the poll's
    /// <c>/oauth2/token</c> already gets.
    /// </summary>
    private const string OAuth2DeviceAuthorizationPath = "/oauth2/device_authorization";

    /// <summary>
    /// CONTRACT.md &#167;6.1 rules 6/8: "this IS the login" — a 401 on
    /// <c>POST /api/v1/auth/device</c> itself is an authentication outcome, exactly like
    /// <see cref="LoginPath"/>'s, never routed through the &#167;9 refresh guard.
    /// </summary>
    private const string DeviceAuthPath = "/api/v1/auth/device";

    /// <summary>
    /// CONTRACT.md &#167;38: every self-service link operation lives under this prefix.
    /// </summary>
    private const string FederationLinksPath = "/api/v1/users/me/federation-links";

    /// <summary>The JSON member name (quoted) that marks a step-up body, &#167;5.2 rule 4.</summary>
    private static readonly byte[] StepUpMember = "\"current_password\""u8.ToArray();
    private static readonly byte[] StepUpTokenMember = "\"step_up_token\""u8.ToArray();
    private static readonly byte[] FactorProofMember = "\"factor_proof\""u8.ToArray();

    // The operations that carry a single-use proof (a TOTP code, a WebAuthn answer, a state and code, a mailed or
    // setup token). The sign-ins among them do not get here: a session change takes no part in the refresh.
    private static readonly HashSet<string> SingleUseProofPaths =
        new(StringComparer.Ordinal)
        {
            "/api/v1/admin/bootstrap", "/api/v1/auth/account/delete/cancel", "/api/v1/auth/email-change/report",
            "/api/v1/auth/mfa/confirm", "/api/v1/auth/mfa/setup/enroll", "/api/v1/auth/reset/confirm",
            "/api/v1/auth/reset/context", "/api/v1/auth/verify-email", "/api/v1/auth/webauthn/register/finish",
            "/api/v1/auth/webauthn/setup/register/start", "/api/v1/federation/oidc/callback",
            "/api/v1/auth/federation/link-offer", "/api/v1/auth/federation/link-offer/decline",
        };

    /// <summary>
    /// CONTRACT.md &#167;5.2 rule 4: a request that carries the caller's <c>current_password</c> or a single-use
    /// proof is sent once. Its <c>401</c> is the answer to that proof (a wrong password counts against the
    /// lockout), which a refresh cannot cure. Of the &#167;38 link operations only the list is a plain read.
    /// </summary>
    private static bool IsSentOnce(string? path, byte[]? body) =>
        (body is not null && (ContainsAscii(body, StepUpMember)
            || ContainsAscii(body, StepUpTokenMember)
            || ContainsAscii(body, FactorProofMember)))
        || (path is not null
            && (SingleUseProofPaths.Contains(path)
                || path.StartsWith(FederationLinksPath + "/", StringComparison.Ordinal)));

    private static bool ContainsAscii(byte[] haystack, byte[] needle) =>
        haystack.AsSpan().IndexOf(needle) >= 0;

    private static readonly HashSet<string> ReactiveRefreshExemptPaths =
        new(StringComparer.Ordinal)
        {
            RefreshPath, LoginPath, MfaVerifyPath, LogoutPath,
            OAuth2TokenPath, OAuth2IntrospectPath, OAuth2RevokePath, OAuth2BcAuthorizePath,
            OAuth2DeviceAuthorizationPath, DeviceAuthPath,
        };

    /// <summary>
    /// CONTRACT.md &#167;34.2 P11 (contract 1.59): the &#167;9 exemption covers the OAuth2
    /// endpoints <b>in both issuer forms</b> — <c>/oauth2/…</c> and
    /// <c>/t/{tenant_id}/oauth2/…</c> — so the endpoint is recognised, not one literal path. A
    /// tenant-path <c>bc-authorize</c> whose <c>401</c> entered &#167;9 would be re-sent after the
    /// refresh, a second initiate &#167;33.7 rule 1 forbids.
    /// </summary>
    /// <param name="path">The request's absolute path.</param>
    /// <returns><c>true</c> when a <c>401</c> on <paramref name="path"/> never enters &#167;9.</returns>
    private static bool IsReactiveRefreshExemptPath(string path)
    {
        if (ReactiveRefreshExemptPaths.Contains(path))
        {
            return true;
        }

        string? rest = TenantFormOAuth2Rest(path);
        return rest is not null && ReactiveRefreshExemptPaths.Contains(rest);
    }

    /// <summary>
    /// For <c>/t/{tenant_id}/oauth2/&lt;endpoint&gt;</c> (one non-empty segment between
    /// <c>/t/</c> and <c>/oauth2/</c>) the <c>/oauth2/&lt;endpoint&gt;</c> remainder, else
    /// <c>null</c>.
    /// </summary>
    private static string? TenantFormOAuth2Rest(string path)
    {
        const string TenantPrefix = "/t/";
        if (!path.StartsWith(TenantPrefix, StringComparison.Ordinal))
        {
            return null;
        }

        int slash = path.IndexOf('/', TenantPrefix.Length);
        if (slash <= TenantPrefix.Length)
        {
            return null;
        }

        string rest = path.Substring(slash);
        return rest.StartsWith("/oauth2/", StringComparison.Ordinal) ? rest : null;
    }

    /// <summary>
    /// True for any OAuth2 endpoint path in either issuer form — <c>/oauth2/…</c> and
    /// <c>/t/{tenant_id}/oauth2/…</c> — where no session or adopted bearer is ever attached
    /// (CONTRACT.md &#167;6.1 rule 11, &#167;12.1 rule 3, &#167;14.6).
    /// </summary>
    internal static bool IsOAuth2EndpointPath(string? path) =>
        path is not null
        && (path.StartsWith("/oauth2/", StringComparison.Ordinal) || TenantFormOAuth2Rest(path) is not null);

    private const string AccessCookieName = "axiam_access";
    private const string CsrfCookieName = "axiam_csrf";
    private const string RefreshCookieName = "axiam_refresh";
    private const string CsrfHeaderName = "X-CSRF-Token";
    private const string TenantHeaderName = "X-Tenant-Id";
    private const string AuthorizationHeaderName = "Authorization";

    /// <summary>
    /// CONTRACT.md &#167;5.2 rule 1 / N5.1 (C-12, contract 1.52 draft): "An SDK MUST NOT
    /// send it, or X-Tenant-Id, or any credential, to a host other than its configured
    /// base URL." Unlike <see cref="TenantHeaderName"/>/<see cref="AuthorizationHeaderName"/>/
    /// <see cref="CsrfHeaderName"/>, which <see cref="ApplyHeaders"/> derives per request
    /// from this handler's own state, <c>X-Axiam-Tenant</c> is a <c>DefaultRequestHeaders</c>
    /// entry on <c>AxiamClient</c>'s own <see cref="HttpClient"/> (see that class's
    /// constructor and its <c>ActingTenant()</c>/<c>ClearActingTenant()</c>
    /// copy-constructor) — already merged into <c>request.Headers</c> by the time this
    /// handler's <see cref="SendAsync"/> runs. The host-isolation guard below must strip
    /// it explicitly for a foreign-host request, with no <c>/oauth2/*</c> carve-out: F-15's
    /// carve-out (&#167;12.1 note 2) is <see cref="TenantHeaderName"/>-only.
    /// </summary>
    private const string ActingTenantHeaderName = "X-Axiam-Tenant";

    private static readonly HashSet<string> StateChangingMethods =
        new(StringComparer.OrdinalIgnoreCase) { "POST", "PUT", "PATCH", "DELETE" };

    /// <summary>
    /// Header names that <see cref="ApplyHeaders"/> owns and re-derives on every request —
    /// excluded when copying a caller's headers onto the 401-retry clone (WR-05) so the
    /// retry never carries a stale copy of a managed header. Content-Type is included for
    /// completeness (it rides on the copied body content, not the request headers).
    /// </summary>
    private static readonly HashSet<string> ApplyHeaderManagedNames =
        new(StringComparer.OrdinalIgnoreCase) { AuthorizationHeaderName, TenantHeaderName, CsrfHeaderName, "Content-Type" };

    private static readonly HttpRequestOptionsKey<bool> RetryMarkerKey = new("axiam-sdk-retried-once");

    /// <summary>Set on a request of an operation that needs no session (CONTRACT.md &#167;27.4 rule 1).</summary>
    internal static readonly HttpRequestOptionsKey<bool> NeedsNoSessionKey = new("axiam-sdk-needs-no-session");

    private readonly CookieContainer _cookieContainer;
    private readonly Uri _baseUri;
    private readonly string _tenantId;
    private readonly RefreshGuard _refreshGuard;

    private volatile string? _csrfToken;

    /// <summary>
    /// CONTRACT.md &#167;6.1 rule 6 — when set, EVERY request this handler sends carries
    /// this token as <c>Authorization: Bearer</c>, and reads NOTHING from the cookie jar
    /// (which, for a device-credentialed handle, is a fresh, empty
    /// <see cref="CookieContainer"/> anyway — see <see cref="AxiamClient.AuthenticateDeviceAsync"/>).
    /// <c>null</c> — the default, and every handler before contract 1.51 — means "read the
    /// bearer token from the cookie jar", unchanged. Mutable (not <c>readonly</c>): N4.4
    /// (C-12, contract 1.52 draft) — "held until replaced" — <see cref="ReleaseStaticBearerToken"/>
    /// clears it once a later session-establishing call succeeds this handle's device
    /// credential, so this handler falls back to the cookie jar again.
    /// </summary>
    private volatile string? _staticBearerToken;

    /// <summary>The device credential in force, the one copy of it that every handle over this handler reads.</summary>
    internal string? StaticBearerToken => _staticBearerToken;

    /// <summary>
    /// Set by <see cref="AxiamClient"/>: a call that needs a signed-in caller is refused here, without a wire
    /// call, when <see cref="HoldsCredential"/> is false (CONTRACT.md &#167;9 rule 9). Off for a handler the
    /// application builds itself, which the SDK cannot know the credentials of.
    /// </summary>
    internal bool RefuseWithoutCredential { get; init; }

    /// <summary>Set by <see cref="AxiamClient"/> when it was configured with a &#167;6.1 client certificate.</summary>
    internal bool HasClientCertificate { get; init; }

    /// <summary>
    /// Whether there is anything to authenticate a call with: a device bearer token, an access cookie, a
    /// refresh cookie (the access one may have expired while this one is still good) or a client certificate.
    /// </summary>
    internal bool HoldsCredential =>
        HasClientCertificate || HoldsSessionCredential;

    /// <summary><see cref="HoldsCredential"/> without the client certificate.</summary>
    internal bool HoldsSessionCredential =>
        _staticBearerToken is not null
        || ReadAccessTokenFromCookieJar() is not null
        || HoldsRefreshCookie;

    /// <summary>Whether the jar holds a refresh cookie, which is scoped to the refresh path alone.</summary>
    internal bool HoldsRefreshCookie =>
        _cookieContainer.GetCookies(new Uri(_baseUri, RefreshPath))[RefreshCookieName] is not null;

    // The /api/v1 operations openapi.json declares without a security requirement. Everything else under
    // /api/v1 needs a signed-in caller.
    private static readonly HashSet<string> PublicApiPaths =
        new(StringComparer.Ordinal)
        {
            "/api/v1/admin/bootstrap", "/api/v1/auth/account/delete/cancel", "/api/v1/auth/device",
            "/api/v1/auth/email-change/report", "/api/v1/auth/federation/handoff",
            "/api/v1/auth/federation/oauth2/callback", "/api/v1/auth/federation/oauth2/start",
            "/api/v1/auth/federation/oidc/callback", "/api/v1/auth/federation/oidc/callback/form",
            "/api/v1/auth/federation/oidc/start", "/api/v1/auth/federation/providers", LoginPath,
            "/api/v1/auth/federation/link-offer", "/api/v1/auth/federation/link-offer/decline",
            "/api/v1/auth/mfa/setup/confirm", "/api/v1/auth/mfa/setup/enroll", MfaVerifyPath,
            "/api/v1/auth/opaque/login/finish", "/api/v1/auth/opaque/login/start",
            "/api/v1/auth/opaque/register/start", RefreshPath, "/api/v1/auth/resend-verification",
            "/api/v1/auth/reset", "/api/v1/auth/reset/confirm", "/api/v1/auth/reset/context",
            "/api/v1/auth/verify-email", "/api/v1/auth/webauthn/authenticate/discoverable/finish",
            "/api/v1/auth/webauthn/authenticate/discoverable/start", "/api/v1/auth/webauthn/authenticate/finish",
            "/api/v1/auth/webauthn/authenticate/start", "/api/v1/auth/webauthn/setup/register/finish",
            "/api/v1/auth/webauthn/setup/register/start",
        };

    // Logout is not listed here: LogoutAsync refuses by itself when there is no session to name.
    private bool NeedsSession(HttpRequestMessage request) =>
        !IsForeignHost(request)
        && request.RequestUri?.AbsolutePath is { } path
        && path.StartsWith("/api/v1/", StringComparison.Ordinal)
        && !PublicApiPaths.Contains(path)
        && request.Headers.Authorization is null;

    // AxiamClient turns the transport's own cookie handling off and sets this: cookies are then sent and, above
    // all, stored here, where a response of an earlier session can be refused.
    internal bool ManagesCookies { get; init; }

    // Called under the guard's commit gate when a sign-in has replaced the session.
    internal Action? SessionAdopted { get; init; }

    // A request that carries its own copy of credentials the client has already dropped (logout).
    internal static readonly HttpRequestOptionsKey<bool> DetachedKey = new("axiam-sdk-detached");

    // Test seam: run with the request's path between the session check and the attachment of the credentials.
    internal Action<string?>? BeforeAttachForTesting { get; set; }

    internal string? CsrfToken => _csrfToken ?? ReadCsrfTokenFromCookieJar();

    /// <summary>Constructs the handler. Register as the outermost link of the client's
    /// <see cref="HttpClient"/> handler chain, with the SDK's cookie-jar/TLS handler
    /// (<c>AxiamHttpClientFactory.CreatePrimaryHandler</c>) as <see cref="DelegatingHandler.InnerHandler"/>.</summary>
    /// <param name="cookieContainer">The shared cookie jar (&#167;4) this handler reads
    /// <c>axiam_access</c>/<c>axiam_csrf</c> from, unless <paramref name="staticBearerToken"/>
    /// is set.</param>
    /// <param name="baseUri">The AXIAM server's base URL — also used for the host-isolation
    /// guard (3A) that withholds tenant/auth/CSRF headers from cross-origin requests.</param>
    /// <param name="tenantId">The client's configured tenant identifier, injected as
    /// <c>X-Tenant-Id</c> on every same-origin request (&#167;5).</param>
    /// <param name="refreshGuard">The shared single-flight refresh guard (&#167;9) this
    /// handler drives on a reactive 401. For a device-credentialed handle this SHOULD be a
    /// guard whose delegate always fails — CONTRACT.md &#167;6.1 rule 6: "with no refresh
    /// token, the §9 guard has nothing to spend."</param>
    /// <param name="staticBearerToken">
    /// CONTRACT.md &#167;6.1 rule 6/8 — a fixed bearer credential (a device token) to send
    /// on every request instead of reading <c>axiam_access</c> from the cookie jar.
    /// <c>null</c> (the default) is every handler's behaviour before contract 1.51:
    /// unchanged.
    /// </param>
    public AxiamHttpMessageHandler(
        CookieContainer cookieContainer, Uri baseUri, string tenantId, RefreshGuard refreshGuard, string? staticBearerToken = null)
    {
        _cookieContainer = cookieContainer ?? throw new ArgumentNullException(nameof(cookieContainer));
        _baseUri = baseUri ?? throw new ArgumentNullException(nameof(baseUri));
        _tenantId = tenantId ?? throw new ArgumentNullException(nameof(tenantId));
        _refreshGuard = refreshGuard ?? throw new ArgumentNullException(nameof(refreshGuard));
        _staticBearerToken = staticBearerToken;
    }

    /// <summary>Forgets the CSRF token captured from a response header (logout and close).</summary>
    internal void ResetCsrfToken() => _csrfToken = null;

    /// <summary>
    /// CONTRACT.md &#167;6.1 rule 11 / N4.4 (C-12, contract 1.52 draft) — "held until
    /// replaced": releases this handler's device credential (if any) so
    /// <see cref="ApplyHeaders"/> falls back to reading the cookie jar again, exactly as a
    /// handler that was never device-credentialed does. Called by <c>AxiamClient</c> at
    /// the start of every session-establishing call except <c>RefreshAsync</c> ("refresh
    /// does not clear it") — see that class's <c>ReleaseDeviceCredential</c>. A no-op when
    /// no static bearer token was set.
    /// </summary>
    internal void ReleaseStaticBearerToken() => _staticBearerToken = null;

    /// <summary>
    /// Applies tenant/auth/CSRF headers (&#167;3/&#167;5), sends the request, and on a
    /// non-exempt 401 drives exactly one reactive refresh-and-retry through the shared
    /// <see cref="RefreshGuard"/> (&#167;9.3 — never a loop). See the type-level remarks for
    /// the full sequence.
    /// </summary>
    /// <param name="request">The outgoing request.</param>
    /// <param name="cancellationToken">Propagated to the refresh call and both send attempts.</param>
    /// <returns>The final response — either the original response, or the retried
    /// response after a successful reactive refresh.</returns>
    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);

        bool isRetry = request.Options.TryGetValue(RetryMarkerKey, out bool retried) && retried;
        // Refresh itself must never recursively re-enter the guard (deadlock), and
        // login/MFA/logout 401s are domain outcomes, not expired-token signals — all are
        // exempt from the reactive refresh branch below (WR-03). A device-credentialed
        // handle (§6.1 rule 6) is exempt on EVERY path: there is no refresh token to
        // spend, so a 401 here is surfaced as-is rather than sent through a refresh
        // attempt that could only ever fail.
        string? path = request.RequestUri?.AbsolutePath;
        // §27.4 rule 1: an operation that needs no session, sent without one. Its answer is detached: nothing
        // of it is adopted, and without a session there is nothing a 401 could refresh.
        bool anonymous = request.Options.TryGetValue(NeedsNoSessionKey, out bool open) && open
            && !HoldsSessionCredential;
        bool isRefreshExemptCall = _staticBearerToken is not null
            || (path is not null && IsReactiveRefreshExemptPath(path))
            || anonymous;

        // Buffer the body up front (needed to build a single retry-clone below; every
        // request body this SDK sends is a small, fully-materialized JSON payload, not
        // a one-shot stream).
        byte[]? bodyBytes = null;
        string? contentType = null;
        if (request.Content is not null)
        {
            bodyBytes = await request.Content.ReadAsByteArrayAsync(cancellationToken).ConfigureAwait(false);
            contentType = request.Content.Headers.ContentType?.ToString();
        }

        bool detached = request.Options.TryGetValue(DetachedKey, out bool own) && own;

        // §9 rule 9: an authenticated call without any credential never reaches the wire.
        if (RefuseWithoutCredential && !detached && NeedsSession(request) && !HoldsCredential)
        {
            throw new AuthError("no active session — call LoginAsync() first; this request was refused locally and never reached the network");
        }

        // §9 rule 8: the request belongs to the session it is sent under. Read before the first send.
        int generation = _refreshGuard.Generation;
        long? change = _refreshGuard.ChangeOfThisFlow;
        if (change is null)
        {
            SessionPin.Check(_refreshGuard, generation); // a sign-in or logout is never held to an earlier session
        }

        if (detached)
        {
            request.Headers.Remove(TenantHeaderName);
            request.Headers.TryAddWithoutValidation(TenantHeaderName, _tenantId);
            return await base.SendAsync(request, cancellationToken).ConfigureAwait(false);
        }

        // A request that is not replayed after a 401 gets its refresh before, when the access cookie has expired.
        bool sentOnce = IsSentOnce(path, bodyBytes);
        string? renewed = null;
        if (sentOnce && !isRefreshExemptCall && change is null && NeedsSession(request)
            && ReadAccessTokenFromCookieJar() is null && HoldsRefreshCookie)
        {
            renewed = (await _refreshGuard.RefreshForRequestAsync(generation, refused: null, cancellationToken).ConfigureAwait(false))
                .AccessToken.Reveal();
        }

        // §9 rule 10: a sign-in (the OPAQUE start included) carries nothing of the session before it.
        bool signingIn = change is not null && path != RefreshPath && path != LogoutPath;

        if (signingIn)
        {
            _refreshGuard.RequireLatestChange();
        }

        BeforeAttachForTesting?.Invoke(path);
        ApplyHeaders(request, renewed, signingIn);
        if (change is null && generation >= 0)
        {
            SessionPin.Check(_refreshGuard, generation); // again: the credentials just attached may be the next session's
        }

        string? sent = request.Headers.Authorization is { Scheme: "Bearer", Parameter: { } bearer } ? bearer : null;

        HttpResponseMessage response = await base.SendAsync(request, cancellationToken).ConfigureAwait(false);
        if (!anonymous)
        {
            await CommitAsync(request, response, generation, change, cancellationToken).ConfigureAwait(false);
        }

        if (response.StatusCode == HttpStatusCode.Unauthorized && !isRefreshExemptCall && !isRetry && !sentOnce)
        {
            TokenPair refreshed;
            try
            {
                // Refuses without a refresh when a login, logout or close has happened since the request was sent.
                refreshed = await _refreshGuard.RefreshForRequestAsync(generation, sent, cancellationToken).ConfigureAwait(false);
            }
            catch
            {
                // Refresh itself failed — surface the ORIGINAL 401 to the caller, no
                // retry loop (CONTRACT.md §9.3). `response` already holds that original
                // 401; nothing further to do here.
                return response;
            }

            var retryRequest = new HttpRequestMessage(request.Method, request.RequestUri);
            if (bodyBytes is not null)
            {
                var retryContent = new ByteArrayContent(bodyBytes);
                if (contentType is not null)
                {
                    retryContent.Headers.TryAddWithoutValidation("Content-Type", contentType);
                }
                retryRequest.Content = retryContent;
            }
            // Preserve any caller-set request headers on the retry clone, EXCEPT the ones
            // ApplyHeaders manages itself (Authorization/X-Tenant-Id/X-CSRF-Token; and
            // Content-Type, which travels with the copied body) — otherwise a future
            // consumer of the internal TransportHttpClient seam that set custom headers
            // would silently lose them on a 401 retry (WR-05).
            foreach (var header in request.Headers)
            {
                if (ApplyHeaderManagedNames.Contains(header.Key))
                {
                    continue;
                }
                retryRequest.Headers.TryAddWithoutValidation(header.Key, header.Value);
            }

            // Marks this clone so a second 401 on the retry itself does NOT trigger yet
            // another refresh attempt — exactly one retry, never a loop (§9.3).
            retryRequest.Options.Set(RetryMarkerKey, true);
            if (ConnectionPolicy.IsRetryEligible(request))
            {
                ConnectionPolicy.MarkRetryEligible(retryRequest);
            }

            ApplyHeaders(retryRequest, refreshed.AccessToken.Reveal());

            // Again, immediately before the replay: it must not go out as whoever is signed in now.
            if (!_refreshGuard.IsCurrent(generation))
            {
                retryRequest.Dispose();
                return response;
            }

            response.Dispose();
            response = await base.SendAsync(retryRequest, cancellationToken).ConfigureAwait(false);
            await CommitAsync(retryRequest, response, generation, change: null, cancellationToken).ConfigureAwait(false);
        }

        return response;
    }

    /// <summary>
    /// Host-isolation guard (3A): <c>true</c> when the request targets a host
    /// other than this handler's own origin. A relative request URI (the normal
    /// case, resolved against the client's <c>BaseAddress</c>) is treated as
    /// same-origin. Host comparison is case-insensitive.
    /// </summary>
    // The one place a response changes the session (§9 rules 8 and 9).
    private async Task CommitAsync(
        HttpRequestMessage request, HttpResponseMessage response, int generation, long? change,
        CancellationToken cancellationToken)
    {
        string? path = request.RequestUri?.AbsolutePath;
        if (path == LogoutPath || IsForeignHost(request) || IsOAuth2EndpointPath(path))
        {
            return;
        }

        // A sign-in is adopted whole or not at all: its body has arrived before anything is stored.
        if (change is not null && path != RefreshPath)
        {
            await response.Content.LoadIntoBufferAsync(cancellationToken).ConfigureAwait(false);
        }

        lock (_refreshGuard.CommitGate)
        {
            if (path == RefreshPath)
            {
                // A login or logout waits for a refresh in flight before it sends; only a close does not.
                if (!_refreshGuard.IsClosed)
                {
                    Store(request, response);
                }
            }
            else if (change is { } own)
            {
                CommitSignIn(request.RequestUri!, response, own);
            }
            else if (_refreshGuard.IsCurrent(generation))
            {
                Store(request, response);
            }
        }
    }

    /// <summary>
    /// The answer to a request of sign-in <paramref name="change"/>. A <c>200</c> replaces the session whole: the
    /// earlier one's cookies and CSRF token go in the same step. One without an access cookie signs nobody in, so
    /// it fails and changes nothing.
    /// </summary>
    internal void CommitSignIn(Uri uri, HttpResponseMessage response, long change)
    {
        lock (_refreshGuard.CommitGate)
        {
            if (!_refreshGuard.IsLatestChange(change))
            {
                response.Dispose();
                throw new AuthError("a later logout, login or close replaced this sign-in; it was not adopted");
            }

            // The first of the two OPAQUE requests signs nobody in yet.
            if (response.StatusCode != HttpStatusCode.OK || uri.AbsolutePath == OpaqueLoginStartPath)
            {
                return;
            }

            var answered = new CookieContainer();
            SetCookies(answered, uri, response);
            if (answered.GetCookies(_baseUri)[AccessCookieName] is not { Value.Length: > 0 })
            {
                response.Dispose();
                throw new AuthError(
                    "the sign-in was answered without an access cookie this client can use; the earlier session, if any, is unchanged");
            }

            foreach (Cookie cookie in _cookieContainer.GetAllCookies())
            {
                if (cookie.Name is AccessCookieName or RefreshCookieName or CsrfCookieName)
                {
                    cookie.Expired = true;
                }
            }

            ResetCsrfToken();
            SetCookies(_cookieContainer, uri, response);
            CaptureCsrfToken(response);
            SessionAdopted?.Invoke();
        }
    }

    private void Store(HttpRequestMessage request, HttpResponseMessage response)
    {
        CaptureCsrfToken(response);
        if (ManagesCookies && request.RequestUri is { IsAbsoluteUri: true } uri)
        {
            SetCookies(_cookieContainer, uri, response);
        }
    }

    private static void SetCookies(CookieContainer jar, Uri uri, HttpResponseMessage response)
    {
        if (!response.Headers.TryGetValues("Set-Cookie", out IEnumerable<string>? cookies))
        {
            return;
        }

        foreach (string cookie in cookies)
        {
            try
            {
                jar.SetCookies(uri, cookie);
            }
            catch (CookieException)
            {
                // A malformed cookie is dropped, as the transport's own cookie handling does.
            }
        }
    }

    private bool IsForeignHost(HttpRequestMessage request) =>
        request.RequestUri is { IsAbsoluteUri: true } uri
        && !AxiamClient.IsSameOrigin(uri, _baseUri);

    /// <summary>
    /// True for a request whose path is one of the &#167;12 OIDC endpoints
    /// (<c>/oauth2/*</c>) built from the discovery document
    /// (<see cref="AxiamClient"/>'s <c>PostOAuth2FormAsync</c>) — CONTRACT.md &#167;12.1
    /// note 2 (F-15): a compliant deployment MAY advertise those endpoints on a host
    /// other than <see cref="_baseUri"/> (e.g. a gateway/CDN fronting the token
    /// endpoint separately), and the note calls <c>X-Tenant-Id</c> unconditional on
    /// them regardless. This is narrower than "not foreign" — it does not extend the
    /// host-isolation carve-out to <c>Authorization</c>/<c>X-CSRF-Token</c>, which stay
    /// same-origin only (3A): neither header is meaningful to <c>/oauth2/*</c> (client
    /// authentication there is <c>client_secret_post</c>, never bearer), so there is
    /// nothing to gain by relaxing 3A for them and no reason to.
    /// </summary>
    private static bool IsOAuth2DiscoveryPath(HttpRequestMessage request) =>
        request.RequestUri is { IsAbsoluteUri: true } uri
        && uri.AbsolutePath.StartsWith("/oauth2/", StringComparison.Ordinal);

    private void ApplyHeaders(HttpRequestMessage request, string? overrideAccessToken = null, bool signingIn = false)
    {
        bool isForeignHost = IsForeignHost(request);

        // Host-isolation (3A, defense in depth): a request bound for a host
        // other than this handler's own origin (an absolute third-party URL)
        // must never carry the bearer token or CSRF token. Mirrors the Python
        // SDK's _prepare_request guard. X-Tenant-Id is the one exception
        // (F-15, below): CONTRACT.md §12.1 note 2 calls it unconditional on
        // /oauth2/* even when discovery advertises those endpoints on a
        // foreign host, so a request that is BOTH foreign-host AND an
        // /oauth2/* discovery-document URL still gets the tenant header, but
        // returns before Authorization/CSRF are ever considered.
        if (isForeignHost)
        {
            // N5.1: X-Axiam-Tenant rides in on request.Headers as a DefaultRequestHeaders
            // entry (see the field's remarks) — strip it before either foreign-host branch
            // below can return, so neither the plain "withhold everything" path nor the
            // /oauth2/* X-Tenant-Id carve-out lets it leak. Removing a header that was
            // never present is a no-op.
            request.Headers.Remove(ActingTenantHeaderName);
        }

        if (isForeignHost && !IsOAuth2DiscoveryPath(request))
        {
            return;
        }

        request.Headers.Remove(TenantHeaderName);
        request.Headers.TryAddWithoutValidation(TenantHeaderName, _tenantId);

        if (ManagesCookies)
        {
            // Also on a retry's clone: only what the jar holds now.
            request.Headers.Remove("Cookie");
            if (!isForeignHost && !IsOAuth2EndpointPath(request.RequestUri?.AbsolutePath)
                && request.RequestUri is { IsAbsoluteUri: true } target
                && CookieHeader(target, signingIn) is { Length: > 0 } header)
            {
                request.Headers.TryAddWithoutValidation("Cookie", header);
            }
        }

        if (signingIn)
        {
            // No bearer and no CSRF header of an earlier session.
            request.Headers.Remove(AuthorizationHeaderName);
            request.Headers.Remove(CsrfHeaderName);
            return;
        }

        if (isForeignHost)
        {
            // Reached only for a foreign-host /oauth2/* URL: tenant header is
            // applied above; Authorization/CSRF stay same-origin only (3A);
            // X-Axiam-Tenant was already stripped above (no /oauth2/* carve-out for it).
            return;
        }

        // CONTRACT.md §6.1 rule 11, §12.1 rule 3 and §14.6 (contract 1.62; C162-05): no session
        // credential and no adopted (device / §6.1) bearer goes to an /oauth2/* endpoint, in
        // either issuer form. Those requests authenticate their client in the body
        // (client_secret_post) or not at all; the session's access token has no business there.
        // A header the caller put on this one request itself (an RFC 7591 initial access token or
        // an RFC 7592 registration_access_token, §28.12) is left exactly as it is: this branch
        // neither adds nor removes an Authorization header.
        // §12.1 rule 3 (contract 1.76): nor to a discovery document, which is public.
        string? access = IsOAuth2EndpointPath(request.RequestUri?.AbsolutePath)
            || request.RequestUri?.OriginalString.Contains("/.well-known/", StringComparison.Ordinal) == true
            ? null
            : overrideAccessToken ?? _staticBearerToken ?? ReadAccessTokenFromCookieJar();
        if (access is not null)
        {
            request.Headers.Remove(AuthorizationHeaderName);
            request.Headers.TryAddWithoutValidation(AuthorizationHeaderName, $"Bearer {access}");
        }

        // The real AXIAM server delivers the CSRF value ONLY as the `axiam_csrf` cookie
        // (never an X-CSRF-Token response header), so the cookie-jar read is the
        // load-bearing source; `_csrfToken` (populated by CaptureCsrfToken) is kept as
        // defense-in-depth should a future server version start echoing the header.
        // CONTRACT.md §6.1 rule 11, §12.1 rule 3 (contract 1.63): no X-CSRF-Token on an /oauth2/* request
        // either; the session cookies are withheld by WriteIsolatingHandler, which sends it cookie-less.
        string? csrf = IsOAuth2EndpointPath(request.RequestUri?.AbsolutePath)
            ? null
            : _csrfToken ?? ReadCsrfTokenFromCookieJar();
        if (csrf is not null && StateChangingMethods.Contains(request.Method.Method))
        {
            request.Headers.Remove(CsrfHeaderName);
            request.Headers.TryAddWithoutValidation(CsrfHeaderName, csrf);
        }
    }

    // The jar's Cookie header; for a sign-in without the session's own cookies. The federation
    // binding cookie is not one of them.
    private string CookieHeader(Uri target, bool signingIn) => signingIn
        ? string.Join("; ", _cookieContainer.GetCookies(target)
            .Where(cookie => cookie.Name is not (AccessCookieName or RefreshCookieName or CsrfCookieName))
            .Select(cookie => $"{cookie.Name}={cookie.Value}"))
        : _cookieContainer.GetCookieHeader(target);

    /// <summary>
    /// Captures the <c>X-CSRF-Token</c> response header into this handler's in-memory
    /// cache, exactly as every request through this handler already does on the way back
    /// (&#167;3). Exposed internally so a call that deliberately bypasses this handler's
    /// pipeline — CONTRACT.md &#167;24.1's <c>setup/register/*</c> pair, which MUST NOT
    /// carry a session credential outbound but still adopts the new one a successful
    /// <c>finish</c> issues — can feed its own response through the same capture the
    /// pipeline would have performed, so the very next state-changing call already carries
    /// it.
    /// </summary>
    /// <param name="response">The response to read the header from.</param>
    internal void CaptureCsrfToken(HttpResponseMessage response)
    {
        if (response.Headers.TryGetValues(CsrfHeaderName, out IEnumerable<string>? values))
        {
            string? newToken = values.FirstOrDefault();
            if (!string.IsNullOrEmpty(newToken))
            {
                _csrfToken = newToken;
            }
        }
    }

    private string? ReadAccessTokenFromCookieJar()
    {
        CookieCollection cookies = _cookieContainer.GetCookies(_baseUri);
        foreach (Cookie cookie in cookies)
        {
            if (cookie.Name == AccessCookieName)
            {
                return cookie.Value;
            }
        }
        return null;
    }

    /// <summary>
    /// Reads the <c>axiam_csrf</c> cookie from the same shared <see cref="CookieContainer"/>
    /// used for <c>axiam_access</c> (mirrors <see cref="ReadAccessTokenFromCookieJar"/>).
    /// This is the load-bearing CSRF source for cookie double-submit (&#167;3): the real
    /// AXIAM server sets the CSRF value only via a <c>Set-Cookie</c> header, never as an
    /// <c>X-CSRF-Token</c> response header.
    /// </summary>
    private string? ReadCsrfTokenFromCookieJar()
    {
        CookieCollection cookies = _cookieContainer.GetCookies(_baseUri);
        foreach (Cookie cookie in cookies)
        {
            if (cookie.Name == CsrfCookieName)
            {
                return cookie.Value;
            }
        }
        return null;
    }
}
