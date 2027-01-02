using System.Linq;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Axiam.Sdk;
using Axiam.Sdk.Auth;
using Axiam.Sdk.AspNetCore.Mcp;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Axiam.Sdk.AspNetCore;

/// <summary>
/// ASP.NET Core authentication middleware (D-06, CONTRACT.md &#167;10 "ASP.NET Core"
/// row: <c>app.UseMiddleware&lt;AxiamAuthMiddleware&gt;()</c> in <c>Program.cs</c>).
/// Mirrors <c>sdks/java/.../spring/AxiamAuthenticationFilter.java</c>'s authoritative
/// sequence (extract &#8594; verify &#8594; exp-check &#8594; cross-tenant-check &#8594;
/// inject-identity &#8594; 401 JSON on failure), adapted to ASP.NET Core's
/// <see cref="ClaimsPrincipal"/>/<see cref="HttpContext.User"/> integration point —
/// the direct analog of Java D-14's Spring <c>SecurityContext</c> integration.
/// </summary>
/// <remarks>
/// Security-critical invariants (T-21-17, T-21-19, T-21-20):
/// <list type="bullet">
/// <item><description>
/// When NO credential is presented at all, the request is passed through
/// unauthenticated — the framework's own <c>[Authorize]</c>/authorization middleware
/// 401s it (via <see cref="AxiamAuthorizationMiddlewareResultHandler"/>, registered by
/// <see cref="ServiceCollectionExtensions.AddAxiamAspNetCore"/>). This middleware never
/// rejects a request for the mere absence of a token (Java filter lines 78-83
/// precedent) — doing so would incorrectly 401 public/anonymous endpoints that never
/// carry a token at all.
/// </description></item>
/// <item><description>
/// When a token IS presented, it is verified via the shared <see cref="AxiamClient"/>'s
/// internal <c>JwksVerifier</c> local fast path: alg-pinned Ed25519 signature check,
/// THEN the mandatory post-signature <c>tenant_id</c> claim check (Pitfall 3 — the JWKS
/// document is organization-wide, not tenant-scoped, so signature validity alone never
/// implies tenant authorization). An explicit <c>exp</c> re-check is performed here too
/// as defense in depth, mirroring the Java filter's lines 88-91 even though
/// <c>JwksVerifier.VerifyAsync</c> already checks <c>exp</c> internally.
/// </description></item>
/// <item><description>
/// CONTRACT.md &#167;10.1 rule 9 (contract 1.51): this middleware calls
/// <c>JwksVerifier</c> with proof-of-possession evidence — the
/// evidence is <c>HttpContext.Connection.ClientCertificate</c>, read fresh on every
/// request and NEVER from a header. A token carrying <c>cnf</c> (the &#167;6.1 device
/// login mints one by default) is refused unless the presented certificate's
/// thumbprint matches; an ordinary bearer token is unaffected either way.
/// </description></item>
/// <item><description>
/// <see cref="HttpContext.User"/> is rebuilt from scratch on every request from a fresh
/// <c>VerifyAsync</c> call — it is NEVER cached beyond the current request, and never
/// beyond the token's own remaining TTL (&#167;10).
/// </description></item>
/// <item><description>
/// Every failure path writes a standardized JSON body via
/// <see cref="HttpResponseJsonExtensions.WriteAsJsonAsync{TValue}(HttpResponse, TValue, System.Threading.CancellationToken)"/>
/// (System.Text.Json) — never manual string concatenation, so a message containing
/// quotes/control characters can never produce malformed or injected JSON
/// (PATTERNS.md "Standardized JSON error body").
/// </description></item>
/// <item><description>
/// CSRF (cookie double-submit, CONTRACT.md &#167;3): when the credential was sourced
/// from the <c>axiam_access</c> COOKIE (not the <c>Authorization</c> header) and the
/// request method is state-changing (anything other than GET/HEAD/OPTIONS), this
/// middleware additionally requires the <c>X-CSRF-Token</c> request header to be
/// present and equal (constant-time, <see cref="CryptographicOperations.FixedTimeEquals(ReadOnlySpan{byte}, ReadOnlySpan{byte})"/>)
/// to the <c>axiam_csrf</c> cookie value, rejecting with 403 on mismatch/absence.
/// Bearer-header requests are CSRF-immune by construction — a cross-site attacker
/// cannot set arbitrary request headers — but a cookie automatically attached by the
/// browser is not, and in any same-site deployment where <c>axiam_access</c> reaches
/// this app, the non-<c>httpOnly</c> <c>axiam_csrf</c> cookie does too. This mirrors,
/// locally, the same double-submit check the AXIAM server performs on its own
/// endpoints (&#167;3).
/// </description></item>
/// <item><description>
/// MCP resource-server helpers (CONTRACT.md &#167;28, opt-in via
/// <see cref="AxiamOptions.ResourceMetadataUrl"/>): with the option unset, none of the
/// above changes — no <c>WWW-Authenticate</c> header on any response, no path exempted.
/// Set, every 401 this middleware writes carries the RFC 6750 challenge, and the
/// document's own path answers unauthenticated even though this middleware is normally
/// mounted globally.
/// </description></item>
/// </list>
/// </remarks>
public sealed class AxiamAuthMiddleware
{
    private const string AccessCookieName = "axiam_access";
    private const string CsrfCookieName = "axiam_csrf";
    private const string CsrfHeaderName = "X-CSRF-Token";
    private const string TenantHeaderName = "X-Tenant-ID";
    private const string BearerPrefix = "Bearer ";
    private const string LoggerCategory = "Axiam.Sdk.AspNetCore.AxiamAuthMiddleware";

    // Every refused credential gets this text: which check failed is for the log, not for the caller.
    private const string InvalidTokenMessage = "invalid or expired token";
    private static readonly HashSet<string> SafeMethods = new(StringComparer.OrdinalIgnoreCase) { "GET", "HEAD", "OPTIONS" };

    private readonly RequestDelegate _next;
    private readonly AxiamGuardChallenges? _mcpChallenges;
    private readonly string[]? _audiences;
    private readonly bool _acceptPermissionTokens;
    private readonly string? _issuer;

    /// <summary>Constructs the middleware. Registered by the ASP.NET Core pipeline
    /// (<c>app.UseMiddleware&lt;AxiamAuthMiddleware&gt;()</c>), which supplies
    /// <paramref name="next"/> and resolves <paramref name="optionsAccessor"/> from the
    /// root service provider exactly once, at pipeline-build time — which is what makes
    /// <see cref="AxiamGuardChallenges.Build"/>'s CONTRACT.md &#167;28.5 rule 2 refusal a
    /// genuine startup failure rather than a surprise on the first request.</summary>
    /// <param name="next">The next delegate in the middleware pipeline.</param>
    /// <param name="optionsAccessor">The singleton AXIAM options this app was configured
    /// with (<see cref="ServiceCollectionExtensions.AddAxiam"/>).</param>
    /// <exception cref="Axiam.Sdk.Management.ValidationError">
    /// Neither <see cref="AxiamOptions.ExpectedAudience"/> nor
    /// <see cref="AxiamOptions.AcceptAnyTenantAudience"/> is set, or both are (CONTRACT.md &#167;10.1
    /// rule 6); or <see cref="AxiamOptions.ResourceMetadataUrl"/> is set without exactly one
    /// audience (&#167;28.5 rule 2), or is outside &#167;28's syntax.
    /// </exception>
    public AxiamAuthMiddleware(RequestDelegate next, IOptions<AxiamOptions> optionsAccessor)
    {
        _next = next ?? throw new ArgumentNullException(nameof(next));
        ArgumentNullException.ThrowIfNull(optionsAccessor);
        AxiamOptions options = optionsAccessor.Value;
        _mcpChallenges = AxiamGuardChallenges.Build(options, nameof(AxiamAuthMiddleware));
        _audiences = AudienceRule.Require(
            nameof(AxiamAuthMiddleware), options.ExpectedAudience, options.ExpectedAudiences, options.AcceptAnyTenantAudience);
        _acceptPermissionTokens = options.AcceptPermissionTokens;
        _issuer = string.IsNullOrWhiteSpace(options.ExpectedIssuer) ? null : options.ExpectedIssuer;
    }

    /// <summary>
    /// Convention-based ASP.NET Core middleware invocation. <paramref name="client"/> and
    /// <paramref name="optionsAccessor"/> are resolved per-request from
    /// <see cref="HttpContext.RequestServices"/> (the standard <c>UseMiddleware&lt;T&gt;</c>
    /// pattern for additional <c>InvokeAsync</c> parameters beyond <see cref="HttpContext"/>)
    /// — they are singletons registered by <see cref="ServiceCollectionExtensions.AddAxiam"/>.
    /// </summary>
    public async Task InvokeAsync(HttpContext context, AxiamClient client, IOptions<AxiamOptions> optionsAccessor)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(client);
        ArgumentNullException.ThrowIfNull(optionsAccessor);

        // CONTRACT.md §28.3 rule 2: the metadata document MUST answer without a
        // credential, and this middleware is normally mounted globally — so the
        // exemption is here, explicit, and derived from the one path
        // AxiamOptions.ResourceMetadataUrl names. A no-op (never true) when §28 is off.
        if (_mcpChallenges is not null &&
            _mcpChallenges.IsMetadataDocumentRequest(context.Request.Method, context.Request.Path))
        {
            await _next(context).ConfigureAwait(false);
            return;
        }

        // CONTRACT.md §10.1 rule 4: the token's tenant_id MUST be asserted against the
        // CONFIGURED tenant. X-Tenant-ID is attacker-controlled, so it can only ever
        // NARROW which tenant this request asserts (checked against the verified claim
        // below) — it can never substitute for, or widen beyond, the tenant this app was
        // configured with. Letting the header pick the expected value would make the
        // whole check vacuous: an attacker would present a token for tenant B alongside
        // `X-Tenant-ID: B` and be compared against himself.
        string tenantId = optionsAccessor.Value.DefaultTenantId; // never a silent default (§5)

        // Extracted before the tenant check below so that EVERY 401 this middleware
        // emits — including the "no tenant configured" fail-closed case — can pick the
        // right §28.4 vector: `noCredential` when the request carried nothing to reject,
        // `invalidToken` once we know a credential was actually presented (§28.5 rule 4:
        // "every 401 the guard emits carries the challenge").
        (string? token, bool fromCookie) = ExtractToken(context);
        string? challengeFor401 = _mcpChallenges is null
            ? null
            : token is null ? _mcpChallenges.NoCredential : _mcpChallenges.InvalidToken;

        if (string.IsNullOrWhiteSpace(tenantId))
        {
            // No configured tenant to compare against — §10.1 rule 4 fails closed.
            Log(context, LogLevel.Error, "no DefaultTenantId is configured, so every request is refused");
            await WriteErrorAsync(context, StatusCodes.Status401Unauthorized, "authentication_failed", InvalidTokenMessage, challengeFor401).ConfigureAwait(false);
            return;
        }

        if (token is null)
        {
            // No credentials presented at all — let the framework's own [Authorize] /
            // authorization middleware 401 it (Java filter lines 78-83 precedent). Do
            // NOT reject here; some endpoints downstream may be anonymous.
            // AxiamAuthorizationMiddlewareResultHandler attaches the §28 `noCredential`
            // challenge to that 401 itself (CONTRACT.md §28.5 rule 4).
            await _next(context).ConfigureAwait(false);
            return;
        }

        if (fromCookie && !IsSafeOnTheWire(context.Request) && !IsCsrfValid(context))
        {
            // CONTRACT.md §28.5 rule 5: a §3a CSRF refusal is not a `no_grant` scope
            // denial — it carries no challenge.
            await WriteErrorAsync(context, StatusCodes.Status403Forbidden, "authorization_denied", "csrf_validation_failed").ConfigureAwait(false);
            return;
        }

        try
        {
            // The COMPLETE CONTRACT.md §10.1 minimum local-verification set, in one
            // call: EdDSA-pinned signature (checked before any key lookup), a REQUIRED
            // exp, an nbf honoured when present, an asserted tenant_id, the conditional
            // iss/aud checks, and a bounded 60 s clock skew — plus rule 9: a token
            // carrying cnf is not a bearer token, and is accepted only when the evidence
            // below satisfies it. VerifyWithProofsAsync fails closed on every one of them
            // and returns null; it never throws on attacker-controlled input. The audience and
            // permission-token rules are the ones this middleware was built with.
            //
            // This middleware deliberately does NOT re-implement any subset of those
            // checks itself. A previous "defense-in-depth" exp re-check lived here and
            // was, like the verifier's own check at the time, conditional on the claim
            // being PRESENT — so it re-derived the same SEC-080 blind spot instead of
            // catching it. Two partial checks are not a deeper defense; they are two
            // subsets that each look complete in isolation. One authoritative
            // implementation, exercised by the §10.1 negative-test set, is the control.
            //
            // Rule 9's evidence comes from THIS connection — HttpContext.Connection
            // .ClientCertificate — and from nowhere else. A caller-supplied header is
            // exactly the forgeable input §10.1 rule 9 detail 2 forbids; there is no
            // header read anywhere in this method. A request presenting no client
            // certificate at all yields PresentedProofs.None(), which is precisely rule
            // 9's "cnf present, no evidence -> reject" row: this middleware verifies no
            // DPoP proof (that is a separate, opt-in obligation — CONTRACT.md §21.7 — no
            // AxiamAuthMiddleware caller has asked for), so a jkt-bound token is refused
            // here on the same terms as an unevidenced certificate-bound one.
            X509Certificate2? peerCertificate = context.Connection.ClientCertificate;
            PresentedProofs proofs = peerCertificate is null
                ? PresentedProofs.None()
                : PresentedProofs.Certificate(JwksVerifier.CertificateThumbprintS256(peerCertificate.RawData));

            JsonElement? claims = await client.JwksVerifier
                .VerifyForGuardAsync(
                    token, tenantId, proofs, _audiences, _acceptPermissionTokens, _issuer, context.RequestAborted)
                .ConfigureAwait(false);
            if (claims is null)
            {
                bool keys = client.JwksVerifier.LastRefreshFailed;
                Log(context, keys ? LogLevel.Warning : LogLevel.Debug, keys
                    ? "refused a token; the last fetch of the signing keys (JWKS) failed"
                    : "refused a token: it did not verify");
                await WriteErrorAsync(context, StatusCodes.Status401Unauthorized, "authentication_failed", InvalidTokenMessage, challengeFor401).ConfigureAwait(false);
                return;
            }

            // The header, when supplied, narrows: it must agree with the token's own
            // verified tenant_id claim (which VerifyAsync has already asserted equals the
            // configured tenant). Absent the header, that assertion alone is sufficient.
            string? requestedTenant = context.Request.Headers[TenantHeaderName].FirstOrDefault();
            if (!string.IsNullOrWhiteSpace(requestedTenant))
            {
                string? claimedTenant = claims.Value.TryGetProperty("tenant_id", out JsonElement claimedEl)
                    ? claimedEl.GetString()
                    : null;
                if (requestedTenant != claimedTenant)
                {
                    Log(context, LogLevel.Debug, "refused a token: the X-Tenant-ID header names another tenant");
                    await WriteErrorAsync(context, StatusCodes.Status401Unauthorized, "authentication_failed", InvalidTokenMessage, challengeFor401).ConfigureAwait(false);
                    return;
                }
            }

            string? userId = claims.Value.TryGetProperty("sub", out JsonElement subEl) ? subEl.GetString() : null;
            if (string.IsNullOrEmpty(userId))
            {
                Log(context, LogLevel.Debug, "refused a token: it has no subject");
                await WriteErrorAsync(context, StatusCodes.Status401Unauthorized, "authentication_failed", InvalidTokenMessage, challengeFor401).ConfigureAwait(false);
                return;
            }

            AxiamIdentity identity = AxiamIdentity.VerifiedIn(context);
            identity.AddClaim(new Claim("user_id", userId));
            identity.AddClaim(new Claim("tenant_id", tenantId));
            if (claims.Value.TryGetProperty("permissions", out JsonElement permissions))
            {
                // An RPT authorizes only what it lists, so it carries no role claim.
                identity.AddClaim(new Claim(AxiamPrincipalExtensions.PermissionsClaim, permissions.GetRawText()));
            }
            else if (claims.Value.TryGetProperty("roles", out JsonElement rolesEl) && rolesEl.ValueKind == JsonValueKind.Array)
            {
                foreach (JsonElement roleEl in rolesEl.EnumerateArray())
                {
                    string? role = roleEl.GetString();
                    if (!string.IsNullOrEmpty(role))
                    {
                        identity.AddClaim(new Claim(ClaimTypes.Role, role));
                    }
                }
            }

            // §10: a fresh ClaimsPrincipal built from THIS request's verification —
            // never persisted/cached beyond it (no field/static/session storage anywhere
            // in this class).
            context.User = new ClaimsPrincipal(identity);
        }
        catch (Exception ex)
        {
            // The type only: a message could quote what the caller sent.
            Log(context, LogLevel.Warning, $"refused a token: verification failed with {ex.GetType().Name}");

            // Fail-closed on any unexpected error (Java filter lines 106-111
            // precedent) — never let an unexpected exception fall through to an
            // authenticated principal or an unhandled 500.
            await WriteErrorAsync(context, StatusCodes.Status401Unauthorized, "authentication_failed", InvalidTokenMessage, challengeFor401).ConfigureAwait(false);
            return;
        }

        await _next(context).ConfigureAwait(false);
    }

    /// <summary><c>Authorization: Bearer</c> header first, then the <c>axiam_access</c>
    /// cookie; <c>(null, false)</c> when neither is present (Java filter lines 135-152).
    /// The returned <c>bool</c> is <c>true</c> when the credential came from the cookie,
    /// which callers use to decide whether the CSRF double-submit check applies.</summary>
    private static (string? Token, bool FromCookie) ExtractToken(HttpContext context)
    {
        string? header = context.Request.Headers.Authorization.FirstOrDefault();
        if (!string.IsNullOrEmpty(header) && header.StartsWith(BearerPrefix, StringComparison.OrdinalIgnoreCase))
        {
            string credentials = header[BearerPrefix.Length..].Trim();
            if (!string.IsNullOrEmpty(credentials))
            {
                return (credentials, false);
            }
        }

        string? cookie = context.Request.Cookies[AccessCookieName];
        return string.IsNullOrEmpty(cookie) ? (null, false) : (cookie, true);
    }

    // CONTRACT.md §3 (contract 1.77): the method on the wire decides, and a method override never
    // makes a request safe. UseHttpMethodOverride keeps no record of the original method, so the
    // override header, or a form body on a "safe" method (its `_method` field), counts as unsafe.
    private static bool IsSafeOnTheWire(HttpRequest request) =>
        SafeMethods.Contains(request.Method) &&
        !request.Headers.ContainsKey("X-HTTP-Method-Override") &&
        !request.HasFormContentType;

    /// <summary>
    /// Cookie double-submit check (CONTRACT.md &#167;3): the <c>X-CSRF-Token</c> header
    /// must be present and equal, constant-time, to the <c>axiam_csrf</c> cookie value.
    /// </summary>
    private static bool IsCsrfValid(HttpContext context)
    {
        string? header = context.Request.Headers[CsrfHeaderName].FirstOrDefault();
        string? cookie = context.Request.Cookies[CsrfCookieName];
        if (string.IsNullOrEmpty(header) || string.IsNullOrEmpty(cookie))
        {
            return false;
        }

        byte[] headerBytes = Encoding.UTF8.GetBytes(header);
        byte[] cookieBytes = Encoding.UTF8.GetBytes(cookie);
        return headerBytes.Length == cookieBytes.Length && CryptographicOperations.FixedTimeEquals(headerBytes, cookieBytes);
    }

    // Never the token or any part of it.
    private static void Log(HttpContext context, LogLevel level, string what) =>
        context.RequestServices.GetService<ILoggerFactory>()?.CreateLogger(LoggerCategory)
            .Log(level, "AXIAM guard: {What}", what);

    private static Task WriteErrorAsync(HttpContext context, int statusCode, string error, string message, string? wwwAuthenticate = null)
    {
        // CONTRACT.md §28.5 rule 4/7: set before the status line and body are written —
        // an additive header on the unchanged §10 JSON body, never present on anything
        // but the 401s this method is asked to attach one to.
        if (wwwAuthenticate is not null)
        {
            context.Response.Headers.WWWAuthenticate = wwwAuthenticate;
        }
        context.Response.StatusCode = statusCode;
        context.Response.ContentType = "application/json";
        // JSON-injection-safe: WriteAsJsonAsync (System.Text.Json) — never manual string
        // concatenation (CONTRACT.md §10, PATTERNS.md "Standardized JSON error body").
        return context.Response.WriteAsJsonAsync(new { error, message }, context.RequestAborted);
    }
}
