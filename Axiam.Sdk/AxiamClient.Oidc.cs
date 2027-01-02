using System.Runtime.CompilerServices;
using System.Net;
using System.Net.Http;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using Axiam.Sdk.Auth;
using Axiam.Sdk.Auth.Oidc;
using Axiam.Sdk.Core;

namespace Axiam.Sdk;

// CONTRACT.md §12 — OIDC / SSO Relying-Party Helpers.
//
// The nine canonical §12 operations, under the exact §12.2 C# names (PascalCase + `Async`
// suffix per §1/SDK-Q08, EXCEPT OidcBegin — the one deliberate exception: it performs no
// network I/O, so it carries no `Async` suffix), as members of the existing AxiamClient
// (§12 T1 reference judgment call 1 — no parallel client type):
//   OidcDiscoverAsync, OidcBegin, OidcExchangeAsync, OidcRefreshAsync,
//   LoginClientCredentialsAsync, IntrospectAsync, RevokeAsync, SsoStartAsync,
//   SsoCompleteAsync, and -- as of contract 1.38 -- SsoProvidersAsync,
//   SsoStartOauth2Async, SsoCompleteOauth2Async, SsoCompleteHandoffAsync.
//
// Built on the SDK's EXISTING machinery only (§12 forbids forking any of it):
//   - the same _httpClient / AxiamHttpMessageHandler transport every other REST call uses,
//     so §3 CSRF, §4 cookie jar, §5 X-Tenant-ID, and §6 TLS all apply unconditionally;
//   - JwksVerifier.VerifyOidcIdTokenSignatureAsync (Auth/JwksVerifier.cs), extended never
//     forked, for §12.4 rules 1-2;
//   - ErrorMapper (Core/ErrorMapper.cs) as the fallback for any non-OAuth2-shaped error;
//   - Sensitive<T> (Core/Sensitive.cs) for the five §12.5 secret fields.
public sealed partial class AxiamClient
{
    private const string OidcDiscoveryPath = "/.well-known/openid-configuration";
    private const string SsoStartPath = "/api/v1/auth/federation/oidc/start";
    private const string SsoCompletePath = "/api/v1/auth/federation/oidc/callback";

    // Contract 1.38's public "Sign in with X" surface.
    private const string SsoProvidersPath = "/api/v1/auth/federation/providers";
    private const string SsoOAuth2StartPath = "/api/v1/auth/federation/oauth2/start";
    private const string SsoOAuth2CompletePath = "/api/v1/auth/federation/oauth2/callback";
    private const string SsoHandoffPath = "/api/v1/auth/federation/handoff";

    /// <summary>CONTRACT.md &#167;12.3 rule 6 FLOOR for the discovery-document cache TTL.</summary>
    private static readonly TimeSpan MinOidcDiscoveryTtl = TimeSpan.FromMinutes(5);

    /// <summary>The eight query parameters <see cref="OidcBegin"/> owns (&#167;12.1 rule 5).
    /// Caller-supplied <c>ExtraParams</c> may add to the authorization request but must
    /// never override these.</summary>
    private static readonly HashSet<string> ReservedAuthorizeParams = new(StringComparer.Ordinal)
    {
        "response_type", "client_id", "redirect_uri", "scope", "state", "nonce",
        "code_challenge", "code_challenge_method",
    };

    private string? _oidcClientId;
    private Sensitive<string>? _oidcClientSecret;
    private TimeSpan _oidcDiscoveryTtl;
    private int _oidcClockSkewSeconds;

    // ---- Discovery cache: per-CLIENT-INSTANCE (never process-global/static), so it is
    // inherently keyed to this client's own single origin (§12.3 rule 6) — this client
    // only ever fetches discovery from its own configured base URL, so no explicit
    // per-origin map is needed the way a multi-origin SDK would require. SemaphoreSlim(1,1)
    // both serializes a concurrent burst into exactly one HTTP fetch AND doubles as the
    // cache guard — mirrors JwksVerifier's own _fetchLock idiom for consistency.
    private readonly SemaphoreSlim _discoveryLock = new(1, 1);
    private OidcConfiguration? _discoveryCache;
    private DateTimeOffset _discoveryExpiresAt = DateTimeOffset.MinValue;

    // ---- Per-jwks_uri verifier cache (§12.3 rule 6: JWKS is a single global key set, not
    // per-tenant — keyed on jwks_uri, never on tenant). A plain lock is sufficient: building
    // a JwksVerifier performs no I/O.
    private readonly object _oidcJwksLock = new();
    private readonly Dictionary<string, JwksVerifier> _oidcJwksVerifiers = new();

    // ---- oidc_refresh's OWN single-flight guard (CONTRACT.md §9's C# mechanism —
    // SemaphoreSlim(1,1) + Task<T> stored in a field — applied to this independent
    // operation). See RunOidcRefreshSingleFlightAsync's doc comment for why this is a
    // SEPARATE instance from the cookie-session RefreshGuard field above, not the literal
    // same guard.
    private readonly SemaphoreSlim _oidcRefreshGate = new(1, 1);
    // One slot per refresh token (CONTRACT.md §9), keyed by OidcRefreshFlightKey — a digest, never the raw
    // token. Guarded by its own monitor; a key's slot is removed once its flight vacates it.
    private readonly Dictionary<string, Task<OidcTokenSet>> _oidcRefreshInFlight = new();

    // Test seam (InternalsVisibleTo): awaited by a flight's owner after its outcome is published and
    // BEFORE it vacates its slot, so a test can hold CONTRACT.md §9 rule 6a's bookkeeping window open.
    internal Func<Task>? OidcRefreshBeforeVacateHook { get; set; }

    internal static readonly TimeSpan MaxOidcRefreshFlightTimeout = TimeSpan.FromMilliseconds(int.MaxValue);

    // Test seam: replaces the derived bound below.
    internal TimeSpan? OidcRefreshFlightTimeoutOverride { get; set; }

    /// <summary>
    /// The SDK's own bound on one oidc_refresh flight, which runs detached from every caller's token: the
    /// discovery fetch plus the token call, each at most <c>RequestTimeout</c> per attempt across the
    /// retry attempts and their backoff. Derived from this client's options, never below one
    /// <c>RequestTimeout</c>, so it cannot cut short a call the client's own timeout would have allowed.
    /// </summary>
    internal TimeSpan OidcRefreshFlightTimeout
    {
        get
        {
            if (OidcRefreshFlightTimeoutOverride is { } overridden)
            {
                return overridden;
            }
            if (_options.RequestTimeout == Timeout.InfiniteTimeSpan)
            {
                return Timeout.InfiniteTimeSpan; // an infinite RequestTimeout is not cut short
            }
            int attempts = _options.RetryEnabled ? RetryPolicy.EffectiveMaxAttempts(_options) : 1;
            TimeSpan perCall = (_options.RequestTimeout * attempts) + (RetryPolicy.EffectiveMaxDelay(_options) * (attempts - 1));
            TimeSpan bound = perCall * 2; // discovery fetch + token call
            if (bound < _options.RequestTimeout)
            {
                bound = _options.RequestTimeout;
            }
            // CancellationTokenSource's limit is int.MaxValue milliseconds (about 24.8 days).
            return bound > MaxOidcRefreshFlightTimeout ? MaxOidcRefreshFlightTimeout : bound;
        }
    }

    private void InitializeOidcState()
    {
        _oidcClientId = _options.OidcClientId;
        _oidcClientSecret = string.IsNullOrWhiteSpace(_options.OidcClientSecret)
            ? null
            : Sensitive.Of(_options.OidcClientSecret);
        _oidcDiscoveryTtl = _options.OidcDiscoveryTtl < MinOidcDiscoveryTtl ? MinOidcDiscoveryTtl : _options.OidcDiscoveryTtl;
        _oidcClockSkewSeconds = _options.OidcClockSkewSeconds is <= 0 or > 60 ? 60 : _options.OidcClockSkewSeconds;
    }

    private void DisposeOidcState()
    {
        _discoveryLock.Dispose();
        _oidcRefreshGate.Dispose();
    }

    // ------------------------------------------------------------------
    // 1. OidcDiscoverAsync
    // ------------------------------------------------------------------

    /// <summary>
    /// <c>GET /.well-known/openid-configuration</c> (CONTRACT.md &#167;12.1) — fetches and
    /// caches the OIDC discovery document, with a &#8805;5-minute TTL and single-flight
    /// de-duplication of concurrent calls (&#167;12.3 rule 6).
    /// </summary>
    /// <remarks>
    /// The document's own <see cref="OidcConfiguration.Issuer"/> is authoritative for
    /// ID-token validation and may legitimately differ from this client's base URL behind
    /// a proxy, so a mismatch is never treated as an error.
    /// </remarks>
    public async Task<OidcConfiguration> OidcDiscoverAsync(CancellationToken cancellationToken = default)
    {
        EnsureNotDisposed();
        await _discoveryLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_discoveryCache is { } cached && DateTimeOffset.UtcNow < _discoveryExpiresAt)
            {
                return cached;
            }

            HttpResponseMessage response;
            try
            {
                response = await _httpClient.GetAsync(OidcDiscoveryPath, cancellationToken).ConfigureAwait(false);
            }
            catch (HttpRequestException ex)
            {
                throw NetworkError.FromException(ex, "GET /.well-known/openid-configuration failed");
            }
            catch (OperationCanceledException ex) when (ex.CancellationToken != cancellationToken)
            {
                throw NetworkError.FromException(ex, "GET /.well-known/openid-configuration timed out");
            }

            using (response)
            {
                if (response.StatusCode != HttpStatusCode.OK)
                {
                    throw ErrorMapper.FromHttpResponse(response, "oidc discovery failed");
                }

                OidcConfiguration document = await ReadOidcJsonAsync<OidcConfiguration>(response, cancellationToken).ConfigureAwait(false);
                RequireConfiguredIssuer(document);
                _discoveryCache = document;
                _discoveryExpiresAt = DateTimeOffset.UtcNow + _oidcDiscoveryTtl;
                return document;
            }
        }
        finally
        {
            _discoveryLock.Release();
        }
    }

    // ------------------------------------------------------------------
    // 2. OidcBegin — NO Async suffix: pure local computation, no network I/O
    // (CONTRACT.md §12.2 "C# Async suffix" — the single deliberate exception).
    // ------------------------------------------------------------------

    /// <summary>
    /// Builds an authorization request (CONTRACT.md &#167;12.1) — PURE LOCAL COMPUTATION,
    /// no network I/O.
    /// </summary>
    /// <remarks>
    /// Generates a 32-byte CSPRNG <c>state</c> and <c>nonce</c> (base64url, unpadded) and a
    /// fresh PKCE verifier/challenge pair using S256 ONLY — <c>"plain"</c> is not
    /// implemented anywhere in this SDK. <see cref="AuthorizationRequest.Url"/> is built
    /// from <paramref name="configuration"/>'s <see cref="OidcConfiguration.AuthorizationEndpoint"/>
    /// with exactly the eight parameters &#167;12.1 rule 5 mandates, plus any
    /// <see cref="OidcBeginParams.ExtraParams"/> the caller adds. Nothing is stored: persist
    /// the returned <c>State</c>, <c>Nonce</c> and <c>CodeVerifier</c> yourself (&#167;12.3
    /// rule 1).
    /// </remarks>
    /// <exception cref="ArgumentException">
    /// <paramref name="params"/>.<see cref="OidcBeginParams.ExtraParams"/> attempts to
    /// override one of the eight SDK-owned authorization parameters — a PROGRAMMING ERROR
    /// caught at call time, deliberately NOT the AuthError/AuthzError/NetworkError taxonomy
    /// (&#167;12 port addendum item 9).
    /// </exception>
    /// <exception cref="InvalidOperationException">
    /// <see cref="Options.AxiamClientOptions.OidcClientId"/> was not configured.
    /// </exception>
    public AuthorizationRequest OidcBegin(OidcConfiguration configuration, OidcBeginParams @params)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentNullException.ThrowIfNull(@params);
        ArgumentException.ThrowIfNullOrWhiteSpace(@params.RedirectUri);
        RequireConfiguredIssuer(configuration);
        UrlPolicy.Require(configuration.AuthorizationEndpoint, "authorization_endpoint");

        string clientId = RequireOidcClientId();
        ValidateIdpHint(@params.IdpHint);
        string state = OidcPkce.RandomUrlSafeToken();
        string nonce = OidcPkce.RandomUrlSafeToken();
        Sensitive<string> codeVerifier = OidcPkce.GenerateCodeVerifier();
        string codeChallenge = OidcPkce.ComputeCodeChallenge(codeVerifier.Reveal());
        string scope = NormalizeScope(@params.Scope);

        var query = new List<string>();
        if (@params.ExtraParams is not null)
        {
            foreach (KeyValuePair<string, string> extra in @params.ExtraParams)
            {
                if (ReservedAuthorizeParams.Contains(extra.Key))
                {
                    throw new ArgumentException(
                        $"OidcBegin: ExtraParams may not override the SDK-owned authorization parameter '{extra.Key}' (CONTRACT.md §12.1 rule 5).",
                        nameof(@params));
                }
                if (@params.IdpHint is not null && extra.Key == IdpHintParameter)
                {
                    // §12.1 idp_hint rule 3: the option is the single source; a duplicate would be
                    // refused by the server before any hint is read.
                    continue;
                }
                query.Add(EncodeQueryParam(extra.Key, extra.Value));
            }
        }

        query.Add(EncodeQueryParam("response_type", "code"));
        query.Add(EncodeQueryParam("client_id", clientId));
        query.Add(EncodeQueryParam("redirect_uri", @params.RedirectUri));
        query.Add(EncodeQueryParam("scope", scope));
        query.Add(EncodeQueryParam("state", state));
        query.Add(EncodeQueryParam("nonce", nonce));
        query.Add(EncodeQueryParam("code_challenge", codeChallenge));
        query.Add(EncodeQueryParam("code_challenge_method", OidcPkce.CodeChallengeMethodS256));
        if (@params.IdpHint is not null)
        {
            query.Add(EncodeQueryParam(IdpHintParameter, @params.IdpHint));
        }

        char separator = configuration.AuthorizationEndpoint.Contains('?') ? '&' : '?';
        string url = $"{configuration.AuthorizationEndpoint}{separator}{string.Join("&", query)}";

        return new AuthorizationRequest(url, state, nonce, codeVerifier);
    }

    /// <summary>The ninth authorization parameter of &#167;12.1 rule 5 (contract 1.65). The only spelling:
    /// there is no <c>kc_idp_hint</c> alias.</summary>
    private const string IdpHintParameter = "axiam_idp_hint";

    /// <summary>The bound on an <c>idp_hint</c> value, in UTF-8 bytes (&#167;12.1 <c>idp_hint</c> rule 2).</summary>
    private const int IdpHintMaxBytes = 256;

    /// <summary>
    /// Emptiness and length, and nothing else (&#167;12.1 <c>idp_hint</c> rule 2): a programming error
    /// with no URL built and no request sent. <c>null</c> is "unset".
    /// </summary>
    private static void ValidateIdpHint(string? idpHint)
    {
        if (idpHint is null)
        {
            return;
        }
        if (idpHint.Length == 0)
        {
            throw new ArgumentException("IdpHint must not be empty; leave it null to send no hint (CONTRACT.md §12.1).", nameof(idpHint));
        }
        if (Encoding.UTF8.GetByteCount(idpHint) > IdpHintMaxBytes)
        {
            throw new ArgumentException($"IdpHint must not exceed {IdpHintMaxBytes} bytes of UTF-8 (CONTRACT.md §12.1).", nameof(idpHint));
        }
    }

    /// <summary>Percent-encodes a query key/value pair per RFC 3986, with spaces as
    /// <c>%20</c> (<see cref="Uri.EscapeDataString(string)"/>'s behavior) rather than <c>+</c>
    /// (&#167;12.1 rule 5, &#167;12 port addendum item 10).</summary>
    private static string EncodeQueryParam(string key, string value) =>
        $"{Uri.EscapeDataString(key)}={Uri.EscapeDataString(value)}";

    /// <summary>Returns a space-separated scope string that always contains
    /// <c>"openid"</c> first (&#167;12.1 rule 4), with duplicates collapsed.</summary>
    private static string NormalizeScope(string? scope)
    {
        var ordered = new List<string> { "openid" };
        var seen = new HashSet<string>(StringComparer.Ordinal) { "openid" };
        if (!string.IsNullOrWhiteSpace(scope))
        {
            foreach (string part in scope.Split(' ', StringSplitOptions.RemoveEmptyEntries))
            {
                if (seen.Add(part))
                {
                    ordered.Add(part);
                }
            }
        }
        return string.Join(' ', ordered);
    }

    // ------------------------------------------------------------------
    // 3. OidcExchangeAsync
    // ------------------------------------------------------------------

    /// <summary>
    /// <c>POST /oauth2/token</c> with <c>grant_type=authorization_code</c> (CONTRACT.md
    /// &#167;12.1) — exchanges an authorization code for a token set, validating the
    /// returned ID token in full before returning.
    /// </summary>
    /// <remarks>
    /// <paramref name="params"/>.<see cref="OidcExchangeParams.Nonce"/> is mandatory: this
    /// grant always requests the <c>"openid"</c> scope, so &#167;12.4 rule 6 always applies.
    /// If ANY &#167;12.4 rule fails, or the response carries no ID token
    /// (<see cref="IdTokenFailureReasons.IdTokenMissing"/>), the whole token set is discarded and
    /// <see cref="AuthError"/> is raised with the matching <see cref="AuthError.Reason"/>
    /// code — the access and refresh tokens from the same response are never returned
    /// (&#167;12.4 rule 7).
    /// </remarks>
    public async Task<OidcTokenSet> OidcExchangeAsync(OidcExchangeParams @params, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(@params);

        // §12.4 rule 6: the nonce is mandatory here, and an EMPTY expectation would be satisfied
        // by an ID token carrying `"nonce": ""`. Refuse it before the code is spent.
        if (string.IsNullOrEmpty(@params.Nonce))
        {
            throw new AuthError(
                $"id_token validation failed ({IdTokenFailureReasons.NonceMismatch}): the expected nonce is empty",
                IdTokenFailureReasons.NonceMismatch);
        }

        OidcConfiguration configuration = await ResolveOidcConfigurationAsync(@params.Configuration, cancellationToken).ConfigureAwait(false);
        Guid tenantId = ResolveOidcTenantId(@params.TenantId);
        string clientId = RequireOidcClientId();

        var form = new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = @params.Code,
            ["code_verifier"] = @params.CodeVerifier.Reveal(),
            ["redirect_uri"] = @params.RedirectUri,
            ["client_id"] = clientId,
        };
        AppendOidcClientSecretIfConfigured(form);

        TokenResponseWire wire = await PostTokenAsync(configuration, form, tenantId, cancellationToken).ConfigureAwait(false);
        if (string.IsNullOrEmpty(wire.IdToken))
        {
            // Without one, no signature, audience or nonce is ever checked.
            throw new AuthError(
                $"id_token validation failed ({IdTokenFailureReasons.IdTokenMissing}): the token response carries no id_token",
                IdTokenFailureReasons.IdTokenMissing);
        }

        var expectations = new IdTokenExpectations(configuration.Issuer, clientId, HasNonce: true, @params.Nonce, _oidcClockSkewSeconds);
        return await ToTokenSetAsync(wire, configuration, expectations, cancellationToken).ConfigureAwait(false);
    }

    // ------------------------------------------------------------------
    // 4. OidcRefreshAsync
    // ------------------------------------------------------------------

    /// <summary>
    /// <c>POST /oauth2/token</c> with <c>grant_type=refresh_token</c> (CONTRACT.md
    /// &#167;12.1) under a single-flight refresh guard (&#167;9): concurrent callers
    /// collapse into ONE HTTP request and all receive the same <see cref="OidcTokenSet"/>
    /// (or the same failure), with no retry loop on failure (&#167;9.3).
    /// </summary>
    /// <remarks>
    /// This is a DISTINCT operation from the &#167;1 <c>RefreshAsync</c>, which drives the
    /// cookie/opaque-token session path at <c>POST /api/v1/auth/refresh</c> (&#167;5.1). The
    /// two MUST NOT be merged, aliased, or made to fall back to one another
    /// (CONTRACT.md &#167;12.1 "<c>oidc_refresh</c> vs <c>refresh</c>"). An <c>id_token</c>
    /// in the response is validated against &#167;12.4 rules 1-5 and 7; rule 6 (nonce) is
    /// skipped, since OIDC Core &#167;12.2 does not require a nonce in a refresh-issued ID
    /// token.
    /// </remarks>
    public Task<OidcTokenSet> OidcRefreshAsync(OidcRefreshParams @params, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(@params);
        return RunOidcRefreshSingleFlightAsync(@params, cancellationToken);
    }

    /// <summary>
    /// The single-flight key of one <c>oidc_refresh</c> call (CONTRACT.md &#167;9): the lowercase hex SHA-256 of
    /// the RESOLVED tenant the call is scoped to (resolved once, and the same value goes on the wire) and the refresh token. The raw token is never a map key, never logged
    /// and never in an error; callers presenting the same token (and tenant) share a flight, a different token
    /// never does.
    /// </summary>
    internal static string OidcRefreshFlightKey(Guid tenantId, OidcRefreshParams @params)
    {
        // Guid "D" is the lower-case hyphenated form whatever the spelling it was parsed from.
        byte[] material = Encoding.UTF8.GetBytes(tenantId.ToString("D") + "\n" + @params.RefreshToken.Reveal());
        try
        {
            return Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(material));
        }
        finally
        {
            Array.Clear(material);
        }
    }

    /// <summary>The number of occupied <c>oidc_refresh</c> single-flight slots (test seam).</summary>
    internal int OidcRefreshSlotCount
    {
        get
        {
            lock (_oidcRefreshInFlight)
            {
                return _oidcRefreshInFlight.Count;
            }
        }
    }

    /// <summary>The keys of the occupied <c>oidc_refresh</c> single-flight slots (test seam).</summary>
    internal IReadOnlyCollection<string> OidcRefreshSlotKeys
    {
        get
        {
            lock (_oidcRefreshInFlight)
            {
                return _oidcRefreshInFlight.Keys.ToArray();
            }
        }
    }

    private async Task<OidcTokenSet> DoOidcRefreshAsync(OidcRefreshParams @params, Guid tenantId, CancellationToken cancellationToken)
    {
        OidcConfiguration configuration = await ResolveOidcConfigurationAsync(@params.Configuration, cancellationToken).ConfigureAwait(false);
        string clientId = RequireOidcClientId();

        var form = new Dictionary<string, string>
        {
            ["grant_type"] = "refresh_token",
            ["refresh_token"] = @params.RefreshToken.Reveal(),
            ["client_id"] = clientId,
        };
        AppendOidcClientSecretIfConfigured(form);
        if (!string.IsNullOrEmpty(@params.Scope))
        {
            form["scope"] = @params.Scope;
        }

        TokenResponseWire wire = await PostTokenAsync(configuration, form, tenantId, cancellationToken).ConfigureAwait(false);
        var expectations = new IdTokenExpectations(configuration.Issuer, clientId, HasNonce: false, Nonce: null, _oidcClockSkewSeconds);
        return await ToTokenSetAsync(wire, configuration, expectations, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// A &#167;9-mechanism single-flight guard DEDICATED to <c>oidc_refresh</c> (CONTRACT.md
    /// &#167;12.1: "<c>oidc_refresh</c> MUST run under the &#167;9 single-flight refresh
    /// guard").
    /// </summary>
    /// <remarks>
    /// Deliberately a SEPARATE <see cref="SemaphoreSlim"/>(1,1)+<see cref="Task{T}"/>
    /// instance (<see cref="_oidcRefreshGate"/>/<see cref="_oidcRefreshInFlight"/>) — built
    /// from the exact mechanism &#167;9 prescribes for C# — from the cookie-session
    /// <see cref="RefreshGuard"/> field this same class owns, rather than the literal same
    /// guard object: <see cref="RefreshGuard"/>'s freshness-reuse check compares a
    /// <see cref="TokenPair"/>'s <c>ExpiresAt</c> against the shared <c>axiam_access</c>
    /// cookie session, which has no meaning for an OAuth2 <c>refresh_token</c> grant
    /// operating on a wholly separate, cookie-independent token namespace — reusing that
    /// instance would corrupt its cookie-session comparison state with an unrelated token
    /// stream. This mirrors the Go sibling port's identical, documented deviation from the
    /// TypeScript reference (whose guard has no such comparison state to corrupt in the
    /// first place). The guard is keyed PER REFRESH TOKEN (<see cref="OidcRefreshFlightKey"/>):
    /// concurrent callers presenting the SAME token share one <see cref="Task{T}"/> (and thus the
    /// same outcome, success or failure) instead of each starting their own wire call, while a
    /// caller presenting a DIFFERENT token never joins and never receives another token's
    /// outcome. A key's slot is vacated by its own owner only (identity-checked), strictly after
    /// the outcome is published (&#167;9 rule 6a), so the NEXT call after a full vacate always
    /// starts a fresh attempt — no retry loop (&#167;9.3).
    /// </remarks>
    private async Task<OidcTokenSet> RunOidcRefreshSingleFlightAsync(OidcRefreshParams @params, CancellationToken cancellationToken)
    {
        // Resolve the tenant ONCE, before the guard: the same value keys the flight and goes on the wire, so a
        // login/logout between the two can never give the key one tenant and the request another. An
        // unresolvable tenant fails here: no slot, no discovery fetch, no token call.
        Guid tenantId = ResolveOidcTenantId(@params.TenantId);
        string key = OidcRefreshFlightKey(tenantId, @params);

        Task<OidcTokenSet> task;
        await _oidcRefreshGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            lock (_oidcRefreshInFlight)
            {
                // A slot that is present is joined even once its outcome is published: the outcome is published
                // strictly BEFORE the flight vacates the slot (§9 rule 6a).
                if (!_oidcRefreshInFlight.TryGetValue(key, out Task<OidcTokenSet>? pending))
                {
                    var outcome = new TaskCompletionSource<OidcTokenSet>(TaskCreationOptions.RunContinuationsAsynchronously);
                    pending = outcome.Task;
                    _oidcRefreshInFlight[key] = pending;
                    _ = DriveOidcRefreshFlightAsync(key, pending, outcome, @params, tenantId);
                }
                task = pending;
            }
        }
        finally
        {
            _oidcRefreshGate.Release();
        }

        // Every caller, the one that started the flight included, waits on its OWN token: a caller's
        // cancellation ends its own wait only, never the flight and never another caller's wait.
        return await task.WaitAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Runs one flight on a token detached from every caller and bounded by the SDK's own timeout, publishes the
    /// outcome, and only then vacates the key's slot (identity-checked, &#167;9 rules 6a/6c). Never throws.
    /// </summary>
    private async Task DriveOidcRefreshFlightAsync(
        string key,
        Task<OidcTokenSet> slot,
        TaskCompletionSource<OidcTokenSet> outcome,
        OidcRefreshParams @params,
        Guid tenantId)
    {
        await Task.Yield(); // the caller's lock/stack is never held across the flight's synchronous prefix
        try
        {
            // Everything that can throw sits inside this try, so the outcome is always completed.
            CancellationTokenSource? timeout = null;
            try
            {
                timeout = new CancellationTokenSource(OidcRefreshFlightTimeout);
                outcome.TrySetResult(await DoOidcRefreshAsync(@params, tenantId, timeout.Token).ConfigureAwait(false));
            }
            catch (OperationCanceledException ex) when (timeout is { IsCancellationRequested: true })
            {
                // The flight's own bound fired; no caller cancelled (callers cancel only their own wait).
                outcome.TrySetException(NetworkError.FromException(ex, "oidc_refresh timed out"));
            }
            catch (Exception ex)
            {
                outcome.TrySetException(ex);
            }
            finally
            {
                timeout?.Dispose();
            }
        }
        finally
        {
            try
            {
                if (OidcRefreshBeforeVacateHook is { } beforeVacate)
                {
                    await beforeVacate().ConfigureAwait(false);
                }
            }
            catch (Exception)
            {
                // a test seam must never keep the slot occupied
            }
            finally
            {
                lock (_oidcRefreshInFlight)
                {
                    if (_oidcRefreshInFlight.TryGetValue(key, out Task<OidcTokenSet>? current) && ReferenceEquals(current, slot))
                    {
                        _oidcRefreshInFlight.Remove(key);
                    }
                }
            }
        }
    }

    // ------------------------------------------------------------------
    // 5. LoginClientCredentialsAsync
    // ------------------------------------------------------------------

    /// <summary>
    /// <c>POST /oauth2/token</c> with <c>grant_type=client_credentials</c> (CONTRACT.md
    /// &#167;12.1) — service-account machine-to-machine login. Requests no <c>"openid"</c>
    /// scope, so the response carries no <c>id_token</c>.
    /// </summary>
    /// <exception cref="AuthError">
    /// The client was not constructed with <see cref="Options.AxiamClientOptions.OidcClientSecret"/>
    /// — this grant cannot be performed by a public client (&#167;12.1 note 4).
    /// </exception>
    /// <exception cref="NotSupportedException">
    /// <paramref name="params"/>.<see cref="LoginClientCredentialsParams.AdoptAsCredential"/>
    /// was <c>true</c> — NOT IMPLEMENTED by this port (&#167;12 port addendum item 13
    /// explicitly permits skipping the &#167;12.1 "adopt as credential" MAY; see the
    /// CHANGELOG).
    /// </exception>
    public async Task<OidcTokenSet> LoginClientCredentialsAsync(LoginClientCredentialsParams @params, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(@params);
        if (@params.AdoptAsCredential)
        {
            throw new NotSupportedException(
                "LoginClientCredentialsAsync's AdoptAsCredential is not implemented in this SDK port (CONTRACT.md §12.1 is a MAY; see CHANGELOG.md).");
        }

        OidcConfiguration configuration = await ResolveOidcConfigurationAsync(@params.Configuration, cancellationToken).ConfigureAwait(false);
        string clientId = RequireOidcClientId();
        string clientSecret = RequireOidcClientSecret(nameof(LoginClientCredentialsAsync));
        Guid tenantId = ResolveOidcTenantId(@params.TenantId);

        var form = new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials",
            ["client_id"] = clientId,
            ["client_secret"] = clientSecret,
        };
        if (!string.IsNullOrEmpty(@params.Scope))
        {
            form["scope"] = @params.Scope;
        }

        TokenResponseWire wire = await PostTokenAsync(configuration, form, tenantId, cancellationToken).ConfigureAwait(false);
        var expectations = new IdTokenExpectations(configuration.Issuer, clientId, HasNonce: false, Nonce: null, _oidcClockSkewSeconds);
        return await ToTokenSetAsync(wire, configuration, expectations, cancellationToken).ConfigureAwait(false);
    }

    // ------------------------------------------------------------------
    // 6. IntrospectAsync
    // ------------------------------------------------------------------

    /// <summary>
    /// <c>POST /oauth2/introspect</c> (RFC 7662, CONTRACT.md &#167;12.1) — asks the server
    /// whether a token is active and, if so, for its metadata.
    /// </summary>
    /// <remarks>
    /// Requires confidential-client credentials (&#167;12.1 note 4). A <c>401</c> here is a
    /// CLIENT-CREDENTIAL failure surfaced as <see cref="OAuthProtocolError"/>; it never
    /// enters the &#167;9 single-flight refresh guard, because refreshing the session
    /// cannot fix a bad <c>client_secret</c> (&#167;12.3 rule 3, enforced transport-wide by
    /// <c>AxiamHttpMessageHandler</c>'s exempt-path list).
    /// </remarks>
    public async Task<IntrospectionResult> IntrospectAsync(IntrospectParams @params, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(@params);
        OidcConfiguration configuration = await ResolveOidcConfigurationAsync(@params.Configuration, cancellationToken).ConfigureAwait(false);
        string clientSecret = RequireOidcClientSecret(nameof(IntrospectAsync));
        Guid tenantId = ResolveOidcTenantId(@params.TenantId);

        var form = new Dictionary<string, string>
        {
            ["token"] = @params.Token.Reveal(),
            ["client_id"] = RequireOidcClientId(),
            ["client_secret"] = clientSecret,
        };
        if (@params.TokenTypeHint is not null)
        {
            form["token_type_hint"] = @params.TokenTypeHint;
        }

        using HttpResponseMessage response = await PostOAuth2FormAsync(
            PreferredRequiredEndpoint(configuration, a => a.IntrospectionEndpoint, configuration.IntrospectionEndpoint),
            form, tenantId, cancellationToken).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            throw await MapOAuth2ErrorAsync(response, "introspect failed", cancellationToken).ConfigureAwait(false);
        }

        IntrospectionResponseWire wire = await ReadOidcJsonAsync<IntrospectionResponseWire>(response, cancellationToken).ConfigureAwait(false);
        return new IntrospectionResult(wire.Active, wire.Sub, wire.ClientId, wire.Scope, wire.TokenType, wire.Exp, wire.Iat)
        {
            Cnf = wire.Cnf is { } cnf ? new Axiam.Sdk.Grpc.TokenCnf(Member(cnf, "x5t#S256"), Member(cnf, "jkt")) : null,
            Aud = wire.Aud,
            Permissions = wire.Permissions?.Select(p => new RptPermission(p.ResourceId, p.ResourceScopes, p.Exp)).ToList(),
        };

        static string Member(Dictionary<string, JsonElement> cnf, string name) =>
            cnf.TryGetValue(name, out JsonElement value) && value.ValueKind == JsonValueKind.String
                ? value.GetString()!
                : string.Empty;
    }

    // ------------------------------------------------------------------
    // 7. RevokeAsync
    // ------------------------------------------------------------------

    /// <summary>
    /// <c>POST /oauth2/revoke</c> (RFC 7009, CONTRACT.md &#167;12.1) — revokes an access or
    /// refresh token.
    /// </summary>
    /// <remarks>
    /// Per RFC 7009 the server answers <c>200</c> for an unknown, expired, or
    /// already-revoked token alike, so revocation is IDEMPOTENT: any 2xx is success and no
    /// error is raised for a token the server has never seen. Only a <c>401</c> (client
    /// authentication failed) is an error, surfaced as <see cref="OAuthProtocolError"/>
    /// (&#167;12.1 note 5, &#167;12.3 rule 3); a 5xx is still a <see cref="NetworkError"/> —
    /// revoke returning void does not make a server error "success" (&#167;12 T1 reference
    /// judgment call 20).
    /// <para>
    /// A public client can call it: without a configured secret the request carries <c>client_id</c> alone
    /// (&#167;12.1 rule 4). It is how an application ends a CIBA or device grant whose refresh token it holds.
    /// </para>
    /// </remarks>
    public async Task RevokeAsync(RevokeParams @params, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(@params);
        OidcConfiguration configuration = await ResolveOidcConfigurationAsync(@params.Configuration, cancellationToken).ConfigureAwait(false);
        Guid tenantId = ResolveOidcTenantId(@params.TenantId);

        var form = new Dictionary<string, string>
        {
            ["token"] = @params.Token.Reveal(),
            ["client_id"] = RequireOidcClientId(),
        };
        AppendOidcClientSecretIfConfigured(form);
        if (@params.TokenTypeHint is not null)
        {
            form["token_type_hint"] = @params.TokenTypeHint;
        }

        using HttpResponseMessage response = await PostOAuth2FormAsync(
            PreferredRequiredEndpoint(configuration, a => a.RevocationEndpoint, configuration.RevocationEndpoint),
            form, tenantId, cancellationToken).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            throw await MapOAuth2ErrorAsync(response, "revoke failed", cancellationToken).ConfigureAwait(false);
        }
        // Any 2xx (including for a token the server has never seen) is success — nothing
        // further to do.
    }

    // ------------------------------------------------------------------
    // 8. SsoStartAsync
    // ------------------------------------------------------------------

    /// <summary>
    /// Resolves the tenant form (id or slug) for a federation call: the arguments first, then this
    /// client's own construction options (CONTRACT.md &#167;5.1). Both are null only when nothing resolves.
    /// </summary>
    private (string? Id, string? Slug) ResolveTenantForm(Guid? tenantId, string? tenantSlug)
    {
        string? idStr = tenantId?.ToString();
        string? slug = tenantSlug;
        if (idStr is null && slug is null)
        {
            if (Guid.TryParse(_tenant.TenantId, out Guid selfTenantGuid))
            {
                idStr = selfTenantGuid.ToString();
            }
            else
            {
                slug = _tenant.TenantId;
            }
        }
        return (idStr, slug);
    }

    /// <summary>
    /// Resolves the organization form (id or slug) for a federation call: the arguments first, then
    /// this client's own construction options (CONTRACT.md &#167;5.1). Both are null only when nothing resolves.
    /// </summary>
    private (string? Id, string? Slug) ResolveOrgForm(Guid? orgId, string? orgSlug)
    {
        string? idStr = orgId?.ToString();
        string? slug = orgSlug;
        if (idStr is null && slug is null)
        {
            if (_tenant.OrgId is Guid selfOrgId)
            {
                idStr = selfOrgId.ToString();
            }
            else if (_tenant.OrgSlug is string selfOrgSlug)
            {
                slug = selfOrgSlug;
            }
        }
        return (idStr, slug);
    }

    /// <summary>
    /// Builds the request body shared by <see cref="SsoStartAsync"/> and
    /// <see cref="SsoStartOauth2Async"/>, which are identical bar the path.
    /// </summary>
    /// <exception cref="AuthError">Tenant or organization context cannot be resolved — raised
    /// client-side with no wire call.</exception>
    private Dictionary<string, object?> BuildSsoStartBody(
        string operation, string federationConfigId, string redirectUri,
        Guid? tenantId, string? tenantSlugArg, Guid? orgId, string? orgSlugArg)
    {
        (string? tenantIdStr, string? tenantSlug) = ResolveTenantForm(tenantId, tenantSlugArg);
        if (tenantIdStr is null && tenantSlug is null)
        {
            throw new AuthError($"{operation} requires tenant context: pass TenantId or TenantSlug, or construct the client with one (CONTRACT.md §5.1).");
        }

        (string? orgIdStr, string? orgSlug) = ResolveOrgForm(orgId, orgSlugArg);
        if (orgIdStr is null && orgSlug is null)
        {
            throw new AuthError($"{operation} requires organization context: pass OrgId or OrgSlug, or construct the client with OrgId/OrgSlug (CONTRACT.md §5.1).");
        }

        var body = new Dictionary<string, object?>
        {
            ["federation_config_id"] = federationConfigId,
            ["redirect_uri"] = redirectUri,
        };
        if (tenantIdStr is not null)
        {
            body["tenant_id"] = tenantIdStr;
        }
        else
        {
            body["tenant_slug"] = tenantSlug;
        }
        if (orgIdStr is not null)
        {
            body["org_id"] = orgIdStr;
        }
        else
        {
            body["org_slug"] = orgSlug;
        }
        return body;
    }

    /// <summary>
    /// <c>POST /api/v1/auth/federation/oidc/start</c> (CONTRACT.md &#167;12.1) — step 1 of
    /// first-time SSO against an UPSTREAM IdP. No JWT required.
    /// </summary>
    /// <remarks>
    /// One tenant form (<see cref="SsoStartParams.TenantId"/> or
    /// <see cref="SsoStartParams.TenantSlug"/>) and one org form
    /// (<see cref="SsoStartParams.OrgId"/> or <see cref="SsoStartParams.OrgSlug"/>) must be
    /// resolvable, from the arguments or from this client's own construction options
    /// (&#167;5.1). Redirect the browser to the returned
    /// <see cref="SsoStartResult.AuthorizeUrl"/> and round-trip
    /// <see cref="SsoStartResult.State"/> back into <see cref="SsoCompleteAsync"/>
    /// unmodified — the server keeps the nonce to itself (&#167;12.1 note 7).
    /// </remarks>
    /// <exception cref="AuthError">Tenant or organization context cannot be resolved —
    /// raised client-side with no wire call.</exception>
    public async Task<SsoStartResult> SsoStartAsync(SsoStartParams @params, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(@params);

        Dictionary<string, object?> body = BuildSsoStartBody(
            "SsoStartAsync", @params.FederationConfigId, @params.RedirectUri,
            @params.TenantId, @params.TenantSlug, @params.OrgId, @params.OrgSlug);

        using HttpResponseMessage response = await PostJsonAsync(SsoStartPath, body, cancellationToken).ConfigureAwait(false);
        if (response.StatusCode != HttpStatusCode.OK)
        {
            // §12 port addendum item 12: the federation error body shape is undocumented —
            // fall through to the generic §2 status mapping, never attempt to parse an
            // OAuth2ErrorResponse here.
            throw ErrorMapper.FromHttpResponse(response, "sso_start failed");
        }

        OidcStartResponseWire wire = await ReadOidcJsonAsync<OidcStartResponseWire>(response, cancellationToken).ConfigureAwait(false);
        return new SsoStartResult(wire.AuthorizeUrl, wire.State, wire.ExpiresInSecs);
    }

    // ------------------------------------------------------------------
    // 9. SsoCompleteAsync
    // ------------------------------------------------------------------

    /// <summary>
    /// <c>POST /api/v1/auth/federation/oidc/callback</c> (CONTRACT.md &#167;12.1) — step 2
    /// of upstream SSO: consumes the single-use state, provisions or links the user, and
    /// establishes the session.
    /// </summary>
    /// <remarks>
    /// The session arrives as <c>Set-Cookie</c>, NOT in the response body (&#167;12.1
    /// note 6), so this call goes through the SAME &#167;4 cookie-jar path every other
    /// request already uses — the shared <c>CookieContainer</c> captures it automatically,
    /// no separate wiring needed. &#167;12.4 does not apply here — no ID token ever reaches
    /// the SDK on the federation path.
    /// </remarks>
    public async Task<SsoCompleteResult> SsoCompleteAsync(SsoCompleteParams @params, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(@params);
        EnsureNotDisposed();
        // CONTRACT.md §5.2 rule 1 "For C-12" item 5: this establishes a session,
        // possibly as a different principal than whatever this client last held — the
        // same reasoning LoginAsync/VerifyMfaAsync/etc. already apply to their own
        // OnCredentialChange() call, at the same point (before the request, so an
        // ATTEMPT already invalidates the previous state, not only a success). The
        // federation success response carries no LoginUserInfo, so unlike LoginAsync
        // this leaves the §5.2 gate at "unknown" rather than repopulating it — see
        // OnCredentialChange's remarks.
        using IDisposable change = await BeginSessionChangeAsync(cancellationToken).ConfigureAwait(false);

        var body = new Dictionary<string, object?> { ["state"] = @params.State, ["code"] = @params.Code };
        AddCallback(body, @params.CallbackConfigId, @params.Iss);
        using HttpResponseMessage response = await PostJsonAsync(SsoCompletePath, body, cancellationToken).ConfigureAwait(false);
        if (response.StatusCode != HttpStatusCode.OK)
        {
            throw ErrorMapper.FromFederationSignIn(response, "sso_complete failed");
        }

        SsoLoginSuccessResponseWire wire = await ReadOidcJsonAsync<SsoLoginSuccessResponseWire>(response, cancellationToken).ConfigureAwait(false);
        return new SsoCompleteResult(wire.UserId, wire.SessionId, wire.ExpiresIn, wire.RedirectUri);
    }

    // The two optional members of contract 1.77 (§12.1 rule 12e), as given.
    private static void AddCallback(IDictionary<string, object?> body, Guid? callbackConfigId, string? iss)
    {
        if (callbackConfigId is { } id)
        {
            body["callback_config_id"] = id.ToString();
        }

        if (iss is not null)
        {
            body["iss"] = iss;
        }
    }

    // ------------------------------------------------------------------
    // 10. SsoProvidersAsync  (contract 1.38)
    // ------------------------------------------------------------------

    /// <summary>
    /// <c>GET /api/v1/auth/federation/providers</c> (CONTRACT.md &#167;12.1) — which
    /// "Sign in with X" buttons to render for a workspace.
    /// </summary>
    /// <remarks>
    /// <para>The identifiers travel as <b>query</b> parameters; this is a <c>GET</c> and
    /// sends no body. The neighbouring start operations take the same four in a JSON body,
    /// and the two are one copy-paste apart.</para>
    /// <para><b>An empty list is a success.</b> An unknown organization, a known one with
    /// nothing configured, and a request naming no workspace at all all answer <c>200</c>
    /// with an empty <c>providers</c> array (&#167;12.1 note 9). Every one of them comes back
    /// as an ordinary result and nothing here synthesises a not-found: the endpoint is
    /// deliberately shaped so it cannot be used to enumerate organization or tenant slugs,
    /// and an SDK that reintroduced the distinction would reintroduce the oracle. A caller
    /// learns it named the workspace wrongly at the start operations, where every failure is
    /// a uniform <c>401</c>.</para>
    /// <para>For the same reason this is the one federation operation that does <b>not</b>
    /// throw client-side when no workspace resolves.</para>
    /// </remarks>
    /// <param name="params">The workspace to list providers for; every field optional.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    /// <returns>The providers to offer, possibly empty.</returns>
    public async Task<FederationProviderList> SsoProvidersAsync(SsoProvidersParams? @params = null, CancellationToken cancellationToken = default)
    {
        @params ??= new SsoProvidersParams();

        (string? tenantIdStr, string? tenantSlug) = ResolveTenantForm(@params.TenantId, @params.TenantSlug);
        (string? orgIdStr, string? orgSlug) = ResolveOrgForm(@params.OrgId, @params.OrgSlug);

        // Deliberately NO client-side refusal when nothing resolves: see the remarks above.
        var query = new List<string>(4);
        if (orgIdStr is not null)
        {
            query.Add($"org_id={Uri.EscapeDataString(orgIdStr)}");
        }
        else if (orgSlug is not null)
        {
            query.Add($"org_slug={Uri.EscapeDataString(orgSlug)}");
        }
        if (tenantIdStr is not null)
        {
            query.Add($"tenant_id={Uri.EscapeDataString(tenantIdStr)}");
        }
        else if (tenantSlug is not null)
        {
            query.Add($"tenant_slug={Uri.EscapeDataString(tenantSlug)}");
        }

        string url = query.Count == 0 ? SsoProvidersPath : $"{SsoProvidersPath}?{string.Join("&", query)}";
        using HttpResponseMessage response = await GetOidcAsync(url, cancellationToken).ConfigureAwait(false);
        if (response.StatusCode != HttpStatusCode.OK)
        {
            throw ErrorMapper.FromHttpResponse(response, "sso_providers failed");
        }

        PublicFederationProvidersResponseWire wire =
            await ReadOidcJsonAsync<PublicFederationProvidersResponseWire>(response, cancellationToken).ConfigureAwait(false);
        var providers = (wire.Providers ?? Array.Empty<PublicFederationProviderWire>())
            .Select(p => new FederationProvider(
                p.Id, p.ProviderKind, p.DisplayName, p.Protocol, p.HasBundledMark, p.Inherited, p.ButtonIcon))
            .ToList();
        return new FederationProviderList(providers);
    }

    // ------------------------------------------------------------------
    // 11. SsoStartOauth2Async  (contract 1.38)
    // ------------------------------------------------------------------

    /// <summary>
    /// <c>POST /api/v1/auth/federation/oauth2/start</c> (CONTRACT.md &#167;12.1) — step 1
    /// of a login through a <b>plain-OAuth2</b> upstream (GitHub, Facebook,
    /// <c>generic_oauth2</c>).
    /// </summary>
    /// <remarks>
    /// <para>Call this, rather than <see cref="SsoStartAsync"/>, exactly when the provider's
    /// <c>protocol</c> is <see cref="FederationProtocols.OAuth2"/> (&#167;12.1 note 10). The
    /// server refuses a mismatch with <c>400</c> rather than accepting it silently, so a
    /// client that assumes OIDC fails on every GitHub button.</para>
    /// <para>PKCE is mandatory on this path and is generated and stored <b>server-side</b>;
    /// nothing about it appears in the request or the response (&#167;12.1 note 11).</para>
    /// <para>A <c>400</c> here can mean the <c>RedirectUri</c> is not on an origin the
    /// deployment accepts (&#167;12.1 rule 12a). &#167;2's <c>400</c> row makes that a
    /// <see cref="NetworkError"/> — this taxonomy's configuration/programming-error member,
    /// as distinct from the <see cref="AuthError"/> a <c>401</c> gets. It is not retried.</para>
    /// </remarks>
    /// <param name="params">The federation config, redirect URI and workspace context.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    /// <returns>The authorize URL and single-use state to round-trip.</returns>
    public async Task<SsoStartResult> SsoStartOauth2Async(SsoStartOauth2Params @params, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(@params);

        Dictionary<string, object?> body = BuildSsoStartBody(
            "SsoStartOauth2Async", @params.FederationConfigId, @params.RedirectUri,
            @params.TenantId, @params.TenantSlug, @params.OrgId, @params.OrgSlug);
        // No PKCE anywhere in this body, and there must not be (§12.1 note 11).

        using HttpResponseMessage response = await PostJsonAsync(SsoOAuth2StartPath, body, cancellationToken).ConfigureAwait(false);
        if (response.StatusCode != HttpStatusCode.OK)
        {
            // The federation endpoints document no error schema — the generic §2 status
            // mapping, never an OAuth2ErrorResponse parse (§12.3 rule 3 scopes that to
            // /oauth2/*).
            throw ErrorMapper.FromHttpResponse(response, "sso_start_oauth2 failed");
        }

        OAuth2StartResponseWire wire = await ReadOidcJsonAsync<OAuth2StartResponseWire>(response, cancellationToken).ConfigureAwait(false);
        return new SsoStartResult(wire.AuthorizeUrl, wire.State, wire.ExpiresInSecs);
    }

    // ------------------------------------------------------------------
    // 12. SsoCompleteOauth2Async  (contract 1.38)
    // ------------------------------------------------------------------

    /// <summary>
    /// <c>POST /api/v1/auth/federation/oauth2/callback</c> (CONTRACT.md &#167;12.1) — step
    /// 2 of a plain-OAuth2 login.
    /// </summary>
    /// <remarks>
    /// The session arrives as <c>Set-Cookie</c> (&#167;12.1 note 6) through the same
    /// &#167;4 cookie-jar path <see cref="SsoCompleteAsync"/> uses. &#167;12.4 does not
    /// apply: an <c>OAuth2</c> provider issues no ID token, so there is nothing to validate
    /// — the server authenticated the user by calling a configured userinfo endpoint with
    /// the access token it had just received (&#167;12.1 note 11).
    /// </remarks>
    /// <param name="params">The state and code the provider redirected back with.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    /// <returns>The established session's identifiers and post-login destination.</returns>
    public async Task<SsoCompleteResult> SsoCompleteOauth2Async(SsoCompleteOauth2Params @params, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(@params);
        EnsureNotDisposed();
        // §5.2 rule 1 "For C-12" item 5 — see SsoCompleteAsync's remark; the same
        // reasoning applies to every session-establishing federation completion.
        using IDisposable change = await BeginSessionChangeAsync(cancellationToken).ConfigureAwait(false);

        var body = new Dictionary<string, object?> { ["state"] = @params.State, ["code"] = @params.Code };
        AddCallback(body, @params.CallbackConfigId, @params.Iss);
        return await CompleteFederationSessionAsync(SsoOAuth2CompletePath, body, "sso_complete_oauth2", cancellationToken).ConfigureAwait(false);
    }

    // ------------------------------------------------------------------
    // 13. SsoCompleteHandoffAsync  (contract 1.38)
    // ------------------------------------------------------------------

    /// <summary>
    /// <c>POST /api/v1/auth/federation/handoff</c> (CONTRACT.md &#167;12.1) — redeem the
    /// single-use code the SAML and Apple flows deliver.
    /// </summary>
    /// <remarks>
    /// <para>Those two protocols return <b>cross-site</b>, so the server cannot set
    /// <c>SameSite=Strict</c> session cookies on that response. It instead redirects the
    /// browser to the SPA's callback URL with a <see cref="FederationHandoff.QueryParam"/>
    /// query parameter; this call posts that code back same-origin, and <i>this</i> response
    /// is the one that carries the cookies (&#167;12.1 note 12).</para>
    /// <para><b>The code is gone either way.</b> It is valid for
    /// <see cref="FederationHandoff.CodeTtlSeconds"/> seconds and redeemable <b>once</b>.
    /// Redeem it from the same origin, immediately, and never retry a failed redemption: a
    /// <c>401</c> is terminal, and this method makes exactly one wire call so that it cannot
    /// become a retry by accident. Unknown, expired and already-redeemed all answer the same
    /// <c>401</c>, deliberately.</para>
    /// </remarks>
    /// <param name="params">The single-use handoff code.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    /// <returns>The established session's identifiers and post-login destination.</returns>
    public async Task<SsoCompleteResult> SsoCompleteHandoffAsync(SsoCompleteHandoffParams @params, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(@params);
        EnsureNotDisposed();
        // §5.2 rule 1 "For C-12" item 5 — see SsoCompleteAsync's remark; the same
        // reasoning applies to every session-establishing federation completion.
        using IDisposable change = await BeginSessionChangeAsync(cancellationToken).ConfigureAwait(false);

        var body = new Dictionary<string, object?> { ["code"] = @params.Code };
        return await CompleteFederationSessionAsync(SsoHandoffPath, body, "sso_complete_handoff", cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// The shared body of the two session-establishing federation POSTs: one wire call, the
    /// &#167;2 status mapping on anything but <c>200</c>, and the &#167;4 cookie container
    /// absorbing the session because the request went through the shared
    /// <c>HttpClient</c>.
    /// </summary>
    private async Task<SsoCompleteResult> CompleteFederationSessionAsync(
        string path,
        Dictionary<string, object?> body,
        string operation,
        CancellationToken cancellationToken)
    {
        using HttpResponseMessage response = await PostJsonAsync(path, body, cancellationToken).ConfigureAwait(false);
        if (response.StatusCode != HttpStatusCode.OK)
        {
            throw ErrorMapper.FromFederationSignIn(response, $"{operation} failed");
        }

        SsoLoginSuccessResponseWire wire =
            await ReadOidcJsonAsync<SsoLoginSuccessResponseWire>(response, cancellationToken).ConfigureAwait(false);
        return new SsoCompleteResult(wire.UserId, wire.SessionId, wire.ExpiresIn, wire.RedirectUri);
    }

    /// <summary>GET a &#167;12 path on the shared transport, mapping a transport failure to
    /// <see cref="NetworkError"/> exactly as <c>PostJsonAsync</c> does.</summary>
    private async Task<HttpResponseMessage> GetOidcAsync(string path, CancellationToken cancellationToken)
    {
        try
        {
            return await _httpClient.GetAsync(path, cancellationToken).ConfigureAwait(false);
        }
        catch (HttpRequestException ex)
        {
            throw NetworkError.FromException(ex, $"GET {path} failed");
        }
        catch (OperationCanceledException ex) when (ex.CancellationToken != cancellationToken)
        {
            throw NetworkError.FromException(ex, $"GET {path} timed out");
        }
    }

    // ------------------------------------------------------------------
    // Shared §12 wire mechanics
    // ------------------------------------------------------------------

    private async Task<OidcConfiguration> ResolveOidcConfigurationAsync(OidcConfiguration? provided, CancellationToken cancellationToken)
    {
        if (provided is null)
        {
            return await OidcDiscoverAsync(cancellationToken).ConfigureAwait(false);
        }

        RequireConfiguredIssuer(provided);
        return provided;
    }

    /// <summary>
    /// Resolves the tenant UUID for the mandatory <c>?tenant_id=</c> query parameter
    /// (CONTRACT.md &#167;12.3 rule 4): the explicit per-call argument when given, else this
    /// client's own tenant when it was constructed in UUID form, else the tenant UUID
    /// resolved from the current session's access-token claim (mirrors
    /// <c>DoHttpRefreshAsync</c>'s identical fallback for &#167;1 <c>RefreshAsync</c>).
    /// Neither source available is a CLIENT-SIDE <see cref="AuthError"/>, no wire call
    /// (same discipline as &#167;1.1 rule 3).
    /// </summary>
    internal Guid ResolveOidcTenantId(Guid? explicitTenantId)
    {
        if (explicitTenantId is { } explicitGuid)
        {
            return explicitGuid;
        }
        if (Guid.TryParse(_tenant.TenantId, out Guid ownGuid))
        {
            return ownGuid;
        }

        string? access = ReadCookie(AccessCookieName);
        if (access is not null)
        {
            JsonElement? claims = JwtClaims.DecodeUnverified(access);
            if (claims is { } c && c.TryGetProperty("tenant_id", out JsonElement tEl) &&
                Guid.TryParse(tEl.GetString(), out Guid fromClaim))
            {
                return fromClaim;
            }
        }

        if (_session.Ids?.TenantId is { } remembered)
        {
            return remembered;
        }

        throw new AuthError(
            "this OIDC operation requires a tenant_id UUID for the /oauth2 query parameter: pass tenantId explicitly, construct the client with a tenant UUID, or call LoginAsync() first (CONTRACT.md §12.3 rule 4).");
    }

    private string RequireOidcClientId()
    {
        if (string.IsNullOrWhiteSpace(_oidcClientId))
        {
            throw new InvalidOperationException(
                "this OIDC operation requires AxiamClientOptions.OidcClientId to be configured (CONTRACT.md §12.1).");
        }
        return _oidcClientId;
    }

    private string RequireOidcClientSecret(string operationName)
    {
        if (_oidcClientSecret is not { } secret)
        {
            throw new AuthError(
                $"{operationName} requires confidential-client credentials: construct the client with AxiamClientOptions.OidcClientSecret (CONTRACT.md §12.1 note 4).");
        }
        return secret.Reveal();
    }

    /// <summary>Adds <c>client_secret</c> for a confidential client, and omits it entirely
    /// for a public client — &#167;12.1 forbids sending an empty/null value for an absent
    /// optional field.</summary>
    private void AppendOidcClientSecretIfConfigured(Dictionary<string, string> form)
    {
        if (_oidcClientSecret is { } secret)
        {
            form["client_secret"] = secret.Reveal();
        }
    }

    /// <summary>
    /// Sets the mandatory <c>?tenant_id=</c> query parameter on a discovery-advertised
    /// endpoint (CONTRACT.md &#167;12.3 rule 4) — <b>replacing</b> any <c>tenant_id</c> the
    /// endpoint already carries, and preserving every other query parameter it carries.
    /// </summary>
    /// <remarks>
    /// <para>
    /// This used to append unconditionally, which was correct only while AXIAM published
    /// bare endpoints. It no longer does: a discovery request that names a tenant — or a
    /// deployment with <c>oauth2_default_tenant_id</c> set — gets
    /// <c>token_endpoint</c>, <c>revocation_endpoint</c>, <c>introspection_endpoint</c>,
    /// <c>device_authorization_endpoint</c> and
    /// <c>pushed_authorization_request_endpoint</c> back already scoped. Appending a second
    /// copy produces <c>?tenant_id=A&amp;tenant_id=B</c>, which is not a request any
    /// deserialiser has to read the way the client meant it.
    /// </para>
    /// <para>
    /// <b>The resolved value wins</b> on a disagreement: it is the tenant the caller (or the
    /// current session's access token) actually authenticated against, and one deterministic
    /// answer is better than a silent dependence on parameter order.
    /// </para>
    /// <para>
    /// Every <i>other</i> parameter survives. RFC 6749 &#167;3.1/&#167;3.2 require a client
    /// to retain an endpoint's own query component, so an authorization server that scopes
    /// its endpoints with something besides the tenant keeps working.
    /// </para>
    /// </remarks>
    private static string AppendTenantIdQuery(string endpointUrl, Guid tenantId)
    {
        // Split the fragment off first: a parameter written after '#' is not in the query
        // at all, and appending to it would put the tenant somewhere no server reads.
        int hash = endpointUrl.IndexOf('#');
        string fragment = hash >= 0 ? endpointUrl[hash..] : string.Empty;
        string withoutFragment = hash >= 0 ? endpointUrl[..hash] : endpointUrl;

        int mark = withoutFragment.IndexOf('?');
        string head = mark >= 0 ? withoutFragment[..mark] : withoutFragment;
        string existingQuery = mark >= 0 ? withoutFragment[(mark + 1)..] : string.Empty;

        var kept = new List<string>();
        foreach (string pair in existingQuery.Split('&'))
        {
            if (pair.Length == 0 || IsTenantIdPair(pair))
            {
                continue;
            }
            kept.Add(pair);
        }
        kept.Add($"tenant_id={tenantId}");

        return $"{head}?{string.Join("&", kept)}{fragment}";
    }

    /// <summary>Whether one raw <c>name=value</c> query pair names <c>tenant_id</c>.</summary>
    /// <remarks>
    /// The name is unescaped before the comparison, so a percent-encoded spelling
    /// (<c>tenant%5Fid</c>) is recognised as the same parameter rather than surviving
    /// alongside the one this SDK sets.
    /// </remarks>
    private static bool IsTenantIdPair(string pair)
    {
        int eq = pair.IndexOf('=');
        string name = eq >= 0 ? pair[..eq] : pair;
        return string.Equals(Uri.UnescapeDataString(name), "tenant_id", StringComparison.Ordinal);
    }

    /// <summary>
    /// Whether a discovery-advertised endpoint's own query component names
    /// <c>tenant_id</c> — that is, whether the authorization server scopes that endpoint by
    /// tenant at all.
    /// </summary>
    /// <remarks>
    /// Only the presence is asked for, never the value: see <see cref="OidcParAsync"/> for
    /// why the value that gets sent is the resolved tenant rather than the published one.
    /// </remarks>
    private static bool EndpointPublishesTenantId(string endpointUrl)
    {
        int hash = endpointUrl.IndexOf('#');
        string withoutFragment = hash >= 0 ? endpointUrl[..hash] : endpointUrl;
        int mark = withoutFragment.IndexOf('?');
        return mark >= 0 && withoutFragment[(mark + 1)..].Split('&').Any(IsTenantIdPair);
    }

    /// <summary>
    /// Whether this client presents a &#167;6.1 mTLS client certificate, and so whether
    /// CONTRACT.md &#167;21.3 rule 2 applies to the calls it makes.
    /// </summary>
    /// <remarks>
    /// The identity is configured once on the options and presented on every request, so
    /// "is this call going over mutual TLS" has a whole-client answer here rather than a
    /// per-call one.
    /// </remarks>
    internal bool PresentsClientCertificate => ClientCertificatePem is { Length: > 0 };

    /// <summary>
    /// The endpoint a call should use, preferring its RFC 8705 &#167;5 alias when this
    /// client presents a &#167;6.1 certificate (CONTRACT.md &#167;21.3 rule 2).
    /// </summary>
    /// <remarks>
    /// <para>Three things this deliberately does NOT do, each of them a documented way to
    /// get rule 2 wrong:</para>
    /// <list type="bullet">
    ///   <item>An absent <c>mtls_endpoint_aliases</c> is never an error. It means "no
    ///   separate mTLS host", not "mTLS unsupported" — a deployment running
    ///   <c>client_auth = optional</c> on one listener serves both populations at the
    ///   conventional endpoints and correctly publishes nothing.</item>
    ///   <item><paramref name="pick"/> can only reach <see cref="MtlsEndpointAliases"/>, so
    ///   <c>authorization_endpoint</c>, <c>end_session_endpoint</c> and <c>jwks_uri</c> are
    ///   unreachable rather than merely unused: they are front-channel or public, and an
    ///   mTLS host would raise a certificate-chooser dialog in the user's browser.</item>
    ///   <item><c>issuer</c> is untouched. It is an identifier, not an endpoint, and
    ///   &#167;12.4 rule 3 still compares a token's <c>iss</c> against
    ///   <c>configuration.Issuer</c> by exact string — including for a token minted at an
    ///   alias endpoint.</item>
    /// </list>
    /// <para>A <c>null</c> result for a conditionally-advertised endpoint still means
    /// "this server does not support the feature" — the caller raises that, and never
    /// concatenates a URL onto the issuer.</para>
    /// </remarks>
    internal string? PreferredEndpoint(
        OidcConfiguration configuration,
        Func<MtlsEndpointAliases, string?> pick,
        string? topLevel,
        [CallerArgumentExpression(nameof(topLevel))] string member = "")
    {
        if (PresentsClientCertificate && configuration.MtlsEndpointAliases is { } aliases)
        {
            string? alias = pick(aliases);
            if (!string.IsNullOrEmpty(alias))
            {
                AssertUsableMtlsAlias(alias, topLevel);
                UrlPolicy.Require(alias, $"mtls_endpoint_aliases ({member})");
                return alias;
            }
        }

        if (!string.IsNullOrEmpty(topLevel))
        {
            UrlPolicy.Require(topLevel, $"the discovery document's {member}");
        }

        return topLevel;
    }

    /// <summary>
    /// Refuses an <c>mtls_endpoint_aliases</c> entry that cannot carry a client certificate
    /// (CONTRACT.md &#167;21.3.1 vector C, contract 1.43).
    /// </summary>
    /// <remarks>
    /// <para>Falling back to the top-level endpoint looks like the safe answer and is the
    /// dangerous one: the caller asked to authenticate with a certificate, the operator
    /// published something unusable, and sending the certificate to the front-channel host
    /// authenticates nothing while appearing to work.</para>
    /// <para>Two defects, each a refusal on its own:</para>
    /// <list type="bullet">
    ///   <item><strong>Not an absolute URL.</strong> A relative alias resolves against
    ///   nothing the client holds, and the base that might seem obvious — the issuer's host
    ///   — is precisely the host the alias exists to name a different one from.</item>
    ///   <item><strong>A scheme weaker than the endpoint it replaces.</strong> An alias
    ///   substitutes for exactly one top-level endpoint, so that is what it is compared
    ///   against: <c>https</c> &#8594; <c>http</c> is a downgrade, while <c>http</c> &#8594;
    ///   <c>http</c> is a development deployment, which AXIAM's own
    ///   <c>build_mtls_aliases</c> supports.</item>
    /// </list>
    /// <para>The refusal is an <see cref="AuthError"/>, matching every other "the discovery
    /// document advertises something this client cannot use" in this SDK. It also matters
    /// operationally: &#167;16.3 retries <see cref="NetworkError"/> and only
    /// <see cref="NetworkError"/>, so the other choice would have attempted a permanent,
    /// deterministic misconfiguration three times and reported it as transient.</para>
    /// </remarks>
    /// <exception cref="AuthError">The alias is relative, or downgrades the scheme of the
    /// endpoint it replaces.</exception>
    private static void AssertUsableMtlsAlias(string alias, string? replaces)
    {
        if (!Uri.TryCreate(alias, UriKind.Absolute, out Uri? parsed) ||
            string.IsNullOrEmpty(parsed.Scheme) ||
            string.IsNullOrEmpty(parsed.Authority))
        {
            throw new AuthError(
                $"mtls_endpoint_aliases publishes '{alias}', which is not an absolute URL. " +
                "Refusing rather than falling back to the top-level endpoint: this call " +
                "presents a client certificate, and sending it to the front-channel host " +
                "would authenticate nothing while appearing to work " +
                "(CONTRACT.md §21.3.1 vector C)");
        }

        bool replacedIsTls =
            !string.IsNullOrEmpty(replaces) &&
            Uri.TryCreate(replaces, UriKind.Absolute, out Uri? replaced) &&
            replaced.Scheme == Uri.UriSchemeHttps;

        if (replacedIsTls && parsed.Scheme != Uri.UriSchemeHttps)
        {
            throw new AuthError(
                $"mtls_endpoint_aliases publishes '{alias}', whose scheme is " +
                $"'{parsed.Scheme}', in place of an https endpoint. That is a downgrade, " +
                "and mutual TLS over cleartext is a contradiction; refusing rather than " +
                "falling back to the top-level endpoint " +
                "(CONTRACT.md §21.3.1 vector C)");
        }
    }

    /// <summary>
    /// <see cref="PreferredEndpoint"/> for an always-advertised endpoint, where the
    /// top-level entry is never null.
    /// </summary>
    internal string PreferredRequiredEndpoint(
        OidcConfiguration configuration,
        Func<MtlsEndpointAliases, string?> pick,
        string topLevel,
        [CallerArgumentExpression(nameof(topLevel))] string member = "")
        => PreferredEndpoint(configuration, pick, topLevel, member) ?? topLevel;

    /// <summary>
    /// POSTs an <c>application/x-www-form-urlencoded</c> body (&#167;12.1 note 1) to
    /// <paramref name="endpointUrl"/> (an ABSOLUTE URL taken from the discovery document,
    /// never hardcoded relative to this client's own base URL — &#167;12.3 rule 6) through
    /// the SAME <c>_httpClient</c>/<c>AxiamHttpMessageHandler</c> choke point every other
    /// REST call in this SDK uses, so &#167;5's X-Tenant-ID header, &#167;3's CSRF echo, and
    /// the &#167;4 cookie jar / &#167;6 TLS transport all apply unconditionally, exactly as
    /// CONTRACT.md &#167;12.1 note 2 requires.
    /// </summary>
    private async Task<HttpResponseMessage> PostOAuth2FormAsync(
        string endpointUrl, IDictionary<string, string> form, Guid tenantId, CancellationToken cancellationToken, bool retryEligible = false)
    {
        string url = AppendTenantIdQuery(endpointUrl, tenantId);
        // NOT wrapped in `using` — HttpClient.SendAsync disposes neither the request nor
        // its content on its own, and callers/tests may still need to inspect the sent
        // request's content after this call returns (e.g. asserting the exact form fields
        // POSTed). The request/content are short-lived, GC-collectible objects; nothing
        // here needs deterministic disposal.
        var content = new FormUrlEncodedContent(form);
        var request = new HttpRequestMessage(HttpMethod.Post, url) { Content = content };
        if (retryEligible)
        {
            // §34.2 P11: only a request §16 itself retries (`ciba_poll`, `device_poll`) may share the pool; every
            // other form POST is a write that must not be re-sent and gets a fresh connection.
            Rest.ConnectionPolicy.MarkRetryEligible(request);
        }

        try
        {
            return await _httpClient.SendAsync(request, cancellationToken).ConfigureAwait(false);
        }
        catch (HttpRequestException ex)
        {
            throw NetworkError.FromException(ex, $"POST {endpointUrl} failed");
        }
        catch (OperationCanceledException ex) when (ex.CancellationToken != cancellationToken)
        {
            throw NetworkError.FromException(ex, $"POST {endpointUrl} timed out");
        }
    }

    private async Task<TokenResponseWire> PostTokenAsync(
        OidcConfiguration configuration, IDictionary<string, string> form, Guid tenantId, CancellationToken cancellationToken)
    {
        using HttpResponseMessage response = await PostOAuth2FormAsync(
            PreferredRequiredEndpoint(configuration, a => a.TokenEndpoint, configuration.TokenEndpoint),
            form, tenantId, cancellationToken).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            throw await MapOAuth2ErrorAsync(response, "oidc token request failed", cancellationToken).ConfigureAwait(false);
        }
        return await ReadOidcJsonAsync<TokenResponseWire>(response, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Maps a non-2xx answer to a device poll (CONTRACT.md &#167;14.2 rules 5, 6 and 9).
    /// </summary>
    /// <remarks>
    /// A <c>5xx</c> is a transport failure whatever its body (rule 6, contract 1.64 amended; C164-03): AXIAM
    /// answers an internal failure <c>500 {"error":"server_error"}</c>, so the status is read before the body, as
    /// <c>ciba_poll</c> does (&#167;34.2 P8). Any other status goes by its body, and a <c>429</c> carries its status
    /// and <c>Retry-After</c> for the polling loop, which decides on the status (rule 9).
    /// </remarks>
    private static async Task<Exception> MapDevicePollErrorAsync(HttpResponseMessage response, CancellationToken cancellationToken)
    {
        if ((int)response.StatusCode >= 500)
        {
            return NetworkError.FromResponse(response, "device poll failed");
        }

        Exception mapped = await MapOAuth2ErrorAnyStatusAsync(response, "device poll failed", cancellationToken).ConfigureAwait(false);
        return mapped is OAuthProtocolError protocolError
            ? new OAuthProtocolError(protocolError.Error, protocolError.ErrorDescription)
            {
                HttpStatus = (int)response.StatusCode,
                RetryAfter = response.StatusCode == (HttpStatusCode)429 ? NetworkError.ParseRetryAfter(response) : null,
            }
            : mapped;
    }

    /// <summary>
    /// Maps a non-2xx response from an <c>/oauth2/*</c> endpoint (CONTRACT.md &#167;2,
    /// &#167;12.1, &#167;12.3 rule 3): a <c>400</c> (token endpoint) or <c>401</c>
    /// (introspect/revoke) carrying a well-formed <c>OAuth2ErrorResponse</c> body maps to
    /// <see cref="OAuthProtocolError"/>; anything else — including a 400/401 WITHOUT that
    /// body shape, and every other status — falls through to the existing &#167;2
    /// <see cref="ErrorMapper"/>, which does NOT special-case 400 as an
    /// <see cref="OAuthProtocolError"/> (the endpoint-qualified row only wins when the body
    /// actually matches).
    /// </summary>
    private static async Task<Exception> MapOAuth2ErrorAsync(HttpResponseMessage response, string context, CancellationToken cancellationToken)
    {
        if (response.StatusCode is HttpStatusCode.BadRequest or HttpStatusCode.Unauthorized)
        {
            string body = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
            if (!string.IsNullOrWhiteSpace(body))
            {
                try
                {
                    OAuth2ErrorResponseWire? wire = JsonSerializer.Deserialize<OAuth2ErrorResponseWire>(body);
                    if (wire is { Error.Length: > 0 })
                    {
                        return new OAuthProtocolError(wire.Error, wire.ErrorDescription ?? string.Empty);
                    }
                }
                catch (JsonException)
                {
                    // Not a well-formed OAuth2ErrorResponse body — fall through to the
                    // generic §2 mapping below.
                }
            }
        }
        return ErrorMapper.FromHttpResponse(response, context);
    }

    private static async Task<T> ReadOidcJsonAsync<T>(HttpResponseMessage response, CancellationToken cancellationToken)
    {
        try
        {
            T? value = await response.Content.ReadFromJsonAsync<T>(cancellationToken: cancellationToken).ConfigureAwait(false);
            if (value is null)
            {
                throw NetworkError.FromException(new InvalidOperationException("response body deserialized to null"), "failed to parse oidc response body");
            }
            return value;
        }
        catch (JsonException ex)
        {
            throw NetworkError.FromException(ex, "failed to parse oidc response body");
        }
    }

    /// <summary>
    /// Converts a <see cref="TokenResponseWire"/> into an <see cref="OidcTokenSet"/>,
    /// validating any <c>id_token</c> FIRST (&#167;12.4). Validation precedes construction,
    /// so a failure discards the whole set — the caller never sees the access or refresh
    /// token from a response whose ID token was rejected (&#167;12.4 rule 7).
    /// </summary>
    private async Task<OidcTokenSet> ToTokenSetAsync(TokenResponseWire wire, OidcConfiguration configuration, IdTokenExpectations expectations, CancellationToken cancellationToken)
    {
        IdTokenClaims? idClaims = null;
        if (!string.IsNullOrEmpty(wire.IdToken))
        {
            idClaims = await VerifyIdTokenAsync(wire.IdToken, configuration, expectations, cancellationToken).ConfigureAwait(false);
        }

        return new OidcTokenSet(
            Sensitive.Of(wire.AccessToken),
            wire.TokenType,
            wire.ExpiresIn,
            wire.Scope,
            wire.RefreshToken is not null ? Sensitive.Of(wire.RefreshToken) : null,
            wire.IdToken is not null ? Sensitive.Of(wire.IdToken) : null,
            idClaims);
    }

    /// <summary>Performs the full &#167;12.4 checklist: signature (via the shared
    /// <see cref="JwksVerifier"/>, reused not forked) then issuer/audience/time/nonce
    /// (rules 3-6), raising <see cref="AuthError"/> with the matching
    /// <see cref="AuthError.Reason"/> code on ANY failure — never a partial result
    /// (rule 7).</summary>
    private async Task<IdTokenClaims> VerifyIdTokenAsync(string idToken, OidcConfiguration configuration, IdTokenExpectations expectations, CancellationToken cancellationToken)
    {
        JwksVerifier verifier = GetOidcJwksVerifier(configuration.JwksUri);
        (JsonElement? payload, OidcSignatureFailure? failure) =
            await verifier.VerifyOidcIdTokenSignatureAsync(idToken, cancellationToken).ConfigureAwait(false);

        if (failure is { } f)
        {
            throw IdTokenValidator.SignatureFailureToAuthError(f);
        }

        return IdTokenValidator.Validate(payload!.Value, expectations, ClaimNow());
    }

    /// <summary>Test seam for the clock the ID and logout token checks read.</summary>
    internal Func<DateTimeOffset>? ClaimClock { get; set; }

    private DateTimeOffset ClaimNow() => ClaimClock?.Invoke() ?? DateTimeOffset.UtcNow;

    // §12.3 rule 6 (contract 1.77): an issuer the application configured holds the document,
    // before any of its endpoints is used. Never compared with the base URL.
    private void RequireConfiguredIssuer(OidcConfiguration document)
    {
        if (!string.IsNullOrWhiteSpace(_options.ExpectedIssuer) && document.Issuer != _options.ExpectedIssuer)
        {
            throw new AuthError("the discovery document's issuer is not the configured ExpectedIssuer");
        }
    }

    private JwksVerifier GetOidcJwksVerifier(string jwksUri)
    {
        UrlPolicy.Require(jwksUri, "jwks_uri");
        lock (_oidcJwksLock)
        {
            if (_oidcJwksVerifiers.TryGetValue(jwksUri, out JwksVerifier? existing))
            {
                return existing;
            }
            var verifier = JwksVerifier.ForJwksUri(_httpClient, new Uri(jwksUri), _options.JwksCacheTtl);
            _oidcJwksVerifiers[jwksUri] = verifier;
            return verifier;
        }
    }
}
