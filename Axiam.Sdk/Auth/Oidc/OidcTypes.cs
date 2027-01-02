using System.Text.Json.Serialization;
using Axiam.Sdk.Core;

namespace Axiam.Sdk.Auth.Oidc;

// Public types for the OIDC / SSO relying-party helpers (CONTRACT.md §12).
//
// Casing split, deliberate (§12 T1 reference judgment call 3):
//   - Types that ARE a protocol document keep wire snake_case: OidcConfiguration (the
//     OIDC Discovery 1.0 metadata document).
//   - Types that are an SDK-shaped RESULT use ordinary C# PascalCase properties:
//     AuthorizationRequest, OidcTokenSet, IntrospectionResult, SsoStartResult,
//     SsoCompleteResult. These carry Sensitive<T>-wrapped fields and derived data the
//     wire body does not have.
//
// The five §12.5 secret fields — access_token, refresh_token, id_token, client_secret,
// code_verifier — are Sensitive<string> wherever they appear below. state and nonce are
// NOT secrets (§12.3 rule 2) and are plain strings.

/// <summary>
/// RFC 8705 &#167;5 <c>mtls_endpoint_aliases</c> — the seven endpoints re-based on the host
/// that performs the mutual-TLS handshake (wire schema <c>MtlsEndpointAliases</c>,
/// contract 1.40; the seventh, <c>backchannel_authentication_endpoint</c>, contract 1.58).
/// </summary>
/// <remarks>
/// <para>
/// A TLS listener decides whether to request a client certificate during the handshake,
/// before it has seen any HTTP, so "ask for a certificate on <c>/oauth2/token</c> but not
/// on <c>/oauth2/authorize</c>" is not something one listener can do. A deployment wanting
/// both runs two, and this object names the second.
/// </para>
/// <para>
/// Only these seven are ever aliased. <c>authorization_endpoint</c> and
/// <c>end_session_endpoint</c> are front-channel and <c>jwks_uri</c> is public key
/// material, so CONTRACT.md &#167;21.3 rule 2 forbids synthesising an alias for any of
/// them — sending a browser to an mTLS host raises a native certificate-chooser dialog
/// most users cannot answer. <c>issuer</c> is not an endpoint and does not move either:
/// &#167;12.4 rule 3 still compares <c>iss</c> against it by exact string.
/// </para>
/// <para>
/// <strong>Every property is nullable</strong>, though the server's schema marks all of them
/// required. AXIAM builds them from one path through a shared macro and so always
/// publishes the complete set, but RFC 8705 &#167;5 permits an OP to alias fewer, and the
/// shape of this member must never be why a client stops working — the same principle
/// rule 2 point 1 states for the object as a whole, one level in. A <c>null</c> entry
/// falls back to the top-level endpoint of the same name, exactly as an absent object
/// does.
/// </para>
/// </remarks>
/// <param name="TokenEndpoint">RFC 8705 &#167;2 client authentication, and &#167;3 the mint of a certificate-bound token.</param>
/// <param name="UserinfoEndpoint">OIDC Core &#167;5.3, reached with an access token that may carry <c>cnf</c>.</param>
/// <param name="RevocationEndpoint">RFC 7009 &#167;2.1 — authenticates the client.</param>
/// <param name="IntrospectionEndpoint">RFC 7662 &#167;2.1 — authenticates the caller.</param>
/// <param name="DeviceAuthorizationEndpoint">RFC 8628 &#167;3.1 — authenticates the client.</param>
/// <param name="PushedAuthorizationRequestEndpoint">RFC 9126 &#167;2 — authenticates the client.</param>
/// <param name="BackchannelAuthenticationEndpoint">CIBA Core &#167;7 (CONTRACT.md &#167;33, &#167;21.3.1 as amended
/// by contract 1.58) — authenticates the client; a <c>tls_client_auth</c> CIBA client has no other way to
/// present its certificate on a two-listener deployment.</param>
public sealed record MtlsEndpointAliases(
    [property: JsonPropertyName("token_endpoint")] string? TokenEndpoint = null,
    [property: JsonPropertyName("userinfo_endpoint")] string? UserinfoEndpoint = null,
    [property: JsonPropertyName("revocation_endpoint")] string? RevocationEndpoint = null,
    [property: JsonPropertyName("introspection_endpoint")] string? IntrospectionEndpoint = null,
    [property: JsonPropertyName("device_authorization_endpoint")] string? DeviceAuthorizationEndpoint = null,
    [property: JsonPropertyName("pushed_authorization_request_endpoint")] string? PushedAuthorizationRequestEndpoint = null,
    [property: JsonPropertyName("backchannel_authentication_endpoint")] string? BackchannelAuthenticationEndpoint = null);

/// <summary>
/// The OIDC Discovery 1.0 metadata document served by
/// <c>GET /.well-known/openid-configuration</c> (wire schema <c>OidcDiscoveryDocument</c>,
/// CONTRACT.md &#167;12.1). Every field is required by the server's schema, so this record
/// keeps the wire's exact snake_case property names — it IS a protocol document, not an
/// SDK-shaped result.
/// </summary>
/// <remarks>
/// <see cref="Issuer"/> is the AUTHORITATIVE issuer for ID-token validation (&#167;12.4
/// rule 3). It may legitimately differ from the client's base URL when AXIAM runs behind a
/// proxy, so this SDK never rejects a document on an issuer/base-URL mismatch (&#167;12.3
/// rule 6). Likewise <see cref="JwksUri"/> is read from here rather than hardcoded.
/// <para>
/// <see cref="CodeChallengeMethodsSupported"/> and
/// <see cref="TokenEndpointAuthSigningAlgValuesSupported"/> (contract 1.42) are modelled
/// <b>nullable</b> even though <c>openapi.json</c> marks them required, and that is
/// deliberate: CONTRACT.md &#167;21.5 records that RFC 8414 defines no default for the
/// first, <i>so its absence does not mean <c>S256</c></i>. This record must still parse a
/// document from a non-AXIAM OP, and modelling either as required would reject documents
/// this SDK accepts today. The same reasoning is why
/// <see cref="DeviceAuthorizationEndpoint"/>, <see cref="EndSessionEndpoint"/> and
/// <see cref="MtlsEndpointAliases"/> are nullable next to them.
/// </para>
/// <para>
/// The four CIBA members (contract 1.58, &#167;21.5, &#167;33) are optional: an absent
/// <see cref="BackchannelAuthenticationEndpoint"/> means the server does not support CIBA, and
/// the delivery modes and the user-code flag describe the server, never a client's registration.
/// </para>
/// <para>
/// The four revocation and introspection authentication members (contract 1.60, &#167;21.5) are
/// optional too: a server before 1.0.0 sends none of them, although <c>openapi.json</c> marks them
/// required. Like <see cref="TokenEndpointAuthMethodsSupported"/> they describe the deployment and
/// never change the method this SDK authenticates revocation or introspection with
/// (&#167;12.1 rules 3 and 4).
/// </para>
/// <para>
/// This record deliberately models a <i>curated subset</i> of the metadata document, not
/// all of it. <c>acr_values_supported</c>, <c>claims_parameter_supported</c>,
/// <c>request_parameter_supported</c> and <c>dpop_signing_alg_values_supported</c> are
/// among the members AXIAM publishes and this SDK does not read; unknown members are
/// ignored on parse rather than rejected.
/// </para>
/// </remarks>
public sealed record OidcConfiguration(
    [property: JsonPropertyName("issuer")] string Issuer,
    [property: JsonPropertyName("authorization_endpoint")] string AuthorizationEndpoint,
    [property: JsonPropertyName("token_endpoint")] string TokenEndpoint,
    [property: JsonPropertyName("userinfo_endpoint")] string UserinfoEndpoint,
    [property: JsonPropertyName("jwks_uri")] string JwksUri,
    [property: JsonPropertyName("revocation_endpoint")] string RevocationEndpoint,
    [property: JsonPropertyName("introspection_endpoint")] string IntrospectionEndpoint,
    [property: JsonPropertyName("response_types_supported")] IReadOnlyList<string> ResponseTypesSupported,
    [property: JsonPropertyName("subject_types_supported")] IReadOnlyList<string> SubjectTypesSupported,
    [property: JsonPropertyName("id_token_signing_alg_values_supported")] IReadOnlyList<string> IdTokenSigningAlgValuesSupported,
    [property: JsonPropertyName("scopes_supported")] IReadOnlyList<string> ScopesSupported,
    [property: JsonPropertyName("token_endpoint_auth_methods_supported")] IReadOnlyList<string> TokenEndpointAuthMethodsSupported,
    [property: JsonPropertyName("claims_supported")] IReadOnlyList<string> ClaimsSupported,
    [property: JsonPropertyName("grant_types_supported")] IReadOnlyList<string> GrantTypesSupported,
    [property: JsonPropertyName("device_authorization_endpoint")] string? DeviceAuthorizationEndpoint = null,
    [property: JsonPropertyName("pushed_authorization_request_endpoint")] string? PushedAuthorizationRequestEndpoint = null,
    [property: JsonPropertyName("end_session_endpoint")] string? EndSessionEndpoint = null,
    [property: JsonPropertyName("backchannel_logout_supported")] bool BackchannelLogoutSupported = false,
    [property: JsonPropertyName("backchannel_logout_session_supported")] bool BackchannelLogoutSessionSupported = false,
    [property: JsonPropertyName("mtls_endpoint_aliases")] MtlsEndpointAliases? MtlsEndpointAliases = null,
    [property: JsonPropertyName("code_challenge_methods_supported")] IReadOnlyList<string>? CodeChallengeMethodsSupported = null,
    [property: JsonPropertyName("token_endpoint_auth_signing_alg_values_supported")] IReadOnlyList<string>? TokenEndpointAuthSigningAlgValuesSupported = null,
    [property: JsonPropertyName("backchannel_authentication_endpoint")] string? BackchannelAuthenticationEndpoint = null,
    [property: JsonPropertyName("backchannel_token_delivery_modes_supported")] IReadOnlyList<string>? BackchannelTokenDeliveryModesSupported = null,
    [property: JsonPropertyName("backchannel_authentication_request_signing_alg_values_supported")] IReadOnlyList<string>? BackchannelAuthenticationRequestSigningAlgValuesSupported = null,
    [property: JsonPropertyName("backchannel_user_code_parameter_supported")] bool? BackchannelUserCodeParameterSupported = null,
    [property: JsonPropertyName("revocation_endpoint_auth_methods_supported")] IReadOnlyList<string>? RevocationEndpointAuthMethodsSupported = null,
    [property: JsonPropertyName("revocation_endpoint_auth_signing_alg_values_supported")] IReadOnlyList<string>? RevocationEndpointAuthSigningAlgValuesSupported = null,
    [property: JsonPropertyName("introspection_endpoint_auth_methods_supported")] IReadOnlyList<string>? IntrospectionEndpointAuthMethodsSupported = null,
    [property: JsonPropertyName("introspection_endpoint_auth_signing_alg_values_supported")] IReadOnlyList<string>? IntrospectionEndpointAuthSigningAlgValuesSupported = null);

/// <summary>
/// The result of <see cref="AxiamClient.OidcBegin"/> — everything the caller needs to start
/// an authorization-code + PKCE login (CONTRACT.md &#167;12.1).
/// </summary>
/// <remarks>
/// The caller owns this state (&#167;12.3 rule 1) — the SDK stores nothing. Persist
/// <see cref="State"/>, <see cref="Nonce"/> and <see cref="CodeVerifier"/> in your own HTTP
/// session (or via <see cref="IOidcStateStore"/>), redirect the browser to <see cref="Url"/>,
/// and pass <see cref="Nonce"/> and <see cref="CodeVerifier"/> back into
/// <see cref="AxiamClient.OidcExchangeAsync"/> when the authorization code arrives.
/// </remarks>
public sealed record AuthorizationRequest(
    string Url,
    string State,
    string Nonce,
    Sensitive<string> CodeVerifier);

/// <summary>
/// Arguments to <see cref="AxiamClient.OidcBegin"/> — a pure local computation, no network
/// I/O. <c>client_id</c> comes from the client's own configuration
/// (<see cref="Options.AxiamClientOptions.OidcClientId"/>), not a per-call argument (&#167;12
/// T1 reference judgment call 21).
/// </summary>
public sealed class OidcBeginParams
{
    /// <summary>The relying party's redirect URI, echoed back into
    /// <see cref="AxiamClient.OidcExchangeAsync"/> unchanged.</summary>
    public required string RedirectUri { get; init; }

    /// <summary>
    /// The requested scope, space-separated. <c>"openid"</c> is added automatically when
    /// absent (&#167;12.1 rule 4); <c>null</c>/empty requests exactly <c>"openid"</c>.
    /// </summary>
    public string? Scope { get; init; }

    /// <summary>
    /// Additional caller-supplied authorization-request query parameters (e.g.
    /// <c>prompt</c>, <c>login_hint</c>, <c>ui_locales</c>). &#167;12.1 rule 5 allows
    /// caller-supplied additions but forbids the SDK from adding any of its own beyond the
    /// mandated eight: attempting to override one of those eight is a PROGRAMMING ERROR,
    /// thrown as <see cref="ArgumentException"/> — deliberately NOT the
    /// AuthError/AuthzError/NetworkError taxonomy (&#167;12 port addendum item 9).
    /// </summary>
    public IReadOnlyDictionary<string, string>? ExtraParams { get; init; }

    /// <summary>
    /// Which provider to send the browser to (CONTRACT.md &#167;12.1, contract 1.65): a provider's UUID, its
    /// <c>provider_slug</c> or a branded kind name (<c>google</c>, <c>github</c>, <c>facebook</c>,
    /// <c>apple</c>, <c>microsoft</c>). Emitted as the ninth query parameter <c>axiam_idp_hint</c>,
    /// exactly once, and only when set. <c>null</c> (the default) means unset.
    /// </summary>
    /// <remarks>
    /// Validated for emptiness and length only: an empty value and one over 256 UTF-8 bytes are refused
    /// with <see cref="ArgumentException"/> and no URL is built. It is never trimmed, case-folded,
    /// parsed or looked up; the server ignores a hint that names nothing. When set, an
    /// <see cref="ExtraParams"/> entry of the same name is dropped. There is no <c>kc_idp_hint</c> alias.
    /// </remarks>
    public string? IdpHint { get; init; }
}

/// <summary>
/// A token set returned by the OAuth2 token endpoint (wire schema <c>TokenResponse</c>),
/// returned by <see cref="AxiamClient.OidcExchangeAsync"/>,
/// <see cref="AxiamClient.OidcRefreshAsync"/> and
/// <see cref="AxiamClient.LoginClientCredentialsAsync"/>.
/// </summary>
/// <remarks>
/// <see cref="AccessToken"/>, <see cref="RefreshToken"/> and <see cref="IdToken"/> are
/// <see cref="Sensitive{T}"/> (&#167;12.5): <c>ToString()</c>/JSON serialization redact them
/// to <c>"[SENSITIVE]"</c>; the raw value is reachable only through
/// <see cref="Sensitive{T}.Expose"/> (the documented &#167;7-vs-&#167;12 accessor — see its
/// doc comment). <see cref="IdClaims"/> is non-null exactly when <see cref="IdToken"/> is
/// non-null, and holds the ALREADY-VALIDATED claim set (&#167;12.4) — validation happens
/// before this record is ever constructed, so an <see cref="OidcTokenSet"/> in your hands is
/// never partially trusted (&#167;12.4 rule 7).
/// </remarks>
public sealed record OidcTokenSet(
    Sensitive<string> AccessToken,
    string TokenType,
    long ExpiresIn,
    string? Scope,
    Sensitive<string>? RefreshToken,
    Sensitive<string>? IdToken,
    IdTokenClaims? IdClaims);

/// <summary>Arguments to <see cref="AxiamClient.OidcExchangeAsync"/> (<c>grant_type=authorization_code</c>).</summary>
public sealed class OidcExchangeParams
{
    /// <summary>The authorization code the IdP redirected back with.</summary>
    public required string Code { get; init; }

    /// <summary>The verifier from the matching <see cref="AuthorizationRequest"/>.</summary>
    public required Sensitive<string> CodeVerifier { get; init; }

    /// <summary>The same <c>redirect_uri</c> that was sent on the authorization request.</summary>
    public required string RedirectUri { get; init; }

    /// <summary>
    /// The nonce from the matching <see cref="AuthorizationRequest"/>. MANDATORY — &#167;12.4
    /// rule 6 is not optional for this grant.
    /// </summary>
    public required string Nonce { get; init; }

    /// <summary>
    /// The tenant UUID for the token endpoint's required <c>tenant_id</c> query parameter.
    /// When <c>null</c>, resolved from the client's own configuration or a prior successful
    /// login (CONTRACT.md &#167;12.3 rule 4).
    /// </summary>
    public Guid? TenantId { get; init; }

    /// <summary>A pre-fetched discovery document, to avoid re-reading the (cached) one.
    /// Fetched via <see cref="AxiamClient.OidcDiscoverAsync"/> when <c>null</c>.</summary>
    public OidcConfiguration? Configuration { get; init; }
}

/// <summary>Arguments to <see cref="AxiamClient.OidcRefreshAsync"/> (<c>grant_type=refresh_token</c>).</summary>
public sealed class OidcRefreshParams
{
    /// <summary>The refresh token to redeem.</summary>
    public required Sensitive<string> RefreshToken { get; init; }

    /// <summary>An optional narrowed scope to request. Omitted from the form body when
    /// <c>null</c>/empty.</summary>
    public string? Scope { get; init; }

    /// <summary>The tenant UUID for the <c>tenant_id</c> query parameter (&#167;12.3 rule 4).</summary>
    public Guid? TenantId { get; init; }

    /// <summary>A pre-fetched discovery document. Fetched via
    /// <see cref="AxiamClient.OidcDiscoverAsync"/> when <c>null</c>.</summary>
    public OidcConfiguration? Configuration { get; init; }
}

/// <summary>Arguments to <see cref="AxiamClient.LoginClientCredentialsAsync"/> (<c>grant_type=client_credentials</c>).</summary>
public sealed class LoginClientCredentialsParams
{
    /// <summary>An optional scope to request. This grant requests no <c>"openid"</c> scope
    /// and the response carries no <c>id_token</c> (&#167;12.1).</summary>
    public string? Scope { get; init; }

    /// <summary>The tenant UUID for the <c>tenant_id</c> query parameter (&#167;12.3 rule 4).</summary>
    public Guid? TenantId { get; init; }

    /// <summary>A pre-fetched discovery document. Fetched via
    /// <see cref="AxiamClient.OidcDiscoverAsync"/> when <c>null</c>.</summary>
    public OidcConfiguration? Configuration { get; init; }

    /// <summary>
    /// Requests adopting the returned <c>access_token</c> as this client's bearer credential
    /// (CONTRACT.md &#167;12.1, a MAY). NOT IMPLEMENTED by this port (&#167;12 port addendum
    /// item 13 explicitly permits skipping it) — setting this to <c>true</c> throws
    /// <see cref="NotSupportedException"/>; see the CHANGELOG for the deviation note.
    /// </summary>
    public bool AdoptAsCredential { get; init; }
}

/// <summary>Arguments to <see cref="AxiamClient.IntrospectAsync"/> (RFC 7662). Requires
/// confidential-client credentials (&#167;12.1 note 4).</summary>
public sealed class IntrospectParams
{
    /// <summary>The token to introspect.</summary>
    public required Sensitive<string> Token { get; init; }

    /// <summary>An optional RFC 7662 <c>token_type_hint</c> (<c>access_token</c> /
    /// <c>refresh_token</c>).</summary>
    public string? TokenTypeHint { get; init; }

    /// <summary>The tenant UUID for the <c>tenant_id</c> query parameter (&#167;12.3 rule 4).</summary>
    public Guid? TenantId { get; init; }

    /// <summary>A pre-fetched discovery document. Fetched via
    /// <see cref="AxiamClient.OidcDiscoverAsync"/> when <c>null</c>.</summary>
    public OidcConfiguration? Configuration { get; init; }
}

/// <summary>Arguments to <see cref="AxiamClient.RevokeAsync"/> (RFC 7009). A public
/// client needs no secret (&#167;12.1 rule 4).</summary>
public sealed class RevokeParams
{
    /// <summary>The token to revoke.</summary>
    public required Sensitive<string> Token { get; init; }

    /// <summary>An optional RFC 7009 <c>token_type_hint</c>.</summary>
    public string? TokenTypeHint { get; init; }

    /// <summary>The tenant UUID for the <c>tenant_id</c> query parameter (&#167;12.3 rule 4).</summary>
    public Guid? TenantId { get; init; }

    /// <summary>A pre-fetched discovery document. Fetched via
    /// <see cref="AxiamClient.OidcDiscoverAsync"/> when <c>null</c>.</summary>
    public OidcConfiguration? Configuration { get; init; }
}

/// <summary>
/// The RFC 7662 introspection result (wire schema <c>IntrospectionResponse</c>). Only
/// <see cref="Active"/> is guaranteed; the server omits the metadata fields for an inactive
/// token (all <c>null</c>).
/// </summary>
public sealed record IntrospectionResult(
    bool Active,
    string? Sub,
    string? ClientId,
    string? Scope,
    string? TokenType,
    long? Exp,
    long? Iat)
{
    /// <summary>The token's sender constraint (<c>cnf</c>): <c>null</c> for an unbound token. A
    /// <c>cnf</c> that is present but names no known method has both members empty, and is not
    /// unbound (CONTRACT.md &#167;10.1 rule 9).</summary>
    public Axiam.Sdk.Grpc.TokenCnf? Cnf { get; init; }

    /// <summary>The audience the token is for (<c>aud</c>), or <c>null</c> when the server names none.</summary>
    public string? Aud { get; init; }

    /// <summary>The permissions of an RPT, echoed from the token. <c>null</c> (no such member)
    /// differs from empty.</summary>
    public IReadOnlyList<RptPermission>? Permissions { get; init; }
}

/// <summary>
/// Arguments to <see cref="AxiamClient.SsoStartAsync"/>
/// (<c>POST /api/v1/auth/federation/oidc/start</c>). One tenant form
/// (<see cref="TenantId"/> or <see cref="TenantSlug"/>) and one org form
/// (<see cref="OrgId"/> or <see cref="OrgSlug"/>) must be resolvable, from these properties
/// or from the client's own construction options (CONTRACT.md &#167;5.1).
/// </summary>
public sealed class SsoStartParams
{
    /// <summary>The UUID of the server-side federation configuration identifying the
    /// upstream IdP.</summary>
    public required string FederationConfigId { get; init; }

    /// <summary>The post-login destination, stored server-side and echoed back by
    /// <see cref="AxiamClient.SsoCompleteAsync"/>.</summary>
    public required string RedirectUri { get; init; }

    /// <summary>The tenant UUID. Defaults to the client's own tenant when <c>null</c> and
    /// <see cref="TenantSlug"/> is also <c>null</c>.</summary>
    public Guid? TenantId { get; init; }

    /// <summary>The tenant slug. Defaults to the client's own tenant when both this and
    /// <see cref="TenantId"/> are <c>null</c>.</summary>
    public string? TenantSlug { get; init; }

    /// <summary>The organization UUID. Defaults to the client's configured organization
    /// when <c>null</c>.</summary>
    public Guid? OrgId { get; init; }

    /// <summary>The organization slug. Defaults to the client's configured organization
    /// when <c>null</c>.</summary>
    public string? OrgSlug { get; init; }
}

/// <summary>
/// The result of <see cref="AxiamClient.SsoStartAsync"/> (wire schema
/// <c>OidcStartResponse</c>). There is deliberately no nonce: on the federation path the
/// nonce never leaves the server (&#167;12.1 note 7). Round-trip <see cref="State"/> into
/// <see cref="AxiamClient.SsoCompleteAsync"/> unmodified — the server stores it single-use
/// with a 10-minute TTL and recovers the whole login context from it.
/// </summary>
public sealed record SsoStartResult(string AuthorizeUrl, string State, long ExpiresInSecs);

/// <summary>
/// One sign-in button (wire schema <c>PublicFederationProvider</c>, CONTRACT.md
/// &#167;12.1, contract 1.38).
/// </summary>
/// <remarks>
/// This is an <b>unauthenticated</b> response and carries only what a button needs. There
/// is no <c>client_id</c>, no <c>metadata_url</c>, no endpoint URL and no secret — absent
/// by construction rather than filtered out — and &#167;12.1 note 9 forbids an SDK from
/// expecting one.
/// </remarks>
/// <param name="Id">Config id, echoed back to the matching start operation. Pass it through
/// unmodified: inheritance is resolved server-side (&#167;12.1 note 13) and this id is how
/// the server is told what resolution produced.</param>
/// <param name="ProviderKind">Which provider this is, for the button's branding —
/// <c>google</c>, <c>github</c>, <c>generic_oidc</c>, … <b>Not</b> what selects the start
/// operation; see <paramref name="Protocol"/>.</param>
/// <param name="DisplayName">The operator's display name for the provider.</param>
/// <param name="Protocol"><see cref="FederationProtocols.OidcConnect"/>,
/// <see cref="FederationProtocols.Saml"/> or <see cref="FederationProtocols.OAuth2"/> — the
/// value that selects which start operation to call (&#167;12.1 note 10). Kept as the wire
/// string rather than narrowed to an enum: the server owns this vocabulary, and a value
/// added server-side must not become a deserialization failure for the whole list. An
/// <c>OAuth2</c> provider issues <b>no</b> ID token (&#167;12.1 note 11), a distinction a
/// surface rendering these buttons SHOULD make visible.</param>
/// <param name="HasBundledMark">Whether AXIAM ships this provider's own sign-in mark, which
/// its button must then use. <c>false</c> for the generic kinds, whose buttons read "Sign in
/// with <paramref name="DisplayName"/>" and use <paramref name="ButtonIcon"/> where the
/// operator uploaded one.</param>
/// <param name="Inherited"><c>true</c> when the provider is inherited from the organization
/// rather than configured on this tenant (&#167;12.1 note 13). Informational — it is not
/// needed to sign in, and nothing in this SDK computes it.</param>
/// <param name="ButtonIcon">The operator's uploaded button icon as a bounded raster
/// <c>data:</c> URL, or <c>null</c> — which is the case for most providers.</param>
public sealed record FederationProvider(
    string Id,
    string ProviderKind,
    string DisplayName,
    string Protocol,
    bool HasBundledMark,
    bool Inherited,
    string? ButtonIcon);

/// <summary>
/// The result of <see cref="AxiamClient.SsoProvidersAsync"/> (wire schema
/// <c>PublicFederationProvidersResponse</c>, CONTRACT.md &#167;12.1).
/// </summary>
/// <remarks>
/// An <b>empty</b> <see cref="Providers"/> is a normal success, never an error (&#167;12.1
/// note 9). An unknown organization, a known one with nothing configured, and a request
/// naming no workspace at all all answer <c>200</c> this way, precisely so the endpoint
/// cannot be used to enumerate organization or tenant slugs.
/// </remarks>
/// <param name="Providers">The providers to offer, in a stable server-defined order.</param>
public sealed record FederationProviderList(IReadOnlyList<FederationProvider> Providers);

/// <summary>
/// The <c>protocol</c> values a <see cref="FederationProvider"/> may carry (CONTRACT.md
/// &#167;12.1 note 10). The value — not <see cref="FederationProvider.ProviderKind"/>, which
/// is branding — selects which start operation to call.
/// </summary>
public static class FederationProtocols
{
    /// <summary><c>protocol</c> value selecting <see cref="AxiamClient.SsoStartAsync"/>.</summary>
    public const string OidcConnect = "OidcConnect";

    /// <summary><c>protocol</c> value selecting <see cref="AxiamClient.SsoStartOauth2Async"/>.</summary>
    public const string OAuth2 = "OAuth2";

    /// <summary><c>protocol</c> value selecting the SAML login endpoint, which is
    /// <b>not</b> a &#167;12 vocabulary operation.</summary>
    public const string Saml = "Saml";
}

/// <summary>
/// The handoff-code constants a caller driving the browser hop needs (CONTRACT.md
/// &#167;12.1 note 12).
/// </summary>
public static class FederationHandoff
{
    /// <summary>The query parameter the server delivers a handoff code in, on the SPA's own
    /// callback URL.</summary>
    public const string QueryParam = "axiam_handoff";

    /// <summary>How long a handoff code is valid, in seconds. It exists to survive one
    /// redirect. Redeem it immediately, once.</summary>
    public const long CodeTtlSeconds = 60L;
}

/// <summary>
/// Arguments to <see cref="AxiamClient.SsoProvidersAsync"/>
/// (<c>GET /api/v1/auth/federation/providers</c>).
/// </summary>
/// <remarks>
/// Every property is optional and all four travel as <b>query</b> parameters — this is a
/// <c>GET</c> and sends no body (&#167;12.1). Unset forms fall back to the client's own
/// configuration (&#167;5.1); when neither these nor the client supply a workspace the
/// request is still sent, and still answers <c>200</c> with an empty list.
/// </remarks>
public sealed class SsoProvidersParams
{
    /// <summary>The organization UUID. Alternative to <see cref="OrgSlug"/>.</summary>
    public Guid? OrgId { get; init; }

    /// <summary>The organization slug, as typed on a login page.</summary>
    public string? OrgSlug { get; init; }

    /// <summary>The tenant UUID. Alternative to <see cref="TenantSlug"/>.</summary>
    public Guid? TenantId { get; init; }

    /// <summary>The tenant slug. Omitted or blank means the organization's own scope.</summary>
    public string? TenantSlug { get; init; }
}

/// <summary>
/// Arguments to <see cref="AxiamClient.SsoStartOauth2Async"/>
/// (<c>POST /api/v1/auth/federation/oauth2/start</c>).
/// </summary>
/// <remarks>
/// Deliberately identical in shape to <see cref="SsoStartParams"/>, because the wire schemas
/// are: <c>OAuth2StartRequest</c> and <c>OidcStartRequest</c> differ in name only. There is
/// <b>no</b> PKCE property, and there must not be — the verifier is generated and held
/// server-side (&#167;12.1 note 11).
/// </remarks>
public sealed class SsoStartOauth2Params
{
    /// <summary>The UUID of the federation configuration, from
    /// <see cref="FederationProvider.Id"/>.</summary>
    public required string FederationConfigId { get; init; }

    /// <summary>The SPA callback route. Sent to the provider verbatim, so it must match what
    /// is registered there byte for byte.</summary>
    public required string RedirectUri { get; init; }

    /// <summary>The tenant UUID. Defaults to the client's own tenant.</summary>
    public Guid? TenantId { get; init; }

    /// <summary>The tenant slug. Alternative to <see cref="TenantId"/>.</summary>
    public string? TenantSlug { get; init; }

    /// <summary>The organization UUID. Defaults to the client's configured organization.</summary>
    public Guid? OrgId { get; init; }

    /// <summary>The organization slug. Alternative to <see cref="OrgId"/>.</summary>
    public string? OrgSlug { get; init; }
}

/// <summary>Arguments to <see cref="AxiamClient.SsoCompleteOauth2Async"/>
/// (<c>POST /api/v1/auth/federation/oauth2/callback</c>).</summary>
public sealed class SsoCompleteOauth2Params
{
    /// <summary>The <c>state</c> the provider redirected back with — the one
    /// <see cref="AxiamClient.SsoStartOauth2Async"/> returned, unmodified.</summary>
    public required string State { get; init; }

    /// <summary>The authorization code the provider redirected back with.</summary>
    public required string Code { get; init; }

    /// <summary>The id of the provider whose callback address the browser came back to (contract
    /// 1.77, &#167;12.1 rule 12e). Sent only when given.</summary>
    public Guid? CallbackConfigId { get; init; }

    /// <summary>The <c>iss</c> parameter of that return, as it came (RFC 9207). Sent only when
    /// given.</summary>
    public string? Iss { get; init; }
}

/// <summary>Arguments to <see cref="AxiamClient.SsoCompleteHandoffAsync"/>
/// (<c>POST /api/v1/auth/federation/handoff</c>).</summary>
public sealed class SsoCompleteHandoffParams
{
    /// <summary>The single-use code read from the
    /// <see cref="FederationHandoff.QueryParam"/> query parameter on the SPA's callback URL.
    /// Valid for <see cref="FederationHandoff.CodeTtlSeconds"/> seconds and redeemable
    /// <b>once</b>.</summary>
    public required string Code { get; init; }
}

/// <summary>Arguments to <see cref="AxiamClient.SsoCompleteAsync"/>
/// (<c>POST /api/v1/auth/federation/oidc/callback</c>).</summary>
public sealed class SsoCompleteParams
{
    /// <summary>The <c>state</c> value the IdP redirected back with — must be the one
    /// <see cref="AxiamClient.SsoStartAsync"/> returned.</summary>
    public required string State { get; init; }

    /// <summary>The authorization code the IdP redirected back with.</summary>
    public required string Code { get; init; }

    /// <summary>The id of the provider whose callback address the browser came back to (contract
    /// 1.77, &#167;12.1 rule 12e). Sent only when given.</summary>
    public Guid? CallbackConfigId { get; init; }

    /// <summary>The <c>iss</c> parameter of that return, as it came (RFC 9207). Sent only when
    /// given.</summary>
    public string? Iss { get; init; }
}

/// <summary>
/// The result of <see cref="AxiamClient.SsoCompleteAsync"/> (wire schema
/// <c>SsoLoginSuccessResponse</c>). Carries NO token material — the session arrives as
/// <c>Set-Cookie</c>, so the &#167;4 cookie jar (already owned by every
/// <see cref="AxiamClient"/>) is what actually captures it (&#167;12.1 note 6).
/// </summary>
public sealed record SsoCompleteResult(string UserId, string SessionId, long ExpiresIn, string RedirectUri);


// ---------------------------------------------------------------------------
// §14 Device Authorization Grant (RFC 8628)
// ---------------------------------------------------------------------------

/// <summary>Arguments to <see cref="AxiamClient.DeviceAuthorizeAsync"/> (CONTRACT.md &#167;14.1).</summary>
/// <param name="Scope">Space-separated scope to request; omitted when <see langword="null"/>.</param>
/// <param name="TenantId">Tenant UUID for the mandatory <c>tenant_id</c> query parameter.</param>
/// <param name="Configuration">A pre-fetched discovery document, or <see langword="null"/> to fetch one.</param>
public sealed record DeviceAuthorizeParams(
    string? Scope = null,
    Guid? TenantId = null,
    OidcConfiguration? Configuration = null);

/// <summary>
/// The <c>DeviceAuthorizationResponse</c> — what the device shows its user, plus the
/// <c>device_code</c> it polls with (CONTRACT.md &#167;14.1).
/// </summary>
/// <remarks>
/// <see cref="DeviceCode"/> is <see cref="Sensitive{T}"/> (&#167;14.5): a bearer credential for the
/// lifetime of the grant. <see cref="UserCode"/> deliberately is <b>not</b> — it exists to be read
/// aloud and typed by a human, and wrapping it would defeat the one thing it is for. Neither may be
/// logged; displaying the user code is the caller's job.
/// </remarks>
/// <param name="DeviceCode">The device's polling credential (&#167;14.5 secret).</param>
/// <param name="UserCode">The short code the human types into the verification page.</param>
/// <param name="VerificationUri">Where the human goes to enter <paramref name="UserCode"/>.</param>
/// <param name="VerificationUriComplete">
/// The verification URI with the user code already embedded, when the server sent one — prefer it
/// when the device can render a QR code. Never synthesised by concatenation when absent
/// (&#167;14.3): its format is the server's to choose.
/// </param>
/// <param name="ExpiresIn">Seconds until the grant expires. Polling stops here (&#167;14.2 rule 4).</param>
/// <param name="Interval">
/// Seconds between polls, from the response, defaulted to 5 when the server omitted it
/// (&#167;14.2 rule 2).
/// </param>
public sealed record DeviceAuthorization(
    Sensitive<string> DeviceCode,
    string UserCode,
    string VerificationUri,
    string? VerificationUriComplete,
    int ExpiresIn,
    int Interval);

/// <summary>Arguments to <see cref="AxiamClient.DevicePollAsync"/> (CONTRACT.md &#167;14.1).</summary>
/// <param name="DeviceCode">The <c>DeviceCode</c> from <see cref="DeviceAuthorization"/>.</param>
/// <param name="TenantId">Tenant UUID for the <c>tenant_id</c> query parameter.</param>
/// <param name="Configuration">A pre-fetched discovery document, or <see langword="null"/>.</param>
public sealed record DevicePollParams(
    Sensitive<string> DeviceCode,
    Guid? TenantId = null,
    OidcConfiguration? Configuration = null);

/// <summary>Arguments to <see cref="AxiamClient.DeviceLoginAsync"/> (CONTRACT.md &#167;14.3).</summary>
/// <param name="OnUserCode">
/// Invoked with the <see cref="DeviceAuthorization"/> <b>before the first poll</b> (&#167;14.3
/// rule 2), so the caller can display the code. A <see cref="Func{T, TResult}"/> returning a
/// <see cref="Task"/>, so a device that must await a paint or a redraw can — polling does not begin
/// until it completes. The SDK never prints the code.
/// </param>
/// <param name="Scope">Space-separated scope to request.</param>
/// <param name="TenantId">Tenant UUID for the <c>tenant_id</c> query parameter.</param>
/// <param name="Configuration">A pre-fetched discovery document, or <see langword="null"/>.</param>
/// <param name="AdoptAsCredential">
/// Mirrors <see cref="LoginClientCredentialsParams.AdoptAsCredential"/>: this port does not
/// implement adoption and throws <see cref="NotSupportedException"/> when it is set.
/// &#167;14.3 rule 4 (contract 1.7) defers to the &#167;12.1 adoption MAY, so this SDK takes the
/// same posture here rather than inventing a second one.
/// </param>
public sealed record DeviceLoginParams(
    Func<DeviceAuthorization, Task> OnUserCode,
    string? Scope = null,
    Guid? TenantId = null,
    OidcConfiguration? Configuration = null,
    bool AdoptAsCredential = false);

// ---------------------------------------------------------------------------
// §15 Token Exchange (RFC 8693)
// ---------------------------------------------------------------------------

/// <summary>Arguments to <see cref="AxiamClient.TokenExchangeAsync"/> (CONTRACT.md &#167;15.1).</summary>
/// <remarks>
/// A parameter object rather than positional arguments, because four optional strings in positional
/// order is a bug waiting to be written (&#167;15.1).
/// </remarks>
/// <param name="SubjectToken">The token being exchanged (&#167;15.5 secret).</param>
/// <param name="SubjectTokenType">
/// What kind of token <paramref name="SubjectToken"/> is. <b>Required</b> (&#167;15.1), with no
/// default: a default would be this SDK choosing which kind of credential you hold, which is
/// exactly what &#167;15.7 forbids. Pass <see cref="AxiamClient.AccessTokenType"/> for the
/// same-domain exchange, or <see cref="AxiamClient.JwtTokenType"/> for a trusted external
/// issuer's JWT (&#167;15.7). The SDK never reads <paramref name="SubjectToken"/> to decide it:
/// which kind of token you hold is something only you know, AXIAM refuses refresh and ID token
/// types by name, and the SDK will not retry a refusal as a different type.
/// </param>
/// <param name="ActorToken">
/// The acting party, when this is a <b>delegation</b> (&#167;15.2 rule 1). Its absence selects
/// <b>impersonation</b> — a different operation with different risk. The SDK never fills this in.
/// The token must have been issued to <b>the exchanging client</b> (&#167;15.2 rule 9): obtain it from that
/// same client's <c>client_credentials</c> grant (<see cref="AxiamClient.LoginClientCredentialsAsync"/>),
/// whose <c>sub</c> is the client's <c>client_id</c>. Any other actor token is answered
/// <c>400 invalid_request</c> (<c>actor_token was not issued to the exchanging client</c>), which the SDK
/// raises unchanged, once, without retrying or rewriting it.
/// </param>
/// <param name="Scopes">Scopes to request; omitted from the body when <see langword="null"/> or empty.</param>
/// <param name="Audience">The service the issued token is for.</param>
/// <param name="Resource">RFC 8707 synonym of <paramref name="Audience"/>; the server refuses the pair when they disagree.</param>
/// <param name="TenantId">Tenant UUID for the <c>tenant_id</c> query parameter.</param>
/// <param name="Configuration">A pre-fetched discovery document, or <see langword="null"/>.</param>
public sealed record TokenExchangeParams(
    Sensitive<string> SubjectToken,
    string SubjectTokenType,
    Sensitive<string>? ActorToken = null,
    IReadOnlyList<string>? Scopes = null,
    string? Audience = null,
    string? Resource = null,
    Guid? TenantId = null,
    OidcConfiguration? Configuration = null)
{
    /// <summary>
    /// The end user's address as your backend saw it, one IPv4 or IPv6 address with no port and
    /// no list (&#167;15.2 rule 11), sent as <c>axiam_client_ip</c>; <see langword="null"/> sends
    /// nothing. It is your statement, not evidence: the server records it as
    /// <c>client_ip_unverified</c> and decides nothing from it. The SDK sends it as given, never
    /// fills it from a request header and does not log it. A server older than AXIAM 1.8.0
    /// ignores it.
    /// </summary>
    public string? ClientIp { get; init; }
}

/// <summary>
/// The result of an RFC 8693 exchange (wire schema <c>TokenExchangeResponse</c>, &#167;15.1).
/// </summary>
/// <remarks>
/// <b>There is no <c>RefreshToken</c> property, and that is deliberate</b> (&#167;15.2 rule 4).
/// RFC 8693 issues none, so this type cannot represent one: an application that wants a fresh
/// exchanged token re-runs the exchange. This result also never enters the &#167;9 single-flight
/// refresh guard — there is nothing to refresh.
/// </remarks>
/// <param name="AccessToken">The issued token (&#167;15.5 secret).</param>
/// <param name="IssuedTokenType">
/// What the server actually issued. Mandatory in RFC 8693 &#167;2.2.1 and surfaced rather than
/// dropped (&#167;15.2 rule 6), so a client that asked for one type and got another can tell.
/// </param>
/// <param name="TokenType">The token type (<c>Bearer</c>).</param>
/// <param name="ExpiresIn">Lifetime in seconds — never longer than the subject token's remaining life.</param>
/// <param name="Scope">
/// <b>The granted scope, which may be narrower than requested</b> even on success (&#167;15.2
/// rule 7); read it rather than assuming the request was honoured verbatim.
/// </param>
public sealed record ExchangedToken(
    Sensitive<string> AccessToken,
    string IssuedTokenType,
    string TokenType,
    long ExpiresIn,
    string? Scope);

// ---------------------------------------------------------------------------
// §12.7 Logout helpers
// ---------------------------------------------------------------------------

/// <summary>Arguments to <see cref="AxiamClient.LogoutUrlAsync"/> (CONTRACT.md &#167;12.7.2).</summary>
/// <param name="IdToken">
/// A previously-issued ID token, placed in <c>id_token_hint</c> — the only <i>authenticated</i>
/// statement of which session is being ended.
/// </param>
/// <param name="PostLogoutRedirectUri">
/// Where the OP should send the browser afterwards. Honoured only on exact match against the
/// client's registered allow-list — a server-side check the SDK deliberately does not duplicate
/// (&#167;12.7.2 rule 3).
/// </param>
/// <param name="State">
/// An opaque value echoed back on the redirect. Generated and checked by the caller (&#167;12.7.2
/// rule 2), never by the SDK.
/// </param>
/// <param name="Configuration">A pre-fetched discovery document, or <see langword="null"/>.</param>
public sealed record LogoutUrlParams(
    Sensitive<string> IdToken,
    string? PostLogoutRedirectUri = null,
    string? State = null,
    OidcConfiguration? Configuration = null);

/// <summary>What a verified back-channel logout token names (CONTRACT.md &#167;12.7.3).</summary>
/// <remarks>
/// Deliberately <b>not</b> a bare <see cref="bool"/>: the RP has to know <i>which</i> session to
/// end, and a verifier that only says "valid" would force the caller to re-parse the token
/// themselves, with none of the checks this type is proof of.
/// </remarks>
/// <param name="Sid">
/// The session that ended. <b>When non-<see langword="null"/>, end only this session</b> — falling
/// back to "every session for <paramref name="Sub"/>" is over-reach the AXIAM server itself refuses
/// to make.
/// </param>
/// <param name="Sub">The subject whose session ended.</param>
/// <param name="Jti">
/// Replay identifier. <b>The RP dedups on this, not the SDK.</b> Back-channel delivery is
/// at-least-once with retry, so a valid token legitimately arrives twice; the SDK has no durable
/// store and an in-memory guard would silently drop a real second logout after a restart. Surfaced,
/// never consumed.
/// </param>
public sealed record VerifiedLogoutToken(
    string? Sid,
    string? Sub,
    string Jti);

// ---------------------------------------------------------------------------
// §20 UMA 2.0 — Protection API and ticket grant
// ---------------------------------------------------------------------------

/// <summary>
/// A UMA resource set — an AXIAM resource seen through the Protection API
/// (CONTRACT.md &#167;20.1).
/// </summary>
/// <remarks>
/// <para><paramref name="Id"/> is <b>the AXIAM resource id</b>, not a parallel
/// identifier: the same GUID is directly usable as the
/// <see cref="RequestedPermission.ResourceId"/> of a later ticket request, and
/// as the resource id anywhere else in this SDK.</para>
/// </remarks>
/// <param name="Name">Human-readable name, shown in the admin UI.</param>
/// <param name="Id">Assigned by the server on registration; <c>null</c> on the way in.</param>
/// <param name="Type">
/// Free-form resource type. Defaults server-side to <c>uma_resource</c> when
/// <c>null</c>, so a resource server that omits it does not produce a row that
/// sorts oddly next to hand-made ones.
/// </param>
/// <param name="ResourceScopes">
/// The scope names a resource server may ask for on this resource.
/// <b>Replaced wholesale by an update, never merged</b> (&#167;20.2 rule 8) —
/// this SDK does not read the current scopes and fold them into an update
/// payload as a convenience, because that would make removing a scope
/// impossible through it.
/// </param>
public sealed record ResourceSet(
    string Name,
    Guid? Id = null,
    string? Type = null,
    IReadOnlyList<string>? ResourceScopes = null);

/// <summary>One <c>(resource, scopes)</c> pair a resource server requires (&#167;20.1).</summary>
/// <param name="ResourceId">
/// The AXIAM resource id — the same GUID the Protection API returned as <c>_id</c>.
/// </param>
/// <param name="ResourceScopes">
/// Scope names, each of which the resource must already declare. Matched
/// exactly: no prefix or wildcard semantics in either direction.
/// </param>
public sealed record RequestedPermission(Guid ResourceId, IReadOnlyList<string> ResourceScopes);

/// <summary>One entry of an RPT's <c>permissions</c> claim (&#167;20.1).</summary>
/// <remarks>
/// <b>A record of a decision already made, not a live authorization answer</b>
/// (&#167;20.2 rule 7). These are the pairs the engine allowed when the RPT was
/// minted; a grant revoked afterwards does not empty a live RPT. Do not cache
/// them beyond the token's own expiry — which is why that expiry is short.
/// </remarks>
/// <param name="ResourceId">The resource the engine allowed.</param>
/// <param name="ResourceScopes">The scopes it allowed on that resource.</param>
/// <param name="Exp">Absolute expiry, seconds since the epoch.</param>
public sealed record RptPermission(Guid ResourceId, IReadOnlyList<string> ResourceScopes, long Exp);

/// <summary>The result of the UMA ticket grant (&#167;20.1).</summary>
/// <remarks>
/// <b>There is no <c>RefreshToken</c> component, and that is deliberate</b>
/// (&#167;20.2 rule 5). The grant issues none, so an RPT cannot outlive the
/// ticket that authorised it; an application that wants a fresh one re-runs the
/// grant. This result never enters the &#167;9 single-flight refresh guard —
/// there is nothing to refresh.
/// </remarks>
/// <param name="AccessToken">The RPT itself (&#167;20.6 secret).</param>
/// <param name="TokenType">Always <c>Bearer</c>.</param>
/// <param name="ExpiresIn"><c>min(claimToken remaining, server ceiling, 300 s)</c>.</param>
public sealed record RequestingPartyToken(
    Sensitive<string> AccessToken,
    string TokenType,
    long ExpiresIn);

/// <summary>Arguments to <see cref="AxiamClient.UmaExchangeTicketAsync"/> (&#167;20.1).</summary>
/// <param name="Ticket">The permission ticket.</param>
/// <param name="ClaimToken">
/// The requesting party's access token. <b>Required</b>, though UMA 2.0
/// &#167;3.3.1 marks it optional: v1 implements neither incremental
/// authorization nor claims-gathering, so this is the only channel that names a
/// requesting party (&#167;20.2 rule 2).
/// </param>
/// <param name="TenantId">Tenant GUID for the <c>tenant_id</c> query parameter.</param>
/// <param name="Configuration">A pre-fetched discovery document.</param>
public sealed record UmaExchangeTicketParams(
    Sensitive<string> Ticket,
    Sensitive<string> ClaimToken,
    Guid? TenantId = null,
    OidcConfiguration? Configuration = null);

/// <summary>A parsed <c>WWW-Authenticate: UMA</c> challenge (UMA 2.0 &#167;3.2, &#167;20.3).</summary>
/// <param name="Realm">The protection realm the resource server named.</param>
/// <param name="AsUri">
/// The authorization server the resource server nominates. <b>Not automatically
/// trusted</b> — see <see cref="UmaChallenge.Parse"/>.
/// </param>
/// <param name="Ticket">
/// The ticket to exchange — a bearer credential for its 60-second life.
/// </param>
public sealed record UmaChallenge(string? Realm, string? AsUri, Sensitive<string>? Ticket)
{
    /// <summary>Parses a <c>WWW-Authenticate: UMA …</c> header value (&#167;20.3).</summary>
    /// <remarks>
    /// <para><b>This deliberately does not exchange the ticket.</b> Parsing a
    /// challenge and acting on it are separate decisions: the <c>as_uri</c>
    /// names an authorization server the caller has not necessarily chosen to
    /// trust, and auto-exchanging would send the requesting party's
    /// <c>claim_token</c> to whatever host answered the 403. The caller
    /// decides.</para>
    /// </remarks>
    /// <param name="header">The header value.</param>
    /// <returns>The parsed challenge, or <c>null</c> when it is not a UMA challenge.</returns>
    public static UmaChallenge? Parse(string header)
    {
        ArgumentNullException.ThrowIfNull(header);
        string trimmed = header.Trim();
        if (!trimmed.StartsWith("UMA", StringComparison.Ordinal))
        {
            return null;
        }
        string rest = trimmed[3..];
        // "UMA" alone is a valid, if useless, challenge; anything else must be
        // separated by whitespace so `UMAX realm="…"` is not read as UMA.
        if (rest.Length > 0 && !char.IsWhiteSpace(rest[0]))
        {
            return null;
        }

        string? realm = null;
        string? asUri = null;
        Sensitive<string>? ticket = null;
        foreach (string part in rest.Split(','))
        {
            int eq = part.IndexOf('=', StringComparison.Ordinal);
            if (eq < 0)
            {
                continue;
            }
            string key = part[..eq].Trim();
            string value = part[(eq + 1)..].Trim().Trim('"');
            switch (key)
            {
                case "realm":
                    realm = value;
                    break;
                case "as_uri":
                    asUri = value;
                    break;
                case "ticket":
                    ticket = Sensitive<string>.Wrap(value);
                    break;
                default:
                    // Unknown parameters are ignored rather than rejected: UMA 2.0
                    // permits a server to add its own, and refusing the whole
                    // challenge over one would lose the ticket with it.
                    break;
            }
        }
        return new UmaChallenge(realm, asUri, ticket);
    }

    /// <summary>Formats a <c>WWW-Authenticate: UMA</c> header value (&#167;20.3, emit half).</summary>
    /// <param name="realm">The protection realm.</param>
    /// <param name="asUri">The authorization server.</param>
    /// <param name="ticket">The permission ticket.</param>
    /// <returns>The header value.</returns>
    public static string Header(string realm, string asUri, Sensitive<string> ticket)
    {
        return $"UMA realm=\"{realm}\", as_uri=\"{asUri}\", ticket=\"{ticket.Reveal()}\"";
    }
}

/// <summary>
/// Arguments to <see cref="AxiamClient.OidcParAsync"/> (CONTRACT.md &#167;26.1).
/// </summary>
public sealed class OidcParParams
{
    /// <summary>
    /// The <see cref="AuthorizationRequest"/> <see cref="AxiamClient.OidcBegin"/> returned.
    /// Its <c>state</c>, <c>nonce</c> and PKCE verifier are pushed as-is: &#167;26.2 rule 1
    /// forbids a second generator.
    /// </summary>
    public required AuthorizationRequest Request { get; init; }

    /// <summary>The redirect URI that will also be sent at exchange time.</summary>
    public required string RedirectUri { get; init; }

    /// <summary>
    /// The discovery document, or <c>null</c> to discover (reusing the per-origin cache).
    /// </summary>
    public OidcConfiguration? Configuration { get; init; }

    /// <summary>
    /// The requested scope, space-separated. <c>"openid"</c> is added automatically when
    /// absent (&#167;12.1 rule 4).
    /// </summary>
    public string? Scope { get; init; }

    /// <summary>A tenant override for the <c>?tenant_id=</c> query parameter.</summary>
    public Guid? TenantId { get; init; }

    /// <summary>
    /// RFC 9449 &#167;10.1 <c>dpop_jkt</c> — the JWK SHA-256 thumbprint of the key the
    /// client will prove possession of at the token endpoint, bound to the authorization
    /// request at push time (contract 1.42). Omitted from the form entirely when
    /// <c>null</c>.
    /// </summary>
    /// <remarks>
    /// <b>Caller-supplied, and necessarily so.</b> This SDK implements the resource-server
    /// half of DPoP (<see cref="Axiam.Sdk.Auth.DpopVerifier"/>) and ships no proof
    /// generator, so it holds no DPoP key and cannot compute this value. An application
    /// that mints its own proofs computes the thumbprint from the same key it will sign
    /// them with — RFC 7638 over the public JWK — and passes it here; supplying a
    /// thumbprint for a key you will not present at the token endpoint turns a successful
    /// push into a failed exchange.
    /// </remarks>
    public string? DpopJkt { get; init; }

    /// <summary>
    /// Which provider to send the browser to (CONTRACT.md &#167;26.2 rule 8, contract 1.65). Pushed in the
    /// form body as <c>axiam_idp_hint</c>, exactly once, and absent when <c>null</c>. It is
    /// <b>never</b> added to the redirect URL, which stays exactly <c>client_id</c> and
    /// <c>request_uri</c>. Validated as for <see cref="OidcBeginParams.IdpHint"/>. When <c>null</c>, the
    /// <c>axiam_idp_hint</c> the <see cref="OidcParParams.Request"/> URL already carries (from
    /// <see cref="OidcBeginParams.IdpHint"/>) is pushed; when both are set, this value wins (D-N36).
    /// </summary>
    public string? IdpHint { get; init; }
}

/// <summary>
/// The result of <see cref="AxiamClient.OidcParAsync"/> (CONTRACT.md &#167;26.1).
/// </summary>
/// <remarks>
/// The server answered <b>201</b> — RFC 9126 &#167;2.2 specifies Created, and a success
/// predicate written <c>== 200</c> would treat every successful push as a failure.
/// <para>
/// <see cref="State"/>, <see cref="Nonce"/> and <see cref="CodeVerifier"/> are carried
/// straight through from the <see cref="AuthorizationRequest"/> that was pushed:
/// &#167;26.2 rule 1 forbids a second generator, and rule 6 wants exactly one verifier so
/// there is no second place for the two to disagree.
/// </para>
/// </remarks>
/// <param name="Url">
/// Where to redirect the user agent. Carries <c>client_id</c> and <c>request_uri</c>, and
/// <c>tenant_id</c> only when the discovered <c>authorization_endpoint</c> was itself
/// tenant-scoped — nothing else. The server refuses a request that mixes a
/// <c>request_uri</c> with inline <i>authorization</i> parameters rather than merging them,
/// because merging is where parameter confusion lives (&#167;26.2 rule 2); <c>tenant_id</c>
/// is not one of those — it is how the endpoint is addressed, and the anonymous lane
/// answers <c>401</c> without it.
/// </param>
/// <param name="RequestUri">
/// The opaque, single-use handle. <see cref="Sensitive{T}"/> per &#167;26.5: between the
/// push and the redirect it is a bearer handle to a fully-formed authorization request,
/// and a log line is the wrong place for it to sit for the length of that window.
/// </param>
/// <param name="ExpiresIn">The handle's lifetime in seconds; not advisory (&#167;26.2 rule 3).</param>
/// <param name="State">The value to compare against the <c>state</c> the IdP returns.</param>
/// <param name="Nonce">The value that must equal the ID token's <c>nonce</c> claim.</param>
/// <param name="CodeVerifier">
/// The PKCE verifier to pass into <see cref="AxiamClient.OidcExchangeAsync"/> — the same
/// one <see cref="AxiamClient.OidcBegin"/> produced.
/// </param>
public sealed record PushedAuthorizationRequest(
    string Url,
    Sensitive<string> RequestUri,
    long ExpiresIn,
    string State,
    string Nonce,
    Sensitive<string> CodeVerifier);

// ---------------------------------------------------------------------------
// §37 Native sign-in with a provider ID token (contract 1.65)
// ---------------------------------------------------------------------------

/// <summary>
/// The pair <see cref="AxiamClient.NativeNonce"/> returns (CONTRACT.md &#167;37.4): the raw nonce AXIAM
/// is sent, and the value the provider's SDK is given.
/// </summary>
/// <remarks>
/// <see cref="Raw"/> is the <i>preimage</i> of the nonce inside the provider's token, and so what makes
/// holding that token insufficient to spend it: it is <see cref="Sensitive{T}"/> (&#167;37.6), reachable
/// only through <see cref="Sensitive{T}.Expose"/>, and redacted by <c>ToString()</c> and JSON serialization.
/// <see cref="Hashed"/> travels to the provider and into its token and is not a secret.
/// </remarks>
/// <param name="Raw">At least 32 CSPRNG bytes, base64url without padding. Pass this to
/// <see cref="AxiamClient.LoginWithProviderIdTokenAsync"/>.</param>
/// <param name="Hashed">Lower-case hexadecimal SHA-256 of <paramref name="Raw"/>'s UTF-8 bytes (64
/// characters). Give this to the provider's SDK as its nonce.</param>
public sealed record ProviderNonce(Sensitive<string> Raw, string Hashed);
