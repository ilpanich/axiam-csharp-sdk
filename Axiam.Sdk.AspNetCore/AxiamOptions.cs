namespace Axiam.Sdk.AspNetCore;

/// <summary>
/// Typed Options-pattern configuration for <see cref="ServiceCollectionExtensions.AddAxiam"/>/
/// <see cref="ServiceCollectionExtensions.AddAxiamAspNetCore"/> (D-07). Configured via
/// <c>services.AddAxiamAspNetCore(options =&gt; { ... })</c> — properties are mutable
/// (<c>set</c>, not <c>init</c>) because the .NET Options pattern configures an
/// already-constructed instance through an <see cref="Action{T}"/> delegate.
/// </summary>
/// <remarks>Do not log this object with a logger that expands properties: <see cref="OidcClientSecret"/> and
/// <see cref="ClientKeyPem"/> are secrets (CONTRACT.md &#167;7).</remarks>
public sealed class AxiamOptions
{
    /// <summary>The AXIAM server's base URL. Required — passed straight through to the
    /// underlying <see cref="AxiamClient"/> constructor.</summary>
    public required Uri BaseUrl { get; set; }

    /// <summary>
    /// The tenant this ASP.NET Core app instance serves. Used for two purposes: (1) to
    /// construct the single shared <see cref="AxiamClient"/> that <c>AddAxiam</c>
    /// registers, and (2) as <see cref="AxiamAuthMiddleware"/>'s fallback tenant when an
    /// incoming request does not carry an <c>X-Tenant-ID</c> header (CONTRACT.md
    /// &#167;5/&#167;10: "Reads X-Tenant-ID (or configured tenant)"). Required — there is
    /// no silent default tenant anywhere in this SDK; a missing value surfaces as a
    /// startup-time <see cref="ArgumentException"/> from <see cref="AxiamClient"/>'s own
    /// tenant-required constructor (SC#1) the first time the DI container resolves it.
    /// </summary>
    public required string DefaultTenantId { get; set; }

    /// <summary>Optional organization UUID, passed through to the underlying
    /// <c>AxiamClient</c> (mirrors <c>AxiamClientOptions.OrgId</c> — required by the real
    /// AXIAM login/refresh endpoints beyond &#167;5's documented tenant-only minimum, in
    /// case the shared client is also used for <c>LoginAsync</c>/<c>RefreshAsync</c>).
    /// Mutually exclusive with <see cref="OrgSlug"/>.</summary>
    public Guid? OrgId { get; set; }

    /// <summary>Optional organization slug, passed through to the underlying
    /// <c>AxiamClient</c>. Mutually exclusive with <see cref="OrgId"/>.</summary>
    public string? OrgSlug { get; set; }

    /// <summary>PEM-encoded custom CA certificate bytes — the ONLY TLS escape hatch
    /// (CONTRACT.md &#167;6/SC#4), passed through to the underlying <c>AxiamClient</c>.
    /// <c>null</c> (the default) uses the system trust store only.</summary>
    public byte[]? CustomCaPem { get; set; }

    /// <summary>
    /// PEM-encoded client-certificate chain for mutual-TLS (mTLS) client authentication
    /// (CONTRACT.md &#167;6.1), passed straight through to the underlying
    /// <c>AxiamClient</c> and applied to both its REST and gRPC transports. Opt-in;
    /// <c>null</c> (the default) presents no client certificate. MUST be set together with
    /// <see cref="ClientKeyPem"/> — supplying exactly one is rejected with an
    /// <see cref="ArgumentException"/> when the shared <c>AxiamClient</c> is constructed.
    /// </summary>
    public byte[]? ClientCertificatePem { get; set; }

    /// <summary>
    /// PEM-encoded private key (PKCS#8/PKCS#1) matching <see cref="ClientCertificatePem"/>
    /// for mTLS (CONTRACT.md &#167;6.1), passed through to the underlying <c>AxiamClient</c>.
    /// Secret material (&#167;7): never logged or exposed via a public getter beyond this
    /// options object (mirrors <see cref="CustomCaPem"/>). MUST be set together with
    /// <see cref="ClientCertificatePem"/>.
    /// </summary>
    public byte[]? ClientKeyPem { get; set; }

    /// <summary>How long a fetched JWKS document is trusted before
    /// <see cref="AxiamClient"/>'s <c>JwksVerifier</c> forces a refetch — governs how
    /// quickly <see cref="AxiamAuthMiddleware"/>'s local verification fast path picks up
    /// a rotated signing key. Clamped to 300 s at most (CONTRACT.md &#167;12.4 rule 2); a zero or negative value means "not set": the response's <c>Cache-Control: max-age</c> (clamped to 300 s) is used if advertised, else 300 s. A configured TTL ignores max-age.</summary>
    public TimeSpan JwksCacheTtl { get; set; } = TimeSpan.FromMinutes(5);

    /// <summary>
    /// The <c>iss</c> claim value <see cref="AxiamAuthMiddleware"/>'s local verification
    /// requires (CONTRACT.md &#167;10.1 rule 5). CONDITIONAL and unset by default:
    /// <c>null</c> means no issuer check is performed at all; once set, a token whose
    /// <c>iss</c> differs &#8212; or which carries no <c>iss</c> &#8212; is rejected.
    /// Passed straight through to the underlying <c>AxiamClient</c>. There is no default
    /// value and no hardcoded AXIAM issuer anywhere in this SDK.
    /// </summary>
    public string? ExpectedIssuer { get; set; }

    /// <summary>
    /// The <c>aud</c> value <see cref="AxiamAuthMiddleware"/> requires (CONTRACT.md &#167;10.1
    /// rule 6): a token whose <c>aud</c> does not contain it, or that has none, is rejected. Use
    /// <c>axiam:user</c> for a service that serves people and <c>axiam:m2m</c> for one that serves
    /// machines. There is no default.
    /// </summary>
    /// <remarks>
    /// <b>The middleware refuses to be built without an audience</b> (contract 1.75): set this or
    /// <see cref="ExpectedAudiences"/>, or take <see cref="AcceptAnyTenantAudience"/>. A blank
    /// value counts as not set.
    /// </remarks>
    public string? ExpectedAudience { get; set; }

    /// <summary>
    /// Several accepted audiences: a token passes when its <c>aud</c> contains at least one. When
    /// <see cref="ExpectedAudience"/> is also set, the two must name the same set. An empty list,
    /// or one with a blank member, counts as not set.
    /// </summary>
    public string[]? ExpectedAudiences { get; set; }

    /// <summary>
    /// The named opt-out from the audience rule: a token issued for ANY audience of
    /// <see cref="DefaultTenantId"/> is admitted. Every other rule still applies. Off by default,
    /// and refused together with an audience or with <see cref="ResourceMetadataUrl"/>.
    /// </summary>
    public bool AcceptAnyTenantAudience { get; set; }

    /// <summary>
    /// Admits UMA permission tokens (RPTs), for an application that is itself a UMA resource server
    /// (CONTRACT.md &#167;10.1 rule 14). Off by default: such a token is refused with 401. When on,
    /// a bare <c>[Authorize]</c> admits one whatever it lists, so handlers MUST check
    /// <see cref="AxiamPrincipalExtensions.GetAxiamPermissions"/>; <c>[AxiamAccess]</c> requires the
    /// listed permission before asking the server, and <c>[Authorize(Roles = ...)]</c> refuses it.
    /// It does not satisfy the audience rule.
    /// </summary>
    public bool AcceptPermissionTokens { get; set; }

    /// <summary>
    /// The relying party's OAuth2 <c>client_id</c> (CONTRACT.md &#167;12.1), passed
    /// through to the underlying <c>AxiamClient</c>. Required before calling any &#167;12
    /// OIDC operation other than <c>OidcDiscoverAsync</c> — including the
    /// <c>MapAxiamOidcLogin</c> "Login with AXIAM" endpoints.
    /// </summary>
    public string? OidcClientId { get; set; }

    /// <summary>
    /// A confidential client's <c>client_secret</c> (CONTRACT.md &#167;12.1), passed
    /// through to the underlying <c>AxiamClient</c>. Omit for a public client (the
    /// authorization-code + PKCE "Login with AXIAM" flow does not require one).
    /// </summary>
    public string? OidcClientSecret { get; set; }

    /// <summary>The OIDC discovery-document cache TTL, passed through to the underlying
    /// <c>AxiamClient</c> (CONTRACT.md &#167;12.3 rule 6 floors it at 5 minutes).</summary>
    public TimeSpan OidcDiscoveryTtl { get; set; } = TimeSpan.FromMinutes(5);

    /// <summary>
    /// The URL of this resource server's RFC 9728 protected-resource metadata document
    /// (CONTRACT.md &#167;28.5) &#8212; normally the <c>MetadataUrl</c> a prior
    /// <c>AxiamMcp.ProtectedResourceMetadata(...)</c> call returned. <b>Setting this is
    /// what turns &#167;28 on.</b>
    /// </summary>
    /// <remarks>
    /// Opt-in and unset by default: with it unset, <see cref="AxiamAuthMiddleware"/> and
    /// <see cref="AxiamPolicyHandler"/> are byte-for-byte what they were before &#167;28
    /// existed &#8212; no <c>WWW-Authenticate</c> header on any response, no status
    /// changed, no body changed, no path exempted from authentication.
    /// <para>
    /// <b>Exactly one audience, the document's <c>resource</c>, MUST be set together with this property.</b> A
    /// resource server that publishes "tokens for me carry this <c>aud</c>" and then does
    /// not check <c>aud</c> has published a claim it does not honour, and a token minted
    /// for a different resource server opens it (&#167;28.5 rule 2). Setting this without
    /// <see cref="ExpectedAudience"/> is refused at the first request-independent
    /// resolution of the AXIAM authentication/authorization singletons (middleware
    /// construction, policy-handler construction) &#8212; the invalid configuration is
    /// impossible to run, not merely discouraged.
    /// </para>
    /// </remarks>
    public string? ResourceMetadataUrl { get; set; }
}
