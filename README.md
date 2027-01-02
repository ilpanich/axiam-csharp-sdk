# Axiam.Sdk (C#)

[![CI](https://github.com/ilpanich/axiam-csharp-sdk/actions/workflows/sdk-ci-csharp.yml/badge.svg?branch=main)](https://github.com/ilpanich/axiam-csharp-sdk/actions/workflows/sdk-ci-csharp.yml)
[![Coverage Status](https://coveralls.io/repos/github/ilpanich/axiam-csharp-sdk/badge.svg?branch=main)](https://coveralls.io/github/ilpanich/axiam-csharp-sdk?branch=main)
[![NuGet Axiam.Sdk](https://img.shields.io/nuget/v/Axiam.Sdk.svg?label=NuGet%3A%20Axiam.Sdk)](https://www.nuget.org/packages/Axiam.Sdk)
[![NuGet Axiam.Sdk.AspNetCore](https://img.shields.io/nuget/v/Axiam.Sdk.AspNetCore.svg?label=NuGet%3A%20Axiam.Sdk.AspNetCore)](https://www.nuget.org/packages/Axiam.Sdk.AspNetCore)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Official C# client SDK for [AXIAM](https://github.com/ilpanich/axiam) — Access eXtended Identity and Authorization Management.

**Platform documentation:** <https://ilpanich.github.io/axiam/> — getting started, the authorization model, the OAuth2/OIDC surface, and the operations guides. This README covers the SDK; the site covers the server it talks to.

## Package identity

- **NuGet packages:** [`Axiam.Sdk`](https://www.nuget.org/packages/Axiam.Sdk) (core) and
  [`Axiam.Sdk.AspNetCore`](https://www.nuget.org/packages/Axiam.Sdk.AspNetCore) (ASP.NET Core middleware)
- **Source:** [github.com/ilpanich/axiam-csharp-sdk](https://github.com/ilpanich/axiam-csharp-sdk)
- **License:** Apache-2.0
- **Target frameworks:** `net10.0` and `net11.0` — see [Supported .NET versions](#supported-net-versions)
- **Versioning:** stable from 1.0.0 and follows [Semantic Versioning](https://semver.org/). A
  contract record may **add a member or widen a type with a minor bump** (a new optional property, a
  request member that becomes a plain `string?`), and the [changelog](CHANGELOG.md) names every such
  source-incompatible change with its migration; **a removal waits for 2.0.0**.

## Contract conformance

This SDK conforms to **contract 1.77** (§34.21): the management surface of 218 operations in 30
namespaces and the normative clauses that name it, with their tests, the vectors of
`conformance-vectors.json` among them. Two groups do not bind it: every UUID path parameter is a
`Guid`, so no other text reaches a path (`management_ids`), and it has no helper that parses a mailed
link (`mailed_links`). The changelog's Unreleased section lists what changes for a caller.

- **Batches.** `BatchCheckAsync` splits a list of more than 100 checks into requests of at most 100,
  sent in order; when one fails, the call fails. An `action` or `scope` over 256 bytes of UTF-8 is
  sent as it is and refused by the server.
- **Introspection.** `VerifyPossession` is `false` for a token that is not valid or active, whatever
  its `cnf`.

This SDK conforms to **contract 1.76** (§34.20): the management surface of 216 operations in 30
namespaces, with the `email_templates` namespace and `Privacy.GetOidcConsentClientAsync`, which need
**AXIAM 1.9.0** or later (see [What contract 1.76 changes](#what-contract-176-changes)).

This SDK conforms to **contract 1.75** (see the changelog for what it adds: a logout succeeds only on
`204`, the webhook header rules, `ClientIp` on a token exchange,
`Oauth2Clients.RevokeRegistrationTokenAsync` and managed provider links).

This SDK conforms to **contract 1.69**, to **contract 1.70 §6.2** (post-quantum key exchange; see [Post-quantum key exchange](#post-quantum-key-exchange-contractmd-62-contract-170)), to **contract 1.71 §34.15** (see below), to **contract 1.73 §6.3** (TLS 1.3 minimum; see [TLS 1.3 minimum](#tls-13-minimum-contractmd-63-contract-173)), and to **contract 1.74** (§5.2 rule 4 step-up, §27.16, §38 provider linking, §34.18; see [Linking a sign-in provider](#linking-a-sign-in-provider-contractmd-38-contract-174)): CONTRACT.md §1–§13 and §12.7, §14, §15, §17, §19, §20,
§21, §22, §23, §24, §25, §26, §27, §28 (including §6.1 mTLS client certificates and the §6.1 rules 6–10
mTLS device login, the §1.1 gRPC-only `get_user_info` operation, contract 1.3, and the §1.1.1 gRPC
`validate_token`/`introspect_token` operations, contract 1.51, the §12 OIDC/SSO relying-party
helpers, contract 1.4, the §13 webhook signature verifier, T-145, the §21 RFC 8705 `mtls_endpoint_aliases`
preference and PAR-only-client refusal, contract 1.40/1.43, the §20 UMA 2.0 Protection API
and ticket grant, contract 1.10, the §22 reactor runtime, contract 1.19, the §23 OPAQUE (RFC 9807)
login path, contract 1.26, the §24 WebAuthn relying-party layer, the §25 account-lifecycle
operations and §26 Pushed Authorization Requests, contract 1.28, §23.4 rule 7's `mode`-driven
password-login fallback, contract 1.29, the §5.2 rule 1 acting tenant, contract 1.51, the §10.1
rule 9 sender-constrained-token check, contract 1.51, and the §27 Management API — all 216
operations across 30 namespaces (207 across 29 before contract 1.76) with the §27.6 declarative layer, including the §27.6.1 resource
metadata, two-shape role bindings and service accounts, contract 1.51 — and the §28 MCP
resource-server helpers, contract 1.48), §28.12, §29, §30, §31, §32, §33 and §36, with §32.7 and §33.2
signed (the RFC 7592 client configuration operations, contract 1.53; the `directory`, `saml`,
`ssf` and `scim_targets` management namespaces, contracts 1.54–1.57; the SSF receiver helper,
contract 1.56; CIBA with the signed request form in PS256, ES256 and EdDSA, and §21.3.1's seventh
`mtls_endpoint_aliases` member, contract 1.58), read with the §34.2 clarifications (P1–P12, as
contract 1.60 amends them) and contract 1.60's §34.4 answers — among them §27.15's
`window_minutes`, `allow_sha1_signatures`, `idp_metadata_signing_cert_pem` and the
`federation.update_config` null rule, §31's `expected_updated_at`, the §12.1 refresh `scope`, the
four §21.5 revocation and introspection discovery members, §15.2 rule 9's actor token, the §19.1
`ssf_unjudged` event and the §6 hostname check under a custom CA. §35 is informative and needs no
SDK surface. Contract 1.61 (§34.5) is additive: `Certificate.UserId` (§27.11 rule 5) with
`CreateCertificateRequest.UserId` and `SignCertificateCsrRequest.UserId`, `SsfStreamInput.ExpectedUpdatedAt`
with the three meanings of `events_requested` on an update, which `SsfStream.ToInput()` honours (§32.2,
§32.3 rule 4); `CibaPendingList` (§33.3 rule 16) is a console surface no registry operation returns, so this
SDK has no model for it. Contract 1.62 (§34.6) adds the §36 `network` namespace (segments, reply profiles and
the tenant's `Session-Timeout` cap: twelve operations, also a §27.6.2 manifest namespace), a device client that
authenticates at both device-grant endpoints (§14.1), the change-taking form of an SSF stream
(`stream.ToInput(new SsfStreamChanges { ... })`, §32.2), and the request `user_id` as a plain `string?`
(§27.11 rule 5, source-breaking: see the changelog). Contract 1.63 (§34.7) changes one behaviour: no `axiam_*` session cookie and no `X-CSRF-Token` header goes to an `/oauth2/*` request, in either issuer form (§6.1 rule 11, §12.1 rule 3, §14.6), and `plan` refuses a profile `Update` that would carry an unknown `termination_action` or `service_type` the manifest does not state (§27.6.2 item 4). The SDK ships no helper that builds or signs an `AuditEventMessage` (its AMQP surface is a consumer), so the optional producer-side refusal of a reserved `tenants.` / `gdpr.` audit action (§8) has nothing to attach to; the server's refusal stands. This SDK generates no DPoP proofs, so the §21.7.4 key-lifetime rule does not apply. Contract 1.64 (§34.8) changes these behaviours: any `429` on a device-code poll is not terminal, and `DeviceLoginAsync` waits its `Retry-After` out (a minimum, capped at the `expires_in` deadline), counts it as one interval and does not raise the interval (§14.2 rule 9); a `5xx` on the poll is a transport failure whatever its body and is retried inside the poll under §16, never on a `429` (§14.2 rule 6); the `plan` refusal of an unknown open-enum value is a `ValidationError` that names the member and quotes the value this SDK kept (§27.6.2 item 4). Contract 1.65 (§34.9) adds §37 — native sign-in with a provider ID token (`LoginWithProviderIdTokenAsync`, with the `NativeNonce` helper and its `ProviderNonce` pair) — and the optional `IdpHint` input of `OidcBegin` (emitted as `axiam_idp_hint`) and `OidcParAsync` (pushed in the body), regenerates the §27 layer for `default_idp`, `refresh_reuse_response` and `native_login`, and confirms the §9 rule that a replayed refresh token now ends the session server-side by default (`OidcRefreshAsync` makes one wire call per burst and never presents a spent token again). **Server floor:** the federation-config admin calls (`federation.create_config`, `get_config`, `list_configs`, `update_config`) of this 1.2-line SDK need an AXIAM server **1.2.0 or later**: `FederationConfigResponse.NativeLogin` is required from 1.2.0, and a response from an older server fails to decode (the member is a required `init` property). `OidcParAsync` pushes the `axiam_idp_hint` the begin URL carries when its own `IdpHint` is unset; the argument wins (D-N36). `OAuthProtocolError.RetryAfter` is now public. Contract 1.66 (§34.10) adds no operation and changes no API: a federated sign-in is bound to the client that started it (§12.1 rule 12b) — `SsoStartAsync`, `SsoStartOauth2Async` and the SAML login set the `__Host-axiam_fed_bind` cookie and the completions refuse with `401` without it, so an application must start and complete one sign-in through the same `AxiamClient` (one §4 cookie jar); a loopback test confirms the jar carries it, and the optional `reauthenticate` start input (rule 12c) is not exposed. Contract 1.67 (§34.11) changes no operation of this SDK. Contract 1.68 (§34.12, security audit 2026-11-14, Wave 2) is the **1.4.0** release and **changes behaviour — read the [1.4.0 migration notes](CHANGELOG.md)**: the "Login with AXIAM" glue binds a callback to the browser that started it and follows only a same-origin `return_to` (§12.8); an unknown `kid` causes at most one JWKS re-fetch per 60 s window and the access-token path refuses a `typ` other than `at+jwt` and any `purpose` claim (§12.4 rule 2, §10.1 rules 10–12); `[Authorize(Roles = …)]` is decided by the `roles` claim alone (§11); and `AxiamAuthzRequester` is the new AMQP requester that verifies the now-signed `AuthzResponse` (§8). Contract 1.69 (§34.13, open issues #880, #881, #883) changes no operation: `VerifyLogoutTokenAsync` selects the key by the `kid` the server now puts on every back-channel logout token (a token with no `kid`, such as one from a server before 1.69, is refused as `unknown_kid`; §10.1 rules 10 and 11 stay off the logout and ID-token paths), `AxiamAuthzRequester` has no option to accept an unsigned response and requires a 1.68 server, and every discarded response logs the fixed event of §8 consumer obligation 4. Contract 1.71 (§34.15) adds `KeyAlgorithm.EcdsaP384` and `KeyAlgorithm.EcdsaP521` to the regenerated §27 layer: both are accepted by `ca_certificates.generate`, the signing-CA routes and `certificates.generate`, and `key_algorithm` on `CaCertificate`, `GeneratedCaCertificate`, `Certificate`, `GeneratedCertificate` and every list of them is decoded as an open enum like `CertificateType` (§27.13 rule 2): a value this SDK does not know decodes to `KeyAlgorithm.Unknown` and never fails the response (a C# enum has no carrier for the raw text, so it is not kept), and `Unknown` is written as the empty string, so it is never re-sent as a spelling the server used (§34.4 R-22). A PEM PKCS#8 ECDSA P-384 or P-521 key loads as a §6.1 client identity and is presented at the handshake, and a P-384 or P-521 server chain trusted through `CustomCaPem` verifies (see [mTLS / client certificates](#mtls--client-certificates-contractmd-61)). `EcdsaP384` is the value for a `Server` certificate a browser will validate: browsers refuse Ed25519 (as leaf or CA) and a P-521 TLS leaf. Nothing in contract 1.53–1.69 is carved out except what
this README says it declines: `webhooks` in the manifest, the `private_key_jwt` client assertion and DPoP
proof generation, and, for §11 (contract 1.68), the `require_scope` helper (`[AxiamScope(...)]`) and the
"no `roles` claim" versus "`roles: []`" distinction of rule 11b on the verified identity (see the
`[Authorize(Roles = …)]` section). Manifest pruning: not offered in any namespace (§27.10).

§12.7, §14, §15, §17, §19, §20, §21, §22, §23, §24, §25, §26, §27, §28, §28.12, §29, §30, §31, §32, §33, §36 and §37 are named rather than
folded into the range because they landed after this SDK already claimed §1–§13: widening the range silently would turn a
statement that was true when written into a different claim without anyone editing it.

§24.6b — the linked-API ceremony helper — is **deliberately absent**. A server or CLI runtime has no
authenticator, and §24.6b rule 2 forbids emulating one in software: a "credential" held in process
memory is not a second factor. §24.6a's JSON bridge is what a Blazor, MAUI or Uno front end uses
instead — see [WebAuthn / passkeys](#webauthn--passkeys-axiamsdkwebauthn-contractmd-24).

See [`CONTRACT.md`](CONTRACT.md) for the full cross-language behavioral contract.

### Contract 1.51 — what this SDK ships, and what it declines

| Contract 1.51 item | Status here |
|---|---|
| §1.1.1 `ValidateTokenAsync` / `IntrospectTokenAsync` (gRPC) | **Shipped**: `Grpc/TokenGrpcClient.cs`. Every response field, `Cnf` optional, `Status()` / `VerifyPossession()` for §10.3 rules 1–4 |
| §5.2 rule 1 acting tenant (SHOULD) | **Shipped**: `AxiamClient.ActingTenant(Guid)` / `ClearActingTenant()`. REST-only; gRPC acts on the token's tenant |
| §6.1 rules 6–10 `AuthenticateDeviceAsync()` | **Shipped**. Rule 7 is enforced as a runtime check (`AuthError`, zero wire calls) rather than in the type system — C# has no typestate short of splitting `AxiamClient` into two public types for the sake of one operation, which would ripple through every builder method |
| §10.1 rule 9 at the default verify entry point | **Shipped, as a fix** — see Breaking below: `JwksVerifier.VerifyAsync` / `AxiamAuthMiddleware` refuse a bound token without evidence; `VerifyWithProofsAsync` accepts it given the connection's certificate |
| §27.6.1 `ResourceSpec.Metadata` | **Shipped**, whole-object equality via `ManifestApi.JsonElementDeepEquals` |
| §27.6.1 two-shape role binding, `RoleBinding.Inherit` | **Shipped** on `GroupSpec`, `UserSpec` and `ServiceAccountSpec` |
| §27.6.1 `ServiceAccountSpec`, §27.5 rule 5 | **Shipped**; the one-time `client_secret` is on `StepOutcome.CreatedServiceAccount` |
| §27.13 `CertificateType.Server`, `SubjectAltName`, `inherit` on assignments | **Shipped** via the regenerated `Models/` surface; unrecognised enum values still decode to `Unknown` rather than throwing |
| §27.6.2 `network` in the manifest (contract 1.62) | **Shipped**: `NetworkPolicy`, `NetworkSegments`, `NetworkProfiles` on `ManagementManifest`; see [Declarative manifests](#declarative-manifests-contractmd-276) |
| §27.6 `webhooks` in the manifest | **Declined**: the contract names it without specifying a shape, and no consumer of this SDK has asked for it |

**The manifest, in §27.10's terms.** This SDK is in the full tier: resources (nested), scopes,
permissions, roles, role grants, groups, users, service accounts, resource metadata,
group/user/service-account role bindings in both shapes, and (contract 1.62) the `network` namespace.
`webhooks` is not implemented, and **this SDK has no pruning** for any namespace, so none exists for
`network` either: omission is never deletion (§27.6 rule 4).
`ManagementManifest.Builder()` — the same fluent builder this SDK has always shipped, extended
with `Resource(..., metadata:)`, `GroupRole`/`AssignRole`/`AssignServiceAccountRole`'s
`resourceKey`/`inherit` parameters, and `ServiceAccount`/`AssignServiceAccountRole` — is this SDK's
declarative form; there is no separate code-generation attribute to decline.

### §1–§13 conformance checklist

| § | Requirement | Where implemented |
|---|---|---|
| §1 | PascalCase method map (`Login`/`VerifyMfa`/`Refresh`/`Logout`/`CheckAccess`/`Can`/`BatchCheck`) | `AxiamClient.LoginAsync`/`VerifyMfaAsync`/`RefreshAsync`/`LogoutAsync`; `AuthzRestClient.CheckAccessAsync`/`CanAsync`/`BatchCheckAsync`; `Grpc/AxiamGrpcAuthzClient.CheckAccessAsync`/`BatchCheckAsync` |
| §1.1 | gRPC-only `GetUserInfoAsync` (`axiam.v1.UserInfoService/GetUserInfo`) — empty request, identity from the bearer token; returns typed `UserInfo { Sub, TenantId, OrgId, Email?, PreferredUsername? }` (scope-gated optionals); reuses the same channel/interceptor/refresh machinery as `CheckAccess`; no REST substitution | `Grpc/AxiamGrpcAuthzClient.GetUserInfoAsync`, `Grpc/UserInfo.cs` |
| §1.1.1 | gRPC-only `TokenGrpcClient.ValidateTokenAsync`/`IntrospectTokenAsync` — full response modelling including `CnfClaim`, `TokenStatusHelper` classifying `Inactive`/`Bearer`/`SenderConstrained`/`Unverifiable`, `VerifyPossession(PresentedProofs)` applying §10.1 rule 9/§10.3; no caller session, zero wire calls | `Grpc/TokenGrpcClient.cs`, exercised by `tests/Axiam.Sdk.Tests/TokenGrpcClientTests.cs` |
| §2 | `AuthError`/`AuthzError`/`NetworkError` taxonomy + HTTP/gRPC status mapping | `Core/ErrorMapper.cs`, `Core/AuthError.cs`, `Core/AuthzError.cs`, `Core/NetworkError.cs` |
| §3 | Non-browser CSRF: capture `X-CSRF-Token` response header, echo on state-changing requests | `Rest/AxiamHttpMessageHandler.cs` |
| §4 | Persistent cookie jar (a `CookieContainer` per client; `AxiamClient` sends and stores the cookies itself, so that a late answer of an earlier session stores nothing) | `Rest/AxiamHttpMessageHandler.cs`, `Rest/AxiamHttpClientFactory.cs` |
| §5 | Tenant is a required, non-optional constructor parameter | `AxiamClient`'s single public constructor (SC#1) |
| §6 | Strict TLS always on; only escape hatch is a `customCa` chain-trust callback — no bypass surface | `Rest/AxiamHttpClientFactory.CreatePrimaryHandler` (verified by the `TlsBypassGrepGateTests` xUnit test + a CI grep gate, SC#4) |
| §6.1 | Optional client-certificate / mutual-TLS (mTLS) identity (`ClientCertificatePem` + `ClientKeyPem`), applied to **both** REST and gRPC transports; strict server verification stays on (separate code path from §6) | `Options/AxiamClientOptions.ClientCertificatePem`/`ClientKeyPem` → `Rest/AxiamHttpClientFactory.CreatePrimaryHandler`/`ConfigureFactoryHandler` + `Grpc/AxiamGrpcChannel.Create` |
| §7 | `Sensitive<T>` struct redacting `ToString()`/JSON to `"[SENSITIVE]"` | `Core/Sensitive.cs` |
| §8 | AMQP HMAC-SHA256 verify-before-handler, constant-time compare, NEW-4 replay protection (`key_version`/`nonce`/`issued_at`), and the `AxiamAuthzRequester` that verifies the signed `AuthzResponse` (contract 1.68) | `Amqp/Hmac.cs`, `Amqp/AxiamAmqpConsumer.cs`, `Amqp/ReplayGuard.cs`; the signed-response requester (contract 1.68): `Amqp/AxiamAuthzRequester.cs` |
| §9 | `SemaphoreSlim(1,1)` single-flight refresh, one guard across REST + gRPC | `Auth/RefreshGuard.cs` (shared by `AxiamClient` and `Grpc/AuthInterceptor.cs`) |
| §10 | `app.UseMiddleware<AxiamAuthMiddleware>()` + `ClaimsPrincipal` injection + policy-based `[Authorize]` | `Axiam.Sdk.AspNetCore/AxiamAuthMiddleware.cs`, `AxiamPolicyHandler.cs`/`AxiamPolicyProvider.cs` |
| §10.1 | Complete minimum local-verification set: `EdDSA` or `ES384` signature, the algorithm from the key, **required** `exp`, honoured `nbf`, asserted `tenant_id`, conditional `iss`, **required** `aud` decision, `sub` and permission-token rules, named 60s clock skew, **rule 9** sender-constrained-token check at the default entry point — all fail-closed | `Auth/JwksVerifier.VerifyAsync`/`VerifyWithProofsAsync`/`ApplyClaimPolicy`, `Auth/SenderConstraintRule.cs`, exercised by `tests/Axiam.Sdk.Tests/Contract101LocalVerificationTests.cs` and `tests/Axiam.Sdk.Tests/Rule9EntryPointTests.cs` |
| §10.4 | Optional session-revocation feed poller — off by default, never on the request path once warm, never fails closed, only ever rejects, and never matches a token with no `sid` | `Auth/RevocationFeed.cs` + the `revocationFeed` argument to `Auth/JwksVerifier`, exercised by `tests/Axiam.Sdk.Tests/RevocationFeedTests.cs` |
| §11 | Declarative `[AxiamAccess(action, resource)]` authorization attribute with scope + route-param resolution; `require_auth`/`require_role` as framework-native `[Authorize]`/`[Authorize(Roles = ...)]` | `Axiam.Sdk.AspNetCore/AxiamAccessAttribute.cs`, `AxiamRequirement.cs`, `AxiamPolicyHandler.cs`/`AxiamPolicyProvider.cs` |
| §12 | OIDC/SSO relying-party helpers: `OidcDiscoverAsync`/`OidcBegin`/`OidcExchangeAsync`/`OidcRefreshAsync`/`LoginClientCredentialsAsync`/`IntrospectAsync`/`RevokeAsync`/`SsoStartAsync`/`SsoCompleteAsync`/`SsoProvidersAsync`/`SsoStartOauth2Async`/`SsoCompleteOauth2Async`/`SsoCompleteHandoffAsync`; `MapAxiamOidcLogin` ASP.NET Core glue | `AxiamClient.Oidc.cs`, `Auth/Oidc/*.cs`, `Axiam.Sdk.AspNetCore/OidcLoginEndpoints.cs` |
| §13 | Webhook signature verifier: `v1` (HMAC-SHA256) and `v2` (HMAC-SHA-512, covers the delivery id and event type, `RequireV2`), `CryptographicOperations.FixedTimeEquals` constant-time compare on decoded bytes, two-sided 300s default freshness tolerance, `TimeProvider` injection seam, fail-closed on malformed/tampered input | `Webhooks/AxiamWebhooks.cs`, `Webhooks/WebhookEvent.cs`, `Webhooks/WebhookVerificationException.cs` |
| §22 | Reactor runtime — AMQP extension actors: `ReactorServeAsync` consumes the **server-declared** queue, verifies each event under §8 v2 before the handler sees it, and signs the reply with the same tenant subkey. The reactor canonicalization differs from §8's in exactly one place (`hmac_signature` serialized as **`null`**, not omitted), proven byte-for-byte against the server-generated §22.13 vectors. §22.7's hot-path exclusion is asserted against the constant list. | `Reactor/ReactorProtocol.cs`, `Reactor/ReactorServer.cs`, `Reactor/ReactorEvents.cs`, `Reactor/ReactorDecision.cs`, `Reactor/ReactorEvent.cs`, `Reactor/ReactorServeOptions.cs` |

## Local token verification (CONTRACT.md §10.1)

`AxiamAuthMiddleware` verifies access tokens locally through one implementation,
`JwksVerifier.VerifyWithProofsAsync` — its actual entry point, built from the connection
evidence the ASP.NET Core host itself terminated TLS on — which applies the **complete**
§10.1 minimum local-verification set. Every rule fails closed — a required claim that is
absent, unparseable, or of the wrong JSON type is a rejection, never a skipped check.

| # | Claim | What the verifier does |
|---|---|---|
| 1 | signature | Verified against the org-wide JWKS with `alg` filtered to `EdDSA`/`ES384` **before** any `kid` lookup and then held to the algorithm of the JWK, so `alg: none` and HS-family confusion are rejected without ever consulting a key. |
| 2 | `exp` | **Required.** No `exp`, or one that is not a time, is rejected. An absent `exp` is a permanent credential, not an absent constraint. A time (`exp`, `nbf`, `iat`, on every token the SDK judges) is a JSON number from 0 to the year 9999; a fraction is rounded so that the token never lives longer, and `null` or a string is refused. |
| 3 | `nbf` | Honoured when present; an `nbf` in the future is rejected. An absent `nbf` is valid. |
| 4 | `tenant_id` | **Required and asserted** against the configured tenant. An absent claim — or an empty configured tenant — is rejected. The JWKS is organization-wide, so a valid signature alone never bounds a token to a tenant. |
| 5 | `iss` | Checked **only** when `ExpectedIssuer` is configured. Unset by default. |
| 6 | `aud` | **A guard must be told.** Set `ExpectedAudience` (or `ExpectedAudiences`, any of which will do), or `AcceptAnyTenantAudience` to admit any audience of the tenant. With neither, `AxiamAuthMiddleware` throws `ValidationError` while the pipeline is built and `VerifyAsync`/`VerifyWithProofsAsync` throw it before reading the token. A blank value, or a list with a blank member, counts as not set. The claim may be a string or an array. |
| 7 | clock skew | `JwksVerifier.ClockSkewLeeway` — a named 60-second constant applied to rules 2 and 3. Deliberately **not** operator-configurable. |
| 8 | subject of the decision | The guard decides on the caller's own credential and no other — a failure is a rejection, never a fall back to the SDK client's own session. |
| 9 | `cnf` sender-constrained token (**fixed in contract 1.51**) | `VerifyWithProofsAsync(token, tenantId, proofs, ...)` — the middleware's actual entry point — accepts a bound token given the connection's evidence, per the rule's table (`Auth/SenderConstraintRule.Verify`). `VerifyAsync(token, tenantId, ...)`, the plain overload a caller reaches for directly with no evidence parameter, applies rule 9 with **no evidence at all**, so it **refuses** any token carrying `cnf` (N1: a guard that cannot obtain transport evidence refuses every bound token). |
| 10 | `typ` (**contract 1.68**) | When the JOSE header carries `typ` it must be `at+jwt` (RFC 9068 §2.1), compared ASCII case-insensitively, with or without the `application/` prefix. `JWT`, `logout+jwt`, `secevent+jwt`, any `axiam-…+jwt` purpose type, a non-string `typ` and `typ: null` are refused — before any key lookup, so they cause no JWKS fetch either. A header with **no** `typ` is not refused by this rule. |
| 11 | `purpose` (**contract 1.68**) | A token whose claim set contains a `purpose` member — the MFA-challenge and WebAuthn-state tokens AXIAM signs with the access-token key — is refused, whatever its value (`null` included) and whatever `typ` says. Read from the verified payload itself. |
| 13 | `sub` | **Required**, a non-empty string. |
| 14 | `permissions` (a UMA permission token) | **Refused** unless `AcceptPermissionTokens` is set. An admitted one carries no roles, lists what it allows (`User.GetAxiamPermissions()`), and `[AxiamAccess]`/policy guards require the exact resource and action to be listed before asking the server. A bare `[Authorize]` admits it whatever it lists, so look yourself. |
| 12 | `kid` (**contract 1.68**) | **Required.** The key is selected by the header's `kid`; a token with no `kid` is refused and the verifier never falls back to "the only key in the set". An unknown `kid` causes **at most one** JWKS re-fetch per 60-second window (`JwksVerifier.UnknownKidRefetchCooldown`); further unknown `kid`s inside it are rejected from the cache with no network call (§12.4 rule 2). |

**`JwksCacheTtl` is clamped** (contract 1.69, §12.4 rule 2): a value above 300 s becomes 300 s (and one
`config_clamped` telemetry event is emitted when the client is constructed), and a zero or negative one becomes
the 300 s default rather than disabling the cache (which would re-fetch the JWKS for every token). A response's
`Cache-Control: max-age` is used only when no TTL is set (zero or negative), clamped to 300 s, silently.

**A failed refresh keeps the held keys for a bounded time** (contract 1.69, §12.4 rule 2, "Stale-if-error,
bounded"). The cache's age runs from the last *successful* fetch: a `200` with at least one key, or a `304` to the
conditional request (`If-None-Match`). A transport error, any other status, a body that is not a JWKS document and
an empty key set (`{"keys":[]}`) are failed refreshes: they never replace or empty the held keys and never move
the age. Held keys keep verifying until exactly TTL + 300 s after the last successful fetch; from then on every
token is refused until a fetch succeeds. An unknown-`kid` refresh that fails refuses that token, keeps the held
set, and never opens or extends that window; the failed attempt counts toward the 60-second re-fetch window.

**Rule 9 in practice.** Every §6.1 device token (`AuthenticateDeviceAsync`) is
certificate-bound, and a DPoP-bound token carries `cnf.jkt`. Before this fix,
`VerifyAsync` treated both as ordinary bearer tokens; now it refuses them, because it has
nothing to check the binding against. `AxiamAuthMiddleware` builds the evidence from the
connection the ASP.NET Core host itself terminated TLS on — **never from a header**,
since a header is exactly what an attacker without the private key can also send:

```csharp
// Axiam.Sdk.AspNetCore/AxiamAuthMiddleware.cs
var proofs = new PresentedProofs(
    certificateThumbprintS256: context.Connection.ClientCertificate is { } cert
        ? JwksVerifier.CertificateThumbprintS256(cert)
        : null,
    dpopThumbprint: null);
ClaimsPrincipal principal = await client.JwksVerifier
    .VerifyWithProofsAsync(token, tenantId, proofs, cancellationToken);
```

A deployment that never populates `HttpContext.Connection.ClientCertificate` — no
client-certificate listener configured on the Kestrel/IIS/reverse-proxy layer — refuses
every bound token, which is the fail-closed reading detail 3 requires: no evidence means
no possession proof, never an assumed pass. An **unbound** token (no `cnf` at all) is
unaffected by any of this. See [Breaking](CHANGELOG.md) in the changelog for what this
means for a caller who built a guard directly on `VerifyAsync`.

This SDK uses **no JWT library**: there is no `System.IdentityModel.Tokens.Jwt`,
`JwtSecurityTokenHandler`, or `TokenValidationParameters` anywhere in the dependency
graph (.NET ships no Ed25519 primitive, so JOSE processing is hand-rolled over
BouncyCastle). Every rule above is enforced explicitly rather than inherited from a
library default.

`iss` is conditional and unset by default. The audience is not: a guard states the one it accepts.
A service that serves people expects `axiam:user`, one that serves machines `axiam:m2m`:

```csharp
services.AddAxiamAspNetCore(options =>
{
    options.BaseUrl = new Uri("https://axiam.example.com");
    options.DefaultTenantId = "<tenant-uuid>";   // the UUID: tokens carry it, not the slug
    options.ExpectedAudience = "axiam:user";     // required (contract 1.75)
    options.ExpectedIssuer = "https://axiam.example.com"; // optional
});
services.AddControllers();
```

**Registration order does not matter** between `AddControllers()`, `AddAuthorization()` and
`AddAxiamAspNetCore`. What your application registered before it is kept:

- A policy registered under a name (`AddPolicy("documents:read", …)`, or by your own
  `IAuthorizationPolicyProvider`) wins; the SDK synthesizes a `resource:action` policy only where there is none.
  `[AxiamAccess]` is replaced only by a policy added to `AuthorizationOptions` under its exact name.
- Your `IAuthorizationMiddlewareResultHandler` runs for every success and for denials of your own policies;
  denials of AXIAM policies get the SDK's JSON answers.
- Your own `AxiamPolicyHandler`, or another `AuthorizationHandler<AxiamRequirement>`, replaces the default one.

A provider or result handler registered with `AddSingleton` *after* `AddAxiamAspNetCore` replaces the SDK's.

**Policy guards ask the server as your application**, about the request's user (`subject_id`), so the
`AxiamClient` the handler uses must be signed in as a service account whose role grants
`authz:check_as`. The client `AddAxiam` builds never signs in by itself; see
[`examples/Shared/ServiceAccountSession.cs`](examples/Shared/ServiceAccountSession.cs) for a certificate
sign-in that is renewed and fails closed.

## Declarative authorization helpers (CONTRACT.md §11)

`Axiam.Sdk.AspNetCore` ships a declarative, per-endpoint authorization attribute built
strictly on top of the §10 middleware — it never re-implements or bypasses JWKS
verification, the tenant check, or §3a CSRF; it only consumes the identity
`AxiamAuthMiddleware` already injected into `HttpContext.User`.

```csharp
using Axiam.Sdk.AspNetCore;
using Microsoft.AspNetCore.Mvc;

[ApiController]
[Route("api")]
public sealed class DocumentsController : ControllerBase
{
    // action = "read", resource type = "documents" (sent to CheckAccessAsync as
    // "documents:read", the server's own "resource:verb" convention). The resource
    // UUID is resolved from the "id" route value by default.
    [HttpGet("documents/{id:guid}")]
    [AxiamAccess("read", "documents")]
    public IActionResult GetDocument(Guid id) => Ok(new { id });

    // Scope + a non-default route parameter name.
    [HttpGet("teams/{teamId:guid}/documents")]
    [AxiamAccess("list", "documents", Scope = "team", ResourceRouteParam = "teamId")]
    public IActionResult ListTeamDocuments(Guid teamId) => Ok(new { teamId });
}
```

`[AxiamAccess(action, resource)]` is sugar over the existing
`[Authorize(Policy = "resource:action")]` mechanism (`AxiamPolicyProvider`/
`AxiamPolicyHandler`) — the legacy `"resource:action"` policy-string form remains
fully supported side by side with the new attribute.

Semantics (CONTRACT.md §11.2, identical to every other AXIAM SDK):

- **Runs strictly after authentication.** No verified identity in `HttpContext.User` →
  `401 authentication_failed`. The attribute never performs its own token extraction.
- **Subject propagation.** The check is made for the *request's* authenticated user
  (`subjectId` = the `user_id` claim `AxiamAuthMiddleware` injected), never for the
  shared `AxiamClient`'s own session.
- **Resource resolution.** The resource UUID is resolved from the route value named by
  `ResourceRouteParam` (default `"id"`). A missing or non-UUID route value is a
  **programming error** → `400 invalid_request` — never a silent allow, never a
  `Guid.Empty`/nil-UUID fallback.
- **Scope.** The optional `Scope` property is passed through to `CheckAccessAsync`
  verbatim.
- **Fail-closed on transport failure.** A `NetworkError` while calling the authz
  endpoint → `503 authz_unavailable` — deny, never allow, on a transport failure.
- **No decision caching.** Every check is a fresh `CheckAccessAsync` call, exactly like
  the legacy policy-string form.
- **Deny outcome.** `403 authorization_denied`.

`require_auth` and `require_role` are not new types in this SDK — they map directly
onto ASP.NET Core's own `[Authorize]` and `[Authorize(Roles = "admin,editor")]`.
`require_role` is a **local** check against the verified token's claims — it never calls
the AXIAM server, and it is documented here (as in every AXIAM SDK) as NOT a substitute
for the resource-level `[AxiamAccess(...)]` check above.

**`[Authorize(Roles = …)]` reads the token's `roles` claim, and nothing else** (CONTRACT.md §11.1,
contract 1.68; audit N15). `AxiamAuthMiddleware` emits one `ClaimTypes.Role` claim for each entry of
the verified token's `roles` array. It **never derives a role from `scope`**: an OAuth2 scope is what a
*client* asked for and the server bounded by the client's registration, not by what the user may do, so a
user whose token says `scope: "openid admin"` has no `admin` role. A token with **no** `roles` claim (or one
that is not an array) has no roles, and every `[Authorize(Roles = …)]` guard answers `403` — it fails closed.
**Your application must request the `roles` scope** (it carries the names of the caller's *global* roles in
the tenant, and is emitted only when the client requested it and is allowed it) for role guards to work at
all. This SDK has not mapped scopes to roles in any release; the rule is stated here because three sibling
SDKs did. Scope-based checks are not a role check: gate on `[AxiamAccess(...)]`, or read the verified `scope`
claim yourself from `JwksVerifier.VerifyAsync`.

The `roles` claim is a **snapshot** taken when the token was minted (§11.2 rule 11e): a role granted or revoked
afterwards is not reflected until the holder's next token, so a guard can be stale for at most one access-token
lifetime (15 minutes by default). Role names compare **exactly** — `roles: ["Admin"]` does not satisfy
`[Authorize(Roles = "admin")]` (ASP.NET Core's ordinal claim match; pinned by a test).

**Declined in this release (CONTRACT §11.1 / §11.2 rule 11b).** This SDK ships no `[AxiamScope(...)]` /
`require_scope` helper (a SHOULD where `require_role` ships), and the identity does not tell a token that has no
`roles` claim from one whose `roles` is `[]`: both yield a principal with no role claims. If you must tell them
apart, read the claim from `JwksVerifier.VerifyAsync`'s verified payload.

**Who the policy guards ask about.** Only the user `AxiamAuthMiddleware` verified in the same request: a
`user_id` claim of another scheme (a cookie sign-in, an external provider) is never sent to the server, and an
AXIAM policy on such a request is refused. A bare `[Authorize]` is ASP.NET Core's own check and admits **any**
authenticated principal, your cookie principal included; where only an AXIAM token may pass, require a policy
or test `User.Identity.AuthenticationType == "Axiam"`. Keep `UseAuthentication()` before
`AxiamAuthMiddleware`, or its default scheme replaces the verified identity.

**Guards on types (§11.2 rule 14).** `[Authorize]` and `[AxiamAccess]` on a controller, on a base
class at any depth, or on a method a controller overrides hold for the inheriting actions: ASP.NET
Core reads them so. The attributes cannot be put on an interface. One written on an interface
**member** compiles and is **not read** by ASP.NET Core, and neither is one on a class whose method
is mapped as a minimal-API handler: declare it on the controller, the action or the mapped delegate.

**Method override (§3).** The CSRF check is not skipped for a request that carries
`X-HTTP-Method-Override` or a form body, whatever `UseHttpMethodOverride` turned its method into.

**SignalR.** Put `[Authorize]` on the hub. An AXIAM policy on a hub **method** is always denied: a method
invocation carries no HTTP request to read the resource id from. The connection keeps the principal it was
opened with for as long as it lives, also after its token has expired or been revoked, so close long-lived
connections yourself where that matters.

## OIDC / SSO relying-party helpers (CONTRACT.md §12)

`Axiam.Sdk` ships the thirteen canonical §12 operations directly on the existing
`AxiamClient` (no separate client type) — "Login with AXIAM" via authorization-code +
PKCE, service-account login via `client_credentials`, token introspection/revocation, the
upstream-IdP federation pair, and — as of **contract 1.38** — the four public
"Sign in with X" entry points:

| Canonical operation | C# method |
|---|---|
| `oidc_discover` | `OidcDiscoverAsync` |
| `oidc_begin` | `OidcBegin` — **no `Async` suffix**: pure local computation, no network I/O (the one deliberate exception to the SDK's `*Async` naming rule) |
| `oidc_exchange` | `OidcExchangeAsync` |
| `oidc_refresh` | `OidcRefreshAsync` |
| `login_client_credentials` | `LoginClientCredentialsAsync` |
| `introspect` | `IntrospectAsync` |
| `revoke` | `RevokeAsync` |
| `sso_start` | `SsoStartAsync` |
| `sso_complete` | `SsoCompleteAsync` |
| `sso_providers` | `SsoProvidersAsync` |
| `sso_start_oauth2` | `SsoStartOauth2Async` |
| `sso_complete_oauth2` | `SsoCompleteOauth2Async` |
| `sso_complete_handoff` | `SsoCompleteHandoffAsync` |

All four take the `Async` suffix: every one performs network I/O, so the `OidcBegin`
exception does not extend to them.

```csharp
using Axiam.Sdk;
using Axiam.Sdk.Auth.Oidc;
using Axiam.Sdk.Options;

var baseUrl = new Uri("https://your-axiam-instance");
// The tenant UUID: the /oauth2 endpoints take it, and a client that never signs in cannot learn it
// from a slug.
using var client = new AxiamClient(baseUrl, "<tenant-uuid>", new AxiamClientOptions
{
    BaseUrl = baseUrl,
    TenantId = "<tenant-uuid>",
    // client_id/client_secret are CLIENT CONFIGURATION (CONTRACT.md §12.1) — never a
    // per-call argument. Omit OidcClientSecret for a public client.
    OidcClientId = "your-relying-party-client-id",
});

// 1. Fetch (and cache — §12.3 rule 6) the discovery document.
OidcConfiguration configuration = await client.OidcDiscoverAsync();

// 2. Build the authorization request — PURE LOCAL COMPUTATION, no network I/O.
//    The SDK stores NOTHING: persist State/Nonce/CodeVerifier yourself (your own
//    HTTP session, or the optional IOidcStateStore) and redirect the browser to Url.
AuthorizationRequest request = client.OidcBegin(configuration, new OidcBeginParams
{
    RedirectUri = "https://your-app/callback",
});
// redirect the browser to request.Url; stash request.State/Nonce/CodeVerifier

// 3. On the callback, exchange the code — validates the id_token in FULL (§12.4)
//    before returning; on any failure the whole token set is discarded (§12.4 rule 7).
OidcTokenSet tokens = await client.OidcExchangeAsync(new OidcExchangeParams
{
    Code = "<code from the callback query string>",
    CodeVerifier = request.CodeVerifier,   // the SAME Sensitive<string> from step 2
    RedirectUri = "https://your-app/callback",
    Nonce = request.Nonce,
});

// AccessToken/RefreshToken/IdToken are Sensitive<string> (§12.5) — Expose() is the
// documented §7-vs-§12 accessor: unlike the §1–§11 cookie-session surface, §12
// delivers tokens directly in the response body, so the caller must be able to read
// them back out to persist/forward/revoke them. ToString()/JSON serialization still
// always redact regardless.
string accessToken = tokens.AccessToken.Expose();
string? subject = tokens.IdClaims?.Sub;
```

**ASP.NET Core "Login with AXIAM" glue** — `Axiam.Sdk.AspNetCore` provides
`MapAxiamOidcLogin`, wiring the login-redirect and callback endpoints into the existing
minimal-API pipeline, backed by an `IOidcStateStore` (`MemoryOidcStateStore` by default,
registered by `AddAxiam`/`AddAxiamAspNetCore`) that links the two requests of the flow:

```csharp
using Axiam.Sdk.AspNetCore;

builder.Services.AddAxiamAspNetCore(options =>
{
    options.BaseUrl = new Uri("https://your-axiam-instance");
    options.DefaultTenantId = "<tenant-uuid>";
    options.ExpectedAudience = "axiam:user";
    options.OidcClientId = "your-relying-party-client-id";
});

var app = builder.Build();
// ...
app.MapAxiamOidcLogin("/login/axiam", "/login/axiam/callback", options =>
{
    options.RedirectUri = "https://your-app/login/axiam/callback";
    options.SuccessRedirect = "/dashboard";
    // options.TenantId = Guid.Parse("..."); // needed only when the client's tenant is a slug (§12.8
    //                                       // rule 5): without any tenant the login route fails.
    // The caller owns what a session means (§12 leaves this to the application) —
    // this is where you sign your OWN cookie / write your OWN session row.
    options.OnSuccessAsync = (context, tokens, entry, cancellationToken) =>
    {
        // e.g. context.Response.Cookies.Append("your_app_session", ...);
        return Task.CompletedTask;
    };
});
```

**Browser binding and `return_to` (CONTRACT.md §12.8, contract 1.68; audit C7 and C6).** The glue ties a
callback to the browser that called the login route, and follows only a same-origin `return_to`:

- The login route sets a random binding cookie — **`__Host-axiam_oidc_bind`**, 32 CSPRNG bytes base64url,
  `HttpOnly; Secure; SameSite=Lax; Path=/`, no `Domain`, `Max-Age=600` — and stores its SHA-256 on the
  state entry as `OidcStateEntry.BindingDigest`. A new value every login.
- The callback consumes the entry **first** (the `state` stays single-use whatever happens), then compares
  the presented cookie's digest in constant time. A missing cookie, an entry with no `BindingDigest` and a
  different digest all get the same `401 authentication_failed` as an unknown state, **without** exchanging
  the code and **without** calling `OnSuccessAsync`. Every callback response clears the cookie
  (`Max-Age=0`). `OnSuccessAsync` already receives the `HttpContext`, so create your session on it.
- On a plain-HTTP **loopback** `RedirectUri` (`http://localhost`, `127.0.0.1`, `[::1]`) a browser will not
  store a `Secure` cookie, so the glue uses `axiam_oidc_bind` without `Secure` there and **only** there; on
  any `https:` `RedirectUri`, and on plain HTTP to another host, it is the `__Host-` name (and on the latter
  the browser drops it, so the callback fails closed). There is no switch that selects the fallback elsewhere.
- The cookie is marked `IsEssential`, so ASP.NET Core's cookie-consent policy (`UseCookiePolicy` with
  `CheckConsentNeeded`) does not suppress it. A cookie policy that **forces `SameSite=Strict`**
  (`MinimumSameSitePolicy = SameSiteMode.Strict`) still breaks the sign-in: the callback is a cross-site
  top-level navigation and the browser then does not send the cookie, so every callback answers the uniform
  `401`. Keep `Lax` (or `None` on HTTPS) for this cookie.
- **Your `IOidcStateStore` must persist `BindingDigest` and return it unchanged**; a store that rebuilds
  entries from a fixed field list refuses every sign-in after the upgrade. Sign-ins in flight across the
  upgrade fail once and restart. Two logins started in one browser: the later one replaces the cookie.
- `return_to` is kept only when it starts with a single `/`, does not start with `//` or `/\`, and contains
  no backslash and no control character. Anything else is dropped at login and checked again before the
  redirect, and the flow falls back to `SuccessRedirect` or the JSON summary. `SuccessRedirect`, which you
  configure, still wins. To honour more (say, your other origins), set `options.AllowReturnTo = value =>
  allowedOrigins.Contains(new Uri(value, UriKind.Absolute).GetLeftPart(UriPartial.Authority))`; it is
  consulted at both points, only for a value the default rule refuses, and a predicate that throws accepts
  nothing. No predicate that accepts absolute URLs is built in. The `Location` header of the
  `302` carries the percent-encoded form of the destination, produced by the glue where it writes the header (you never
  encode, and your hooks see the raw value): characters outside the URL-safe set are UTF-8 percent-encoded (space `%20`,
  `é` `%C3%A9`, CR/LF `%0D%0A`), a `%` that already starts a well-formed `%XX` escape is kept and any other `%` becomes `%25`,
  a lone surrogate becomes U+FFFD, and `\` is kept. The result is pure ASCII, so a CR/LF in a value your predicate admitted
  cannot split the header.
- An exception from the store, `OnSuccessAsync` or the exchange is logged and answered `500 internal_error`
  with the clearing `Set-Cookie` and nothing else on the response (§12.8 rule 1d). That includes an
  `OperationCanceledException` that is not the client's own abort (an `HttpClient` or database timeout inside your
  hook); only a cancellation while `HttpContext.RequestAborted` is cancelled is left to the host. The headers the hook
  set before it threw, a cookie-authentication cookie included, are dropped (`Response.Clear()`). State the hook
  committed elsewhere (a server-side session, a database row) or a cookie it registered with `Response.OnStarting` is
  **not** undone, so do any check that can reject the user before you sign them in. This differs from the
  reference binding, which lets such errors propagate; here the callback answers itself because ASP.NET's
  exception handlers reset the response headers and would lose the clearing cookie. Consequently
  `UseExceptionHandler` and error pages do not see these exceptions (they are logged at Error).

Notes:

- **Caller owns all state (§12.3 rule 1).** `OidcBegin`/`OidcExchangeAsync` never store
  `state`/`nonce`/`code_verifier` anywhere — your own HTTP session (or `IOidcStateStore`
  for the ASP.NET Core glue) is the only place they live between the redirect and the
  callback. `MemoryOidcStateStore` is a single-process, 10-minute-TTL, single-use
  reference implementation, bounded at 10 000 entries (the oldest is evicted) — a multi-instance deployment needs a shared store (Redis, a
  database): implement `IOidcStateStore` directly.
- **An empty provider list is a success** (§12.1 note 9). An unknown organization, a known
  one with nothing configured, and a request naming no workspace at all *all* answer `200`
  with an empty array. `SsoProvidersAsync` returns every one of them as an ordinary result
  and never synthesises a not-found: the endpoint is deliberately shaped so it cannot be
  used to enumerate organization or tenant slugs, and telling the three apart client-side
  would rebuild that oracle. For the same reason it is the one federation operation that
  does **not** throw client-side when no workspace resolves — it sends the request. You
  learn you named the workspace wrongly at the start operations, where every failure is a
  uniform `401`.
- **`protocol` selects which start operation to call** (§12.1 note 10) — never
  `ProviderKind`, which is branding: `FederationProtocols.OidcConnect` → `SsoStartAsync`,
  `FederationProtocols.OAuth2` → `SsoStartOauth2Async`, `FederationProtocols.Saml` → the
  SAML login endpoint, which is not a §12 vocabulary operation. The server refuses a
  mismatch with `400` rather than accepting it silently, so a client that assumes OIDC
  fails on every GitHub button. An `OAuth2` provider also issues **no ID token**: the
  server authenticates by calling a configured userinfo endpoint, so there is no signature,
  no `nonce` and no `aud` — a distinction a UI rendering these buttons should make visible.
- **PKCE on the OAuth2 variant is server-side** (§12.1 note 11). `SsoStartOauth2Async`
  computes no verifier and sends no challenge; its absence is the contract.
- **A `400` from a start call is a configuration refusal** (§12.1 rule 12a). On the SAML and
  Apple flows the identity provider never validates the SPA `RedirectUri`, so the server
  confines it to its own issuer origin plus `AXIAM__AUTH__SSO_SPA_ORIGINS`. That refusal
  surfaces as `NetworkError` — §2's `400` row, the taxonomy's
  configuration/programming-error member, as distinct from the `AuthError` a `401` gets —
  and is not retried. Never build a `RedirectUri` out of anything the identity provider
  supplied.
- **A handoff code is single-use and lives 60 s** (§12.1 note 12).
  `SsoCompleteHandoffAsync` makes exactly one wire call, so a terminal `401` cannot become
  a retry by accident. `FederationHandoff.QueryParam` (`axiam_handoff`) and
  `FederationHandoff.CodeTtlSeconds` are exported for callers driving the browser hop.
- **Inheritance is resolved server-side** (§12.1 note 13). `FederationProvider.Inherited` is
  reported so an admin surface can show that a provider is not the tenant's to edit;
  nothing here computes it.
- **S256-only PKCE.** `"plain"` is never emitted, never accepted, and not configurable.
- **A discovery-advertised endpoint's own `tenant_id` is replaced, not doubled** (§12.3
  rule 4, contract 1.42). AXIAM now publishes `token_endpoint`, `revocation_endpoint`,
  `introspection_endpoint`, `device_authorization_endpoint`,
  `pushed_authorization_request_endpoint` and `authorization_endpoint` already carrying
  `?tenant_id=` whenever the discovery request named a tenant, or the deployment sets
  `oauth2_default_tenant_id`. The SDK drops the published copy and sets the resolved one,
  so exactly one reaches the wire; the resolved value wins, because it is the tenant the
  caller or the current session actually authenticated against. **Every other query
  parameter the endpoint carried is preserved** — RFC 6749 §3.1/§3.2 require a client to
  retain an endpoint's own query component. `userinfo_endpoint` and `jwks_uri` are never
  tenant-scoped by the server and are never rewritten here.
- **`OidcConfiguration` models a curated subset of the metadata document,** and the
  members it does model are nullable where an OP may legitimately omit them.
  `CodeChallengeMethodsSupported` and `TokenEndpointAuthSigningAlgValuesSupported`
  (contract 1.42) are nullable even though the server marks them required: RFC 8414
  defines no default for the first, so its **absence does not mean `S256`**
  (CONTRACT.md §21.5). Unknown members — `acr_values_supported`,
  `claims_parameter_supported`, `request_parameter_supported`,
  `dpop_signing_alg_values_supported` — are ignored on parse, never rejected.
- **`client_id` is client configuration** (`AxiamClientOptions.OidcClientId`), never a
  per-call argument — required before any §12 operation other than `OidcDiscoverAsync`.
- **`oidc_refresh` is distinct from `RefreshAsync`.** The §1 cookie/opaque-token session
  refresh and the §12 OAuth2 `refresh_token` grant are never merged, aliased, or made to
  fall back to one another.
- **`IntrospectAsync`/`LoginClientCredentialsAsync` require a confidential client**
  (`OidcClientSecret` configured) — a public client gets `AuthError`, client-side, with no
  wire call. `RevokeAsync` works for both: a public client sends its `client_id` alone.
- **`RevokeAsync` is idempotent** (RFC 7009): any `2xx`, including for a token the server
  has never seen, is success.
- **A `401` from `/oauth2/introspect`/`/oauth2/revoke` never triggers the §9 refresh
  guard** — a bad `client_secret` is not a session expiry.
- **`OAuthProtocolError`** (an RFC 6749 `OAuth2ErrorResponse` body) is a sub-type of
  `AuthError` — existing `catch (AuthError ex)` blocks keep working unchanged; it
  additionally exposes `Error`/`ErrorDescription`.
- **ID-token validation (§12.4)** checks `alg` (`EdDSA` or `ES384`, as the JWK says), signature (via the same
  JWKS verifier the §10 middleware uses), `iss`, `aud`/`azp`, `exp`/`iat`/`nbf` (±60s
  skew), and `nonce` (an empty expected nonce is refused before the code is spent). Any failure raises `AuthError` with a stable `Reason` — one of
  `invalid_alg`, `unknown_kid`, `invalid_signature`, `invalid_issuer`,
  `invalid_audience`, `token_expired`, `nonce_mismatch` — and discards the entire token
  set (no partial success). `OidcExchangeAsync` also refuses an answer that carries no ID token at all
  (`id_token_missing`), because nothing in it would then have been checked.

See [`examples/AspNetCoreSample`](examples/AspNetCoreSample) for a runnable
`MapAxiamOidcLogin` wiring and [`examples/Quickstart`](examples/Quickstart) for the
`LoginClientCredentialsAsync`/`IntrospectAsync`/`RevokeAsync` machine-to-machine flow.

## Native sign-in with a provider ID token (CONTRACT.md §37, contract 1.65)

A mobile or desktop app that uses Google, Apple or Facebook's *native* SDK holds an ID token the provider
signed for it and no authorization code. `LoginWithProviderIdTokenAsync` presents that token to AXIAM's
token endpoint (`grant_type=urn:axiam:params:oauth:grant-type:provider-id-token`) and returns the client's
ordinary `OidcTokenSet`. It is **not** token exchange (§15) and never falls back to it.

```csharp
// 1. A fresh pair. Give `Hashed` to the provider's SDK as ITS nonce; keep `Raw` for AXIAM only.
ProviderNonce nonce = AxiamClient.NativeNonce();            // local, synchronous, no network

string idToken = await MyGoogleSignIn.GetIdTokenAsync(nonce.Hashed);   // the provider's SDK, not ours

// 2. A public client (token_endpoint_auth_method none) sends client_id alone.
OidcTokenSet tokens = await client.LoginWithProviderIdTokenAsync(
    provider: "corp-google",                     // the provider's UUID or provider_slug, sent verbatim
    idToken: Sensitive<string>.Wrap(idToken),
    nonce: nonce.Raw,                            // the RAW nonce, never the hash
    scopes: new[] { "openid" });                 // omit for no scopes (and so no ID token)
```

- `provider` is a UUID or the operator's slug — **not** a kind name such as `google` unless the operator also
  chose it as the slug. It is never trimmed, case-folded or looked up.
- No scope is added for you: without `openid` the response carries no ID token and `IdClaims` is `null`. When
  it does, it is validated under §12.4 with the raw nonce as the expected nonce.
- **Never retried.** The provider's token is single-use across the deployment, so the call is sent once.
  `invalid_grant` is the server's one answer to every refusal of the token and is surfaced unrefined as
  `OAuthProtocolError`; recover with a **fresh** provider token and a **fresh** `NativeNonce()`. A
  `consent_required` answer has also spent the token.
- Neither the ID token nor the raw nonce is logged, stored or placed in an error. Hold the raw nonce only for the
  length of the attempt.
- The result is not adopted as the client's own credential (§37.2 rule 9); the method has no `adoptAsCredential`
  parameter. This SDK generates no DPoP
  proofs, so a DPoP-bound client sees the server's `401 invalid_client`.

### Choosing the provider — `IdpHint` (CONTRACT.md §12.1, §26.2 rule 8)

```csharp
AuthorizationRequest request = client.OidcBegin(config, new OidcBeginParams
{
    RedirectUri = "https://app.example/callback",
    IdpHint = "corp-okta",          // UUID, provider_slug or a branded kind name; emitted once as axiam_idp_hint
});

PushedAuthorizationRequest pushed = await client.OidcParAsync(new OidcParParams
{
    Request = request, RedirectUri = "https://app.example/callback",
    IdpHint = "corp-okta",          // under PAR the hint is pushed in the body, never on the redirect URL
});
```

The hint is validated for emptiness and length (at most 256 UTF-8 bytes) only; an unresolvable hint is ignored by
the server. There is no `kc_idp_hint` alias.

## Linking a sign-in provider (CONTRACT.md §38, contract 1.74)

Browser link operations (§38 row 1) sit on `AxiamClient` beside the §25 account operations:
`ListMyProviderLinksAsync`, `StartProviderLinkAsync`, `CompleteProviderLinkAsync`,
`UnlinkProviderAsync`. The administrator's invitation is `Users.InviteProviderLinkAsync` (§27).

- **Console sign-in only** (rule 9). A token minted for an OAuth2 client (§12, §14, §33, §37) is refused
  `AuthzError` (403); the SDK tries no other credential. An app that signed in with a provider ID token
  sends the user to the AXIAM console to link.
- **One client, one cookie jar** (rule 10). `StartProviderLinkAsync` sets the browser-binding cookie;
  call `CompleteProviderLinkAsync` on the same `AxiamClient`.
- **The SDK does not run the browser leg** (rule 11): it returns `AuthorizeUrl` and `State`, opens
  nothing, follows no redirect, makes no PKCE or nonce, and passes `redirectUri` verbatim.
- **No retry** on 400/401/403/409/429 (rule 12). `ListMyProviderLinksAsync` is refreshed and sent once more on a
  `401`, like any read; the three others are sent once. `AlreadyLinked: true` is a success. `Link.ExternalAccount` is always returned (rule 13).
- `current_password`, `invitation_token` and `code` are `Sensitive<string>`.
- Errors: 400 `ValidationError` (a `NetworkError`), 401 `AuthError`, 403 `AuthzError`, 404 `NotFoundError`,
  409 `ConflictError` (an `AuthzError`), 429 `NetworkError`.

§38.6 posture: **C#** — row 1 (browser link) MUST — implemented; row 3 (native link,
`link_provider_id_token`) MAY — not implemented; row 2 (`Users.InviteProviderLinkAsync`) MUST — implemented.

Also in 1.74: `MfaConfirmAsync` and `WebauthnRegisterFinishAsync` take an optional `currentPassword`
(omitted from the body when `null`); `Users.UpdateAsync` carries `UpdateUserRequest.CurrentPassword`;
`Users.DeleteMfaMethodAsync` and `Users.ResetMfaAsync` take an optional `currentPassword` and send
`{"current_password": ...}` only when given.

Contract 1.77: a directory account sends its directory password as `current_password` for every
factor, the first included. A change on an account that has a second factor needs its proof too:
without it the call fails with `SecondFactorRequired` (a sub-type of `AuthzError`; the sign-in is
kept). Repeat it with `LinkProof.Password(...)` or `LinkProof.StepUpToken(...)` and
`.WithSecondFactor(SecondFactorProof.Totp(...))`, or `SecondFactorProof.Webauthn(...)` with the
signed challenge of `WebauthnStepUpStartAsync`. The four factor changes take it through
`MfaConfirmWithProofAsync`, `WebauthnRegisterFinishWithProofAsync`,
`Users.DeleteMfaMethodWithProofAsync` and `Users.ResetMfaWithProofAsync`; the link operations take
the same `LinkProof`. An application with its own callback page passes `CallbackConfigId` and `Iss`
to the SSO completions, or `callbackConfigId` and `iss` to the two link completions.

Three identifiers are text, not UUIDs (contract 1.76): `Users.DeleteMfaMethodAsync` takes `"totp"` or a
credential's id, `Privacy.WithdrawScopeConsentAsync` a client id that may be a URL, and
`Privacy.DownloadExportAsync` the export token. Their `Guid` overloads are obsolete.

Three calls put a single-use secret in the URL (`PasswordResetContextAsync`, `Privacy.CancelDeleteAsync`,
`Privacy.DownloadExportAsync`). No SDK error shows it. If you run the SDK through `IHttpClientFactory`, its
logger writes request URLs: set the `System.Net.Http.HttpClient` log category to `Warning`.

`Privacy.CancelDeleteAsync`, `Platform.HealthAsync` and `Platform.ReadyAsync` need no session: the owner of an
account marked for deletion, who cannot sign in, cancels with a new client and the token of the mail.

Both exports return their content, byte for byte (§27.8):

```csharp
// Personal data. The link works once: store the bytes, and request a new export if the answer was lost.
byte[] personal = await client.Management.Privacy.DownloadExportAsync(token);
await File.WriteAllBytesAsync("export.json", personal);

// A large export can need a longer RequestTimeout: it covers the transfer.
// The audit trail as NDJSON, held in memory; tenants.delete asks for an export made in the last 6 hours.
byte[] trail = await client.Management.Tenants.ExportAuditAsync(tenantId);
await File.WriteAllBytesAsync("audit.ndjson", trail);
```

### Step-up, the choice of proof and link offers (contract 1.75)

The operations above are unchanged; these are added.

- **One proof, chosen by you.** `StartProviderLinkWithProofAsync` and `UnlinkProviderWithProofAsync` take a
  `LinkProof`: `LinkProof.Password(...)` or `LinkProof.StepUpToken(...)`. The SDK never picks one, keeps one or
  starts a step-up after a `403`.
- **Step-up.** `ListMyProviderLinksAsync` says how the account confirms a change (`StepUp`, per link
  `CanStepUp`, and `FirstPassword` when it cannot). An account without a password calls
  `StartProviderLinkStepUpAsync`, sends the browser to `AuthorizeUrl`, and passes `state` and `code` from the
  return to `CompleteProviderLinkStepUpAsync` on the same `AxiamClient`.
- **Errors.** A `403` is an `AuthzError` with `ErrorCode` `step_up_required` or `step_up_unavailable`,
  `ReasonCode` and `ServerMessage`. Whether an account without a password can set one by 'forgot password'
  depends on its providers. Show the server's message, or use `FirstPassword`; do not add advice of your own.
  What a person can do next depends on the reason code: `sign_in_too_old`, sign out at the provider
  and try again; `sign_in_time_missing` or `provider_cannot_prove_sign_in`, another linked provider
  or a password (set with an administrator's help); `managed_by_provider`, only an administrator. A
  step-up return may carry `error` instead of `code` (`another_identity`, `sign_in_time_missing`,
  `sign_in_too_old`, `provider_error` or the provider's own): an open set. A refused completion uses
  up its `state`, and a step-up start for an account that has a password is answered `400`.
- **Managed accounts.** `MyProviderLinks.Managed` is `true` when a provider manages the account: it
  changes none of its links itself, and the server says so with `403` `managed_by_provider`. Show the
  server's message and offer no other way. The SDK refuses nothing locally: an administrator's
  invitation still works.
- **Link offers.** A federation sign-in (`SsoCompleteAsync`, `SsoCompleteOauth2Async`,
  `SsoCompleteHandoffAsync`) whose address already has an account is still refused with `409`;
  `AuthzError.LinkOffer` may now carry an offer. `GetProviderLinkOfferAsync` describes it,
  `DeclineProviderLinkOfferAsync` deletes it and `AcceptProviderLinkOfferAsync` links it after an ordinary
  sign-in on the same `AxiamClient`, second factor included. An offer does not mean that the account has a
  password. The SDK never signs in, accepts or declines on its own. If your application has its own callback
  page instead (the SAML and Apple returns), read `axiam_link_offer` beside `error=account_exists`, comparing
  `state` first.

```csharp
Sensitive<string> offer;
try
{
    await client.SsoCompleteAsync(new SsoCompleteParams { State = state, Code = code });
    return;
}
catch (AuthzError refused) when (refused.LinkOffer is { } carried) // no offer: an ordinary refusal
{
    offer = carried;
}

ProviderLinkOffer who = await client.GetProviderLinkOfferAsync(offer);
// Show who.ProviderName and BOTH who.ExternalName and who.ExternalAccount before asking for a password.
await client.LoginAsync(who.Email, password); // and VerifyMfaAsync if asked
ProviderLinkResult linked = await client.AcceptProviderLinkOfferAsync(offer);
```

A `409` with `ReasonCode` `signed_in_to_another_account` leaves the offer valid: sign in with the other account
on the same `AxiamClient`. Do not call `LogoutAsync` first; it clears every cookie, the offer's browser binding
included. `link_offer_invalid` means the offer is gone: start the provider sign-in again.

## Supported .NET versions

Both published packages ship a `lib/` folder per target framework they declare:

| | Framework | Why this one |
|---|---|---|
| **Floor** | `net10.0` | LTS, supported through November 2028. |
| **Newest** | `net11.0` | STS, GA on 10 November 2026 and supported through November 2028 (the 24-month STS window, the same end date as .NET 10). |

> **`net8.0` was dropped.** .NET 8 goes out of support on 10 November 2026, so
> the `net8.0` leg was removed before that date and `net10.0` became the floor.
> An application still on .NET 8 can stay on the last release that shipped
> `lib/net8.0` (1.1.2) or retarget to .NET 10.

**The SDK is built and tested against every framework it declares.** In .NET
that is expressed by multi-targeting rather than a CI matrix: one `dotnet build`
produces a `lib/` folder per target framework, and `dotnet test` runs the
entire suite once per target framework. Every example builds for each of them
too, which is what proves the SDK is consumable from an application on either
end of the range.

`VersionPolicyTests` checks the declared floor against a table of .NET
end-of-support dates and turns red on the day it lapses, so dropping a leg is
a build failure rather than something to remember.

Nothing needs doing to consume the SDK from a newer runtime than you target:
NuGet enforces the *lower* bound at restore time and is silent about the upper
one, and a `lib/net10.0` assembly runs on a newer .NET under roll-forward
regardless. That silence is the reason `Axiam.Sdk.SupportedFrameworks` exists — it names
both ends so a preflight can report which you are actually on. See
[`examples/VersionCompatibility`](./examples/VersionCompatibility).

## Quickstart

```bash
dotnet add package Axiam.Sdk --version 1.1.2
dotnet add package Axiam.Sdk.AspNetCore --version 1.1.2   # optional — ASP.NET Core middleware + DI
```

```csharp
using Axiam.Sdk;
using Axiam.Sdk.Options;

// tenantId is a required, positional constructor argument (SC#1) — there is no
// overload or default that omits it (CONTRACT.md §5). login/refresh additionally
// require organization context — a tenant slug is only unique within an
// organization — so supply OrgSlug (or OrgId) via AxiamClientOptions; a login
// body without it is rejected with 400 "must provide org_id or org_slug"
// (CONTRACT.md §5.1).
var baseUrl = new Uri("https://your-axiam-instance");
using var client = new AxiamClient(baseUrl, "your-tenant-slug", new AxiamClientOptions
{
    BaseUrl = baseUrl,
    TenantId = "your-tenant-slug",
    OrgSlug = "your-org-slug",
});

var login = await client.LoginAsync("alice@example.com", "correct horse battery staple");
if (login.MfaRequired)
{
    login = await client.VerifyMfaAsync(login.ChallengeToken!.Value, totpCode: "123456");
}

bool canRead = await client.Authz.CanAsync("documents:read", documentId);
```

See [`examples/`](examples/) for a full runnable ASP.NET Core sample (middleware +
policy authorization, SC#3) and a console quickstart covering REST, gRPC, and
AMQP.

## Post-quantum key exchange (CONTRACT.md §6.2, contract 1.70)

Every TLS transport this SDK ships — REST, gRPC and AMQP, with or without a §6.1 client
certificate — offers the hybrid group **`X25519MLKEM768`** (ML-KEM-768 + X25519) as its **first**
key-exchange preference wherever the platform TLS stack has it, keeps X25519 as the fallback (with
its own key share beside the hybrid one, so a classical-only server answers without a
`HelloRetryRequest`) and P-256 in the list. It is **never required**: a server that does not pick
the hybrid group gets a classical handshake, and nothing fails. There is no "require post-quantum"
setting. This changes key exchange only; certificates, signatures and AXIAM's EdDSA JWTs stay
classical.

**How it is obtained — the runtime default, not a setting.** .NET has no API that sets the TLS
groups of a connection: neither `SslClientAuthenticationOptions` nor `SocketsHttpHandler` carries
one, and the runtime's OpenSSL shim never calls `SSL_CTX_set1_groups`. All three transports run over
`SslStream` (REST through the SDK's own `HttpClientHandler`, gRPC through `Grpc.Net.Client` on the
same handler, AMQP through `RabbitMQ.Client`), so each offers exactly what the platform TLS library
offers by default. On Linux that library is OpenSSL, whose default group list from **3.5** is
`X25519MLKEM768` first, then X25519, then P-256 and the rest. The SDK changes no process-global TLS
state to get there (§6.2 rule 3): no `ServicePointManager`, no `OPENSSL_CONF`, no `AppContext`
switch.

| Transport | TLS stack | Offers `X25519MLKEM768` first from | Below that floor |
|---|---|---|---|
| REST | `SslStream` (SDK-owned `HttpClientHandler`) | Linux: OpenSSL **3.5** as loaded by .NET 10+ (e.g. Debian 13, Ubuntu 25.10 and later) | classical key exchange (X25519 first), query reports `false`, nothing fails |
| gRPC | `SslStream` via `Grpc.Net.Client` (SDK-owned handler, HTTP/2) | same as REST | same as REST |
| AMQP | `SslStream` via `RabbitMQ.Client` 7 | same as REST | same as REST |

On **Windows** (SChannel) and **macOS** (Apple's stack) the SDK equally takes the platform default;
whether that includes the hybrid group depends on the OS release, and the capability query reports
what it actually is. Neither is exercised by the test suite. Ubuntu 24.04 (OpenSSL 3.0, the GitHub
`ubuntu-latest` runner) is below the floor: there every transport is classical and the query reports
`false`. A system-wide OpenSSL configuration that removes or reorders the group (a crypto policy, a
`Groups =` line in `openssl.cnf`) is honoured, and reflected by the query.

**The further hybrid groups (contract 1.75, §6.2 rules 7 and 8): declined.** The SDK does not
add `SecP256r1MLKEM768` or `SecP384r1MLKEM1024`, and offers no "prefer the strongest group" setting
(`prefer_strongest_kex`), **because .NET gives the SDK no per-connection key-exchange group list**:
`SslClientAuthenticationOptions` on .NET 10 and 11 has no such property (`CipherSuitesPolicy` selects
cipher suites only). By default the platform offers neither group either: a `ClientHello` captured
from .NET 10.0.16 and 11.0.1 over OpenSSL 3.5.5 listed `X25519MLKEM768`, X25519, P-256, X448, P-384,
P-521, ffdhe2048 and ffdhe3072. A peer limited to the NIST curves therefore gets a classical group.

A deployment that needs one can set it for the **whole process or host** (not per client) in the
OpenSSL configuration, with a `Groups =` line in the `system_default` section, in `openssl.cnf` or a
file named by `OPENSSL_CONF`. With
`Groups = SecP384r1MLKEM1024:X25519MLKEM768:X25519` the same two runtimes offered exactly that list.
The query below then reports `false`, since `X25519MLKEM768` is no longer first. Setting it is the
operator's choice, not the SDK's, and none of this is a claim of FIPS compliance or a FIPS mode.

**The capability query.** `client.PostQuantumKexAvailable` (and, without a client,
`PostQuantumKex.PostQuantumKexAvailable`) returns a `PostQuantumKexAvailability(Rest, Grpc, Amqp)`
record:

```csharp
using Axiam.Sdk.Core;

PostQuantumKexAvailability pq = client.PostQuantumKexAvailable;
logger.LogInformation("post-quantum kex: rest={Rest} grpc={Grpc} amqp={Amqp}", pq.Rest, pq.Grpc, pq.Amqp);
```

It is not a version table. Once per process the SDK starts a client handshake for each transport's
shape against an **in-memory** stream, captures the `ClientHello` the platform stack writes, and
reads its `supported_groups`: `true` means TLS 1.3 is offered, `X25519MLKEM768` (`0x11EC`) is the
first group and X25519 is still listed. Nothing touches the network. Anything it cannot establish
reads `false`.

**What the query speaks for.** The connections the SDK builds itself: `AxiamClient`'s REST handler,
the channel of `AxiamGrpcAuthzClient` / `TokenGrpcClient`, and the AMQP connection factories of
`AxiamAmqpConsumer`, `AxiamAuthzRequester` and `ReactorConnections.CreateConnectionFactory`. A
transport the caller supplies is the caller's, and the SDK neither modifies its TLS nor claims to
know what it offers: a `SocketsHttpHandler` composed by hand and registered through
`IHttpClientFactory` (`AxiamHttpClientFactory.ConfigureFactoryHandler` sets cookies, redirects and
the §6.1 identity on it, never its key exchange) and an already-open channel handed to
`ReactorServeOptions.Channel` are not covered by the query. An `AxiamClient` whose REST transport
the SDK did not build reports `Rest = false`.

**The negotiated group (§6.2 rule 5) is not exposed.** .NET's `SslStream` has no API that reports
the key-exchange group a connection negotiated (`NegotiatedCipherSuite` does not encode it under
TLS 1.3), so the SDK has nothing honest to return. Read it from the server side if you need it.

**Tests.** `Contract170PostQuantumKexTests` runs the three §6.2 tests per transport (REST, gRPC,
AMQP) against a test-only Go TLS 1.3 server (`tests/Axiam.Sdk.Tests/Fixtures/PqTlsServer`, built at
test time; Go ≥ 1.24) that accepts exactly one group, with a certificate minted in-test and trusted
through `CustomCaPem`: a hybrid-only server succeeds exactly when the query says `true` and fails
when it says `false`; an X25519-only server succeeds everywhere; and `ServicePointManager` and the
OpenSSL environment are unchanged afterwards. Without a Go toolchain only the server-backed parts
are skipped, with a message; CI installs Go and makes that skip a failure.

## `https` only, and what a custom CA does (CONTRACT.md §6, contract 1.77)

Every HTTP and gRPC address the SDK sends a request to is `https`: the base URL, the gRPC target, the
JWKS, feed and SSF addresses, and every endpoint a discovery document names. `http` is accepted only
for `localhost`, `127.0.0.0/8` and `[::1]`. There is no option that changes this. A configured address
is refused when the object is built, a discovered one before its first request, both with a
`ValidationError`. A `host:port` gRPC target is not an address with a scheme and is refused.

`CustomCaPem` **adds** its certificate to the system roots, on every transport. Host name checks and
the TLS 1.3 floor stay on. Where you hand a verifier or feed your own `HttpClient`, you answer for
that client's host name verification and TLS 1.3 floor.

With `ExpectedIssuer` set, a discovery document that names another issuer is refused before any of its
endpoints is used.

## TLS 1.3 minimum (CONTRACT.md §6.3, contract 1.73)

Every TLS connection the SDK builds sets **TLS 1.3 as its minimum protocol version**, per client and
never process-globally (no `ServicePointManager`, no `AppContext` switch). TLS 1.2 and older are never
offered, and there is no option that lowers the floor: a server, load balancer, ingress or AMQP broker
that offers only TLS 1.2 fails the handshake, surfaced as the transport's ordinary error
(`HttpRequestException` for REST and JWKS/discovery, an `RpcException` for gRPC, a connection failure
for AMQP).

| Transport | Where the floor is set |
|---|---|
| REST, including JWKS and discovery fetches and §6.1 mTLS | `HttpClientHandler.SslProtocols` on the SDK's primary handler, and `SslOptions.EnabledSslProtocols` on its write and `/oauth2/*` handlers |
| `IHttpClientFactory` alt path | `AxiamHttpClientFactory.ConfigureFactoryHandler` sets `SslOptions.EnabledSslProtocols` on the caller's `SocketsHttpHandler` |
| gRPC (`AxiamGrpcChannel`, `AxiamGrpcAuthzClient`, `TokenGrpcClient`) | the same primary handler as REST |
| AMQP (`AxiamAmqpConsumer`, `AxiamAuthzRequester`, `ReactorConnections.CreateConnectionFactory`) | `ConnectionFactory.Ssl.Version`; configure the broker with `ssl_options.versions.1 = tlsv1.3` |

**Floor enforced by the caller (§6.3 rule 4).** An already-open channel handed to
`ReactorServeOptions.Channel` was opened by the caller, and so was any `HttpClient` or handler the
caller builds without `ConfigureFactoryHandler`; the SDK does not configure their TLS. Open them with
TLS 1.3 as the minimum (for example through `ReactorConnections.CreateConnectionFactory`).

**Tests.** `Contract173Tls13FloorTests` runs every transport above (REST on each of its three
handlers, the factory alt path, gRPC and AMQP) against a local TLS 1.2-only server, which must refuse
the handshake with an unsupported-version error, and against a TLS 1.3 server, which must accept it,
trusting the server through `CustomCaPem`. They use the Go test server of the §6.2 tests and skip
under the same conditions.

## mTLS / client certificates (CONTRACT.md §6.1)

AXIAM authenticates IoT devices and service accounts by **mutual TLS**: the client
presents an X.509 identity certificate (signed by the tenant's organization CA) that the
server binds to a service account. Configure the client identity with a PEM certificate
chain plus a PEM private key (PKCS#8 or PKCS#1) via `AxiamClientOptions` — it is applied
to **both** the REST and gRPC transports of that same client instance:

```csharp
using Axiam.Sdk;
using Axiam.Sdk.Options;

var options = new AxiamClientOptions
{
    BaseUrl = new Uri("https://your-axiam-instance"),
    TenantId = "your-tenant-slug",
    OrgSlug = "your-org-slug",                                   // org context for login/refresh (§5.1)
    ClientCertificatePem = File.ReadAllBytes("device-cert.pem"), // PEM cert chain
    ClientKeyPem = File.ReadAllBytes("device-key.pem"),          // PEM private key (secret)
};

using var client = new AxiamClient(new Uri("https://your-axiam-instance"), "your-tenant-slug", options);
```

Notes:

- **Opt-in.** Omitting the certificate leaves the SDK's default bearer-cookie behavior
  unchanged. `ClientCertificatePem` and `ClientKeyPem` must be supplied **together** —
  providing exactly one throws `ArgumentException` at client construction.
- **Strict TLS preserved.** Presenting a client certificate never relaxes server
  verification; the client-cert code path is entirely separate from §6's server-trust
  handling and installs no permissive server-validation delegate.
- **Key secrecy (§7).** The private key is secret material — it is never logged,
  serialized, or exposed via a public getter beyond the options object it is set on.
- On `Axiam.Sdk.AspNetCore`, the same two properties exist on `AxiamOptions` and flow
  through to the shared `AxiamClient`.
- **ECDSA P-384 and P-521 (contract 1.71, §34.15 clauses d and e).** A PEM PKCS#8 ECDSA
  P-384 key (as `openssl genpkey -algorithm ec -pkeyopt ec_paramgen_curve:P-384` writes it, or as
  `certificates.generate` with `KeyAlgorithm.EcdsaP384` returns it) loads and is presented, and so
  does a P-521 key. .NET hands both to the platform TLS stack, which signs with either curve on
  Linux (OpenSSL), so no curve is refused at construction; the same stack verifies a P-384 or P-521
  server chain trusted through `CustomCaPem`. Both are covered by a loopback mutual-TLS test on Linux
  (`Contract171EcdsaTlsTests`: P-384 and P-521 client and server certificates under P-384 and P-521
  CAs, minted in-test with SHA-384 / SHA-512). Windows (SChannel) and macOS are not exercised by the test suite; there the platform stack's
  own curve support decides. Nothing process-global is touched: the identity and the trust anchor live on the
  client's own handler. For a `Server` certificate a browser will see, issue `EcdsaP384`.

### The mTLS device login (CONTRACT.md §6.1 rules 6–10, contract 1.51)

`AuthenticateDeviceAsync()` is `POST /api/v1/auth/device` with **no body** — the caller's
identity is entirely the certificate presented at the TLS handshake, configured exactly
as above:

```csharp
using AxiamClient client = new(baseUrl, "acme", new AxiamClientOptions
{
    ClientCertificatePem = File.ReadAllBytes("device-cert.pem"),
    ClientKeyPem = File.ReadAllBytes("device-key.pem"),
});

(AxiamClient device, DeviceToken token) = await client.AuthenticateDeviceAsync();
// device.Management... — a fresh handle carrying the device's bearer credential.
```

- **Unreachable without a certificate.** On a client built with neither
  `ClientCertificatePem` nor `ClientKeyPem`, this throws `AuthError` **before any request
  is sent** — a zero-wire-call guarantee a test pins (`AxiamHttpMessageHandlerTests`
  and `DeviceAuthTests`' `I4Twin`-suffixed cases assert it both ways: reachable only
  when a certificate is configured, unreachable otherwise).
- **Neither the login call nor the returned handle carries the original session.** The
  `POST /api/v1/auth/device` request itself runs over an anonymous transport that shares
  this client's certificate/CA/TLS configuration but none of its cookie jar or derived
  `Authorization` header, so an existing session's `axiam_access` cookie never reaches
  that request either — the server reads `axiam_access` before `Authorization`, so either
  one reaching the wire could evaluate the login against the earlier principal instead of
  the certificate presenting it. `DeviceToken.AccessToken` (a `Sensitive<string>`) is then
  adopted as a static `Authorization: Bearer` credential on a fresh `AxiamClient`, with its
  own new, empty cookie jar, never the caller's.
- **No refresh.** A `401` on the device-login call itself, or on any later call made
  through the returned handle, is surfaced as-is and never routed to the refresh guard —
  there is no refresh token to redeem. A `429` is a `NetworkError`, not an `AuthError`, and
  is not retried (§6.1 rule 10).
- **A malformed `200`** — one with no `access_token`, or a blank one — is refused with
  `NetworkError` and builds no handle; it is never adopted as an empty-string credential.
- **gRPC too.** `AxiamGrpcAuthzClient`/`TokenGrpcClient` built from the returned handle
  send the device token as `authorization` metadata on every call, exactly like the REST
  transport's `Authorization: Bearer`, and an `UNAUTHENTICATED` on it is likewise never
  routed through the refresh guard while the handle is still device-credentialed — it
  surfaces the server's own status/message, never the guard's. This is tracked live, not
  fixed at the moment the gRPC client was built: a gRPC client built from a device handle
  starts refreshing normally again the moment a later `LoginAsync()` on that same handle
  succeeds and releases the device credential (see "Held until replaced" below).
- **Held until replaced.** `LogoutAsync()` discards the device credential, sends nothing and succeeds: the
  token names no session at the server.
  Any later session-establishing call made ON the returned handle itself — `LoginAsync`,
  `VerifyMfaAsync`, `LoginOpaqueAsync`, `MfaSetupConfirmAsync`, a WebAuthn ceremony
  completion, or an SSO completion — replaces it **only once that call has actually
  succeeded**: a refused one (a rejected password, an invalid TOTP code, a failed SSO
  exchange) establishes no session, so it leaves the device credential exactly as it was,
  and the handle keeps working with it. `RefreshAsync` does not clear it (there is nothing
  to refresh a device credential with, so it is unaffected either way).
- Worked end to end, combined with the declarative manifest, in
  [`examples/DeviceMtlsProvisioning`](examples/DeviceMtlsProvisioning).

### RFC 8705 §5 `mtls_endpoint_aliases` (contract 1.40, CONTRACT.md §21.3 rule 2)

A TLS listener decides whether to ask for a client certificate during the handshake, before
it has seen a byte of HTTP, so "request one on `/oauth2/token` but not on
`/oauth2/authorize`" is not something a single listener can do. A deployment that wants both
runs two — and `mtls_endpoint_aliases` in the discovery document is how the second one is
named.

Once a client carries `ClientCertificatePem`, every request it makes presents that
certificate, so the §12 helpers **prefer the alias** over the top-level entry of the same
name wherever the document publishes one:

| Operation | Endpoint aliased |
|---|---|
| `OidcExchangeAsync`, `OidcRefreshAsync`, `LoginClientCredentialsAsync`, `DevicePollAsync`, `TokenExchangeAsync`, `UmaExchangeTicketAsync` | `token_endpoint` |
| `IntrospectAsync` | `introspection_endpoint` |
| `RevokeAsync` | `revocation_endpoint` |
| `DeviceAuthorizeAsync` | `device_authorization_endpoint` |
| `OidcParAsync` | `pushed_authorization_request_endpoint` |
| `CibaInitiateAsync` | `backchannel_authentication_endpoint` (the seventh alias, contract 1.58) |

Three things this deliberately does **not** do:

- **A null `MtlsEndpointAliases` is not an error.** It means "this deployment terminates
  mutual TLS on the issuer's own host", so the conventional endpoints keep being used. A
  deployment running `client_auth = optional` on one listener serves both populations there
  and correctly publishes nothing. The same holds one level in: every property of
  `MtlsEndpointAliases` is nullable, and an endpoint the object does not name falls back
  rather than failing the document.
- **No alias is ever synthesised.** Only the seven endpoints the contract lists can be aliased
  — never `authorization_endpoint`, `end_session_endpoint` or `jwks_uri`. The first two are
  front-channel and the third is public key material; sending a browser to an mTLS host
  raises a native certificate-chooser dialog most users cannot answer.
- **`Issuer` does not move.** It is an identifier, not an endpoint. §12.4 rule 3 still
  requires a token's `iss` to equal the document's `Issuer` by exact string comparison,
  including for a token minted at an alias endpoint — the expected issuer is never derived
  from the host that was called.

A client without a certificate keeps using the top-level endpoints even when the document
publishes aliases: the alias exists for the handshake, and there is no handshake to make.

#### An unusable alias is refused, never fallen back from (§21.3.1 vector C, contract 1.43)

A published alias that cannot carry a client certificate throws an `AuthError` naming the
member. It does **not** quietly fall back to the top-level endpoint.

Falling back looks like the safe answer and is the dangerous one. The caller asked to
authenticate with a certificate; the operator published something unusable; presenting the
certificate to the front-channel host authenticates nothing while appearing to work. A
refusal is loud, local to one endpoint, and fixable by the operator who caused it.

Two defects, each a refusal on its own:

- **Not an absolute URL.** A relative alias resolves against nothing the client holds, and
  the one base that might seem obvious — the issuer's host — is precisely the host the
  alias exists to name a different one from.
- **A scheme weaker than the endpoint it replaces.** An alias substitutes for exactly one
  top-level endpoint, so that is what it is compared against. `https` → `http` is a
  downgrade and mutual TLS over cleartext is a contradiction; `http` → `http` is a
  development deployment, which AXIAM's own `build_mtls_aliases` supports, and it is
  accepted.

It is an `AuthError` rather than a `NetworkError` deliberately. Nothing failed in transport,
and §16.3 retries `NetworkError` and only `NetworkError` — classifying this as one would
attempt a permanent, deterministic misconfiguration three times and then report it as
transient.

The check is scoped to the alias actually used, so a broken `userinfo_endpoint` leaves the
token endpoint working, and a client with no certificate never reads the member at all.

## The session-revocation feed (CONTRACT.md §10.4, contract 1.44, opt-in)

`JwksVerifier` proves a token was issued by this deployment and has not expired. It cannot
prove the session behind it still exists — so a logout, a role removal or an account
disable does not reach a token already in a caller's hands until that token expires, up to
fifteen minutes later. §10.2 records this, and its standing answer is to route the decision
through gRPC introspection, which is correct and costs a round trip **per request**.

A deployment may instead publish `GET /oauth2/revocations`: the base64url-unpadded SHA-256
of every session id revoked within the last access-token lifetime. Polling it narrows the
window to **one poll interval**, for one cacheable fetch per interval.

```csharp
// Over the client's own transport: its custom CA, TLS floor and URL rule.
var feed = new RevocationFeed(client) { Logger = logger };

var verifier = new JwksVerifier(
    httpClient,
    new Uri("https://axiam.example.com"),
    TimeSpan.FromMinutes(5),
    expectedIssuer: "https://axiam.example.com",
    expectedAudience: "axiam:user",
    revocationFeed: feed);   // omit this argument and nothing below happens at all
```

Five properties, each of which is a test in `tests/Axiam.Sdk.Tests/RevocationFeedTests.cs`:

| Rule | What it means here |
|---|---|
| **Default off** | The parameter is optional and defaults to `null`. Every existing call site compiles unchanged and fetches nothing — asserted by counting requests on the wire, not by reading a flag. |
| **Never on the request path** | `VerifyAsync` answers from the held set. A poll that is due runs in the background, one at a time; only the first fetch is waited for, at most 5 s. A revoked session is rejected *after one poll and not before*. |
| **Never fails closed** | Unreachable, non-`200`, unparseable, unknown `alg`, or more than `MaxEntries` entries — every one behaves exactly as no feed at all, and specifically **not** as an empty list, which would assert that nothing has been revoked. A failed poll leaves the last good set in place until it ages out, the document's `ttl` after the last good fetch. |
| **Only ever rejects** | Every §10.1 rule runs first and still decides. A token that fails one is rejected whatever the feed says, and the feed is not consulted — nor fetched — for it. |
| **No `sid`, never matched** | A client-credentials token, an RPT or a token exchange has no session behind it. There is no `jti` fallback: hashing `jti` would match nothing while looking like it worked. |

The poll interval defaults to 30 s and is **clamped** to a 15 s floor rather than refused, so
a caller who asks for something faster gets the fastest thing on offer. `RevocationFeed` is
safe for concurrent use; share one instance across verifiers and they poll once between
them.

This is a narrowing, not a control. It shortens the window in which a revoked session is
still accepted; it does not close it, and a deployment that does not publish the feed is
unaffected.

The poll honours `ETag`, `Cache-Control: max-age` and `Retry-After`. Three failed polls in a row
are reported once, and the next success once, to `Logger` and (with `new RevocationFeed(client)`)
to the telemetry hook as `RevocationFeedEvent`. A cancelled verification stops its own wait only.

## UMA 2.0 — protecting resources whose owner isn't the caller (CONTRACT.md §20)

For a resource server holding data that belongs to *users*: instead of answering an
unauthorized request with a bare 403, tell the caller where to go and get authority.

Registration and the ticket grant live on `AxiamClient` (`UmaRegisterResourceAsync` /
`UmaReadResourceAsync` / `UmaUpdateResourceAsync` / `UmaDeleteResourceAsync` /
`UmaListResourcesAsync`, `UmaRequestTicketAsync`, `UmaExchangeTicketAsync`). Every
Protection API call takes the **PAT** as an explicit first argument — a client-credentials
token carrying `uma_protection` (§20.2 rule 1) rather than the client's ambient session,
because that session is usually a *user* session and a minted ticket binds to a `client_id`.

The registered id **is** the AXIAM resource id, so UMA scopes are AXIAM actions: the same
grants — deny rules included — govern an RPT-carrying request and an ordinary one.

### Emitting the challenge from the §11 policy handler

```csharp
builder.Services.AddAxiamAspNetCore(options => { /* … */ });
builder.Services.AddAxiamUmaChallenge(
    new UmaChallenger("invoices", configuration.Issuer, pat));

// A denied [Authorize(Policy="invoices:read")] now answers 403 with
//   WWW-Authenticate: UMA realm="invoices", as_uri="…", ticket="…"
```

Opt-in, deliberately: minting on every denial by default would put a Protection API call —
and a live credential — behind every unauthorized request, which is a denial-of-service
amplifier pointed at your own authorization server. And a minting failure still denies
plainly, never a 503 and never an allow. The requested scope is the AXIAM **action**, so
the ticket asks for exactly the authority just refused.

The policy handler must be able to ask `/authz/check` (see "Local token verification" above), and to
take the permission token its challenge leads to, set `AcceptPermissionTokens = true`; it is refused
otherwise.

### Consuming it

`UmaChallenge.Parse(header)` parses and *stops there*. It does not exchange the ticket,
because the `as_uri` it names was chosen by the server that just refused you; auto-redeeming
would send the requesting party's token wherever a 403 pointed. The trust decision is the
caller's:

```csharp
UmaChallenge? challenge = UmaChallenge.Parse(header);
if (challenge?.Ticket is { } ticket && Trustworthy(challenge.AsUri))
{
    RequestingPartyToken rpt = await client.UmaExchangeTicketAsync(
        new UmaExchangeTicketParams(ticket, userToken));
}
```

`UmaExchangeTicketAsync` sends **one** request and never retries — the documented exception
to the §16 retry policy, because a ticket is consumed before the request is evaluated, so a
retry cannot succeed and under concurrency is exactly the double redemption to avoid. On
failure, obtain a *new* ticket.

Both halves run in [`examples/UmaResourceServer`](examples/UmaResourceServer) and
[`examples/UmaClient`](examples/UmaClient).

## MCP resource-server helpers (CONTRACT.md §28, RFC 9728 + RFC 6750)

The resource-server half of the Model Context Protocol authorization handshake:
publishing the RFC 9728 protected-resource metadata document that tells an MCP client
which AXIAM deployment guards this resource, and emitting the `WWW-Authenticate`
challenge that starts the client's discovery. AXIAM is the authorization server and
implements none of this — an application hosting an MCP server on top of this SDK is the
*resource server*, and §28 is its side.

**Opt-in and off by default.** With `AxiamOptions.ResourceMetadataUrl` unset,
`AxiamAuthMiddleware` and the policy-authorization surface are byte-for-byte what they
were before §28 existed: no `WWW-Authenticate` header on any response, no path exempted
from authentication.

```csharp
using Axiam.Sdk.Mcp;

ProtectedResourceMetadata metadata = AxiamMcp.ProtectedResourceMetadata(new ProtectedResourceMetadataOptions
{
    Resource = "https://mcp.example.com/mcp",
    AuthorizationServers = new[] { "https://axiam.example.com" },
    ScopesSupported = new[] { "mcp:read", "mcp:tools" },
});

builder.Services.AddAxiamAspNetCore(options =>
{
    options.BaseUrl = axiamBaseUrl;
    options.DefaultTenantId = "<tenant-uuid>";
    options.ExpectedAudience = metadata.Document.Resource;  // §28.5 rule 2: mandatory once set
    options.ResourceMetadataUrl = metadata.MetadataUrl;     // setting this is what turns §28 on
});

app.UseRouting();
app.UseMiddleware<AxiamAuthMiddleware>();
app.UseAuthorization();
app.ServeProtectedResourceMetadata(metadata);
// GET /.well-known/oauth-protected-resource/mcp — 200, unauthenticated, always.
```

**`ExpectedAudience` is mandatory once `ResourceMetadataUrl` is set, and the invalid
configuration is impossible to run rather than merely discouraged.** The refusal —
naming both options — happens while the ASP.NET Core pipeline is built (inside
`AxiamAuthMiddleware`'s and `AxiamPolicyHandler`'s own constructors), not on the first
request. A resource server that publishes "tokens for me carry this `aud`" and does not
check `aud` is opened by a token minted for a *different* resource server, which is the
confusion RFC 8707 exists to prevent.

Every 401 `AxiamAuthMiddleware` writes itself, and every 401 the framework's own
`[Authorize]` produces for a request this middleware let through unauthenticated, now
carries the challenge — no `error` parameter when the request carried no credential at
all, `error="invalid_token"` once one was presented and rejected. Expired, wrong tenant,
wrong audience, bad signature, an unsatisfiable `cnf`, a revoked `sid` — all of them are
`invalid_token`, indistinguishably; the challenge never says which, because every
distinction a 401 draws for an unauthenticated stranger is an oracle. One class of 403
gains a header, and only one: an `[AxiamAccess(action, resource) { Scope = "…" }]` (or
`"resource:action"` policy string) denial whose `reason_code` came back `no_grant`.
`denied_by_rule`, an absent or unrecognised reason code, and a denial from a route with no
`Scope` all carry none. Where a §20.3 `UmaChallenger` is also registered, its challenge
wins over §28's and exactly one `WWW-Authenticate` value is ever emitted for one 403.

`ServeProtectedResourceMetadata` registers the one `GET` route the document is derived to
live at (RFC 9728 §3.1 — the well-known prefix inserted between the resource's authority
and its path), served `200 application/json` with `Cache-Control: public, max-age=3600`
and `Access-Control-Allow-Origin: *`, reachable with **no credential of any kind**: where
the §10 guard is mounted globally (the normal `app.UseMiddleware<AxiamAuthMiddleware>()`
arrangement), that middleware separately exempts this exact path itself, derived from
`ResourceMetadataUrl` — so the route works whichever order the middleware and this call
are registered in, and even a request that happens to carry a stale or garbage bearer
token cannot 401 it.

`AxiamMcp.ProtectedResourceMetadata` and `AxiamMcp.BearerChallenge` are **pure, local
computation** — no network I/O, so neither the §16 retry policy nor the §9 single-flight
refresh guard applies, and neither touches the shared `AxiamClient`'s own session (there is
no `Async` suffix on either, for the same reason `OidcBegin` has none). The *client* half
of the handshake — parsing a challenge, fetching the document it points at, deciding
whether to trust the authorization server it names — is deliberately not in this contract
version, for the reason `UmaChallenge.Parse` stops at parsing (§20.3, above): acting on a
401 automatically would send a credential to whatever host it pointed at.

**§28 covers HTTP only, and this SDK has no server-side gRPC or AMQP guard for it to
extend.** `Axiam.Sdk`'s `Grpc` and `Amqp` namespaces are this SDK's *client* halves of
those transports — `AxiamGrpcAuthzClient` calls AXIAM's own `AuthorizationService`, and
`AxiamAmqpConsumer` verifies HMAC-signed messages AXIAM's own bus sends *to* this
application — neither authenticates an inbound call from an MCP client the way
`AxiamAuthMiddleware` does, so neither is the "guard that also covers gRPC" §28.5 rule 8
makes the optional `WWW-Authenticate` gRPC metadata attachment available to. AMQP has no
equivalent in any case (§28.5 rule 8): there is no client waiting on a response to
re-authorize with.

## Device authorization grant (CONTRACT.md §14)

RFC 8628 — signing in a device that cannot show a browser: a TV, a CLI, a headless
commissioning tool.

```csharp
OidcTokenSet tokens = await client.DeviceLoginAsync(new DeviceLoginParams(
    OnUserCode: authorization =>
    {
        // Called BEFORE the first poll, and awaited — a device rendering a QR code may
        // need a paint first. Display it however the device can; the SDK never prints it.
        Console.WriteLine($"visit {authorization.VerificationUri} and enter {authorization.UserCode}");
        return Task.CompletedTask;
    }));
```

`DeviceAuthorizeAsync` and `DevicePollAsync` are also public, for an application driving its
own loop. The polling rules are where implementations go wrong:

- **`slow_down` raises the interval permanently.** An SDK that backs off for one round and
  returns to the original interval will be told to slow down again, forever.
- **`access_denied` and `expired_token` stay distinct.** A human said no, versus nobody
  answered — the only information the device can act on.
- **Polling stops at `ExpiresIn`**, even if the server has not yet said `expired_token`.
- **A `5xx` mid-poll is not terminal.** A server restart must not lose a grant the user has
  already approved. A `5xx` is a transport failure whatever its body (status before body). With `RetryEnabled` (the
  default) it, or a transport failure, is retried inside the poll under §16 (at most three requests in all, never on a
  `429`, whose wait is the loop's); `DeviceLoginAsync` never serves a retry wait that would pass the `expires_in`
  deadline, and a single `DevicePollAsync` may therefore make up to three requests.

`DeviceCode` is `Sensitive<string>`; `UserCode` deliberately is not — it exists to be read
aloud, and wrapping it would defeat the one thing it is for.

**Client authentication (contract 1.62, §14.1).** Both endpoints authenticate the client by the method it
is registered for, and this SDK sends what the client was *configured* with, by the same rules as its
other token requests: a client built with `OidcClientSecret` sends `client_secret` in the **form body** at
`DeviceAuthorizeAsync` **and** at every poll — never `Authorization: Basic`, a `client_secret_basic`
registration included (§12.1 rule 3) — and a client configured with a certificate presents it on the
connection, on the mutual-TLS aliases of both endpoints. A client built with no secret is **public**: it
sends `client_id` and no credential, and is not refused client-side (the usual device cannot hold a
secret). The poll sends `client_id` every time. A `401` `invalid_client` from either call is an
`OAuthProtocolError` after one request — never retried and never entering the refresh guard. This SDK
has **no `private_key_jwt` client assertion** and **generates no DPoP proof** (§21.7.3), so it cannot drive
a client registered for either; the server's `401` is surfaced as given.

**`AdoptAsCredential` throws `NotSupportedException`**, exactly as
`LoginClientCredentialsAsync` does in this port: §14.3 rule 4 defers to the §12.1 adoption
MAY, and taking a second posture here would be the per-language improvisation the contract
exists to prevent.

## Token exchange (CONTRACT.md §15)

RFC 8693 — a service holding a user's token exchanging it for a *narrower* one before
calling the next service.

```csharp
ExchangedToken exchanged = await client.TokenExchangeAsync(new TokenExchangeParams(
    Sensitive<string>.Wrap(userToken),
    AxiamClient.AccessTokenType,        // required (§15.1), no default
    Scopes: new[] { "orders:read" },
    Audience: "orders-service"));
```

A **delegation** adds the acting party. The actor token is the same client's `client_credentials`
token (its `sub`, and so the issued token's `act.sub`, is the client's `client_id`):

```csharp
// Same client as the exchange: it authenticates both calls.
OidcTokenSet actor = await client.LoginClientCredentialsAsync(new LoginClientCredentialsParams());

ExchangedToken delegated = await client.TokenExchangeAsync(new TokenExchangeParams(
    Sensitive<string>.Wrap(userToken),
    AxiamClient.AccessTokenType,
    ActorToken: actor.AccessToken,      // issued to THIS client (§15.2 rule 9); never defaulted by the SDK
    Scopes: new[] { "orders:read" },
    Audience: "orders-service"));
```

Most of what this method does is refuse to be helpful:

- **No default `ActorToken`.** Passing `null` asks for *impersonation*; the SDK will not
  quietly substitute the client's own session token and turn that into a delegation.
- **A delegation names its actor, and the actor is this same client** (§15.2 rule 9). The
  `ActorToken` must have been issued to the exchanging client: obtain it with that client's own
  `client_credentials` grant and pass it yourself. A token issued to another client, a console
  sign-in or a service account's token is answered `invalid_request` — `actor_token was not
  issued to the exchanging client` — which surfaces as the `OAuthProtocolError` it is: one
  request, not retried, not turned into an impersonation, and not repaired with a token of the
  SDK's own.
- **No auto-narrowing after `invalid_scope`.** The server refuses rather than silently
  narrowing precisely so the caller finds out here.
- **`ClientIp` is your statement, not evidence** (§15.2 rule 11). Set it with an object initializer
  (`new TokenExchangeParams(...) { ClientIp = address }`) to the end user's address as your backend
  saw it (one IPv4 or IPv6 address, no port, no list); leave it `null` to send nothing. The server
  records it as `client_ip_unverified` and decides nothing from it. The SDK sends it as given, never
  fills it from a request header and does not log it. A server older than AXIAM 1.8.0 ignores it.
- **No refresh token, ever** — `ExchangedToken` has no such property. Re-run the exchange.
- **No adoption**, and no flag to enable it — a MUST NOT, where `LoginClientCredentialsAsync`
  adoption is a MAY.

### External-IdP subject tokens (CONTRACT.md §15.7)

The same method exchanges a token minted by a **trusted external IdP** — a partner's
Entra, Okta or Keycloak — for an AXIAM token scoped to what the resolved AXIAM user may
actually do. There is no separate operation:

```csharp
ExchangedToken exchanged = await client.TokenExchangeAsync(new TokenExchangeParams(
    Sensitive<string>.Wrap(partnerToken),
    SubjectTokenType: AxiamClient.JwtTokenType,   // required; named, never guessed
    Scopes: new[] { "read:orders" },
    Audience: "https://orders.internal"));
```

- **`SubjectTokenType` is yours to state, and is required** (§15.1). The SDK never decodes
  the subject token to pick it, and never overrides what you named. There is no default:
  omitting it does not compile, and `null`/blank is refused client-side with no wire call.
- **No actor token.** Delegation across a trust boundary is unsupported in v1; sending one
  is `invalid_request`, which the SDK will not work around by dropping it and re-sending.
- **One refusal is distinguishable.** `invalid_grant` whose `ErrorDescription` is `the
  subject token's issuer is not configured for token exchange` means *fix the AXIAM trust
  configuration*. Every other `invalid_grant` means *fix your token*, and is deliberately
  generic.
- **Forward the result as-is.** It carries an `ext_exchange` claim naming the partner
  issuer; never strip it, and never read it as an authorization input. It also cannot be
  exchanged again — exchanges do not compose.

The operator guide is `docs/api/federated-token-exchange.md`.

## Logout — RP-initiated and back-channel (CONTRACT.md §12.7)

`LogoutUrlAsync` builds the redirect; `VerifyLogoutTokenAsync` validates a token the OP
**pushed** to your back-channel endpoint.

```csharp
string url = await client.LogoutUrlAsync(new LogoutUrlParams(Sensitive<string>.Wrap(storedIdToken)));

// …and at your registered backchannel_logout_uri:
VerifiedLogoutToken verified = await client.VerifyLogoutTokenAsync(logoutToken);
if (verified.Sid is not null)
{
    EndSession(verified.Sid);   // that session ONLY
}
```

Without a valid `id_token_hint` for the browser's current session, AXIAM (1.9.0) asks the person
"Do you want to sign out?". They may stay signed in, so your `post_logout_redirect_uri` is not certain
to be called.

The verifier is where the security weight sits — the input arrives unsolicited and instructs
you to terminate a session. It checks the signature (same JWKS path and same algorithm and `kid`
discipline as §12.4: the key is selected by the header's `kid`, which the server puts on every logout token from
contract 1.69; a token with no `kid`, such as one from an older server, is refused as `unknown_kid`, and `typ`
(`logout+jwt`) is not checked here, nor are §10.1 rules 10 and 11), `iss`, `aud`, that `events` carries the back-channel-logout key (**the
only thing separating a logout token from an ID token**), that `nonce` is *absent* (its
presence is how an ID token gets replayed as one), that something is named, and freshness.
The time checks allow `OidcClockSkewSeconds` of drift: at most 60 seconds, and 60 when the
value is unset, zero or negative.

It returns `Sid`/`Sub`/`Jti` rather than a bare `bool`: you have to know *which* session to
end. **Dedup on `Jti` yourself** — delivery is at-least-once, so a valid token legitimately
arrives twice; the SDK has no durable store and an in-memory guard would silently drop a real
second logout after a restart.

## Decision reason codes (CONTRACT.md §11 rule 9)

`AccessDecision.ReasonCode` distinguishes `no_grant` ("ask an admin for access") from
`denied_by_rule` ("an admin has already decided") — opposite instructions to the person on the
other end, which is why the contract forbids collapsing them into a bare `false`.

`CheckAccessAsync` and `BatchCheckAsync` keep returning `bool`/`IReadOnlyList<bool>`: those
signatures predate the field and cannot carry it. **`CheckAccessDecisionAsync` and
`BatchCheckDecisionsAsync`** — on both the REST and gRPC clients — return the full decision.
`AxiamReasonCode` holds the three defined values as constants rather than an enum, so an
unrecognised code is surfaced verbatim and never changes `Allowed`.

## Webhook signature verification (CONTRACT.md §13)

An empty secret is refused (`WebhookVerificationException`), and so is an infinite `tolerance`; the AMQP
and reactor entry points refuse an empty signing key and an infinite skew (`ArgumentException`).

AXIAM signs every webhook delivery:

```
X-Axiam-Signature: t=<unix_seconds>,v1=<hex>,v2=<hex>
v1 = HMAC-SHA256(secret, "<t>.<raw_body>")
v2 = HMAC-SHA-512(secret, "axiam-webhook-v2\n<t>\n<X-Axiam-Delivery>\n<X-Axiam-Event>\n<raw_body>")
```

`v2` covers the delivery id and the event type; `v1` covers neither. After a secret change the server signs
with the new and the previous secret until the grace window ends, so a version may occur twice. Verify with
`Axiam.Sdk.Webhooks.AxiamWebhooks.Verify` before doing anything with the payload.

Pass the `X-Axiam-Delivery` and `X-Axiam-Event` headers. When your server is AXIAM 1.8.0 or later, switch on
`RequireV2`: without it, somebody who captured a delivery can strip the new signature and replay the body for
up to five minutes under another delivery id.

```csharp
using Axiam.Sdk.Core;
using Axiam.Sdk.Webhooks;

// ASP.NET Core minimal API receiver. EnableBuffering (or reading Request.Body directly,
// as below, before any model binder touches it) is required — the verifier needs the
// EXACT raw bytes that were received off the wire. Re-serializing a parsed JSON body
// changes key order/whitespace and breaks the signature.
app.MapPost("/webhooks/axiam", async (HttpRequest request) =>
{
    using var reader = new MemoryStream();
    await request.Body.CopyToAsync(reader);
    byte[] rawBody = reader.ToArray();

    Sensitive<string> webhookSecret = Sensitive<string>.Wrap(configuredWebhookSecret);

    WebhookEvent evt;
    try
    {
        evt = AxiamWebhooks.Verify(
            webhookSecret,
            request.Headers["X-Axiam-Signature"].ToString(),
            rawBody,
            new WebhookVerifyOptions
            {
                DeliveryId = request.Headers["X-Axiam-Delivery"], // null when absent
                EventType = request.Headers["X-Axiam-Event"],
                RequireV2 = true, // AXIAM 1.8.0 or later
            });
    }
    catch (WebhookVerificationException)
    {
        return Results.Unauthorized(); // invalid/stale/malformed signature — never inspect rawBody further
    }

    // Deduplicate on (this webhook, DeliveryId); DeliveryId is null unless v2 was verified.
    string? key = evt.DeliveryId is { } id ? $"orders-webhook:{id}" : null;
    if (key is null)
    {
        await HandleAsync(evt);
        return Results.Ok();
    }

    if (!await seen.TryClaimAsync(key, TimeSpan.FromSeconds(30))) // atomic set-if-absent, short lease
    {
        // Done: 2xx, without doing the work again. Still in progress: 503, so the server tries again.
        return await seen.IsDoneAsync(key) ? Results.Ok() : Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
    }

    try
    {
        await HandleAsync(evt);
        await seen.ExtendAsync(key, TimeSpan.FromHours(24));
        return Results.Ok();
    }
    catch
    {
        await seen.ReleaseAsync(key); // the retry must be able to claim it
        throw;
    }
});
```

**Deduplication.** The SDK ships no store; `seen` is yours. A key that is **done** is answered `2xx`
without doing the work again. One that is **in progress** is answered `503`, so the server tries
again. A **new** one is claimed atomically with a short lease, then the work is done, then the key is
marked done and kept at least as long as the webhook retries and never under 24 hours; release it when
the work fails. A `2xx` for a delivery still in progress loses the event if that work fails. The
server retries at most `retry_policy.max_retries` times (5 by default, possibly 0), so the lease must
be shorter than the retry time that remains.

Notes:

- **Raw body only.** `Verify` MUST receive the exact bytes AXIAM sent — never a
  re-serialized/re-parsed JSON round-trip, which changes key order/whitespace and breaks
  the MAC. In ASP.NET Core, either call `HttpRequest.EnableBuffering()` before any
  middleware/model binder reads the body, or read `Request.Body` directly (as above)
  ahead of MVC model binding.
- **Constant-time, decoded-bytes comparison.** Uses `HMACSHA256`/`HMACSHA512` plus
  `CryptographicOperations.FixedTimeEquals` over the *decoded* MAC bytes — never a hex-string `==`
  comparison, and a failed hex decode fails closed rather than throwing.
- **Two-sided freshness.** The default 300-second `tolerance` rejects a stale `t=` *and*
  a future-dated one (clock-skew abuse); pass a `TimeSpan` to override it, and a
  `TimeProvider` to make "now" deterministic in tests.
- **Fail closed and quiet.** Every failure — malformed header, neither `v1` nor `v2`, tampered body,
  wrong secret, timestamp outside tolerance — throws the single
  `WebhookVerificationException`, whose message never contains the expected signature;
  the secret is never logged.
- **Deduplication.** The SDK ships no store; `seen` above is yours (for example Redis `SET NX PX`). The key is
  the webhook plus `DeliveryId`, only from a result verified with `v2`. Claim it atomically with a short lease,
  do the work, then extend the key to at least 24 hours and at least as long as the webhook retries; release it
  on failure. Checking first and marking afterwards lets two concurrent copies both do the work. Never key on
  the signature, `t` or the body. With a `v1` result there is no safe key. Give each webhook its own secret.
- **Event type after `v1`.** `EventType` is then the string member `event` of the signed body, and AXIAM's user
  events have no such member, so expect none. Do not read the `X-Axiam-Event` header in its place: `v1` does not
  sign it, and somebody who captured a delivery could change it (for example `user.created` to `user.deleted`).
  Upgrade the server to AXIAM 1.8.0 first; then `v2` signs the type.

## AMQP and the minimal profile (CONTRACT.md §8)

A server running in the **minimal profile** (`AXIAM__AMQP__ENABLED=false`) reads no AMQP queue: it does
not consume `axiam.authz.request` or `axiam.audit.events`, whatever a broker holds. **A broker confirm
(a publisher confirm, or the broker's `basic.ack` of a publish) is not evidence that AXIAM saw a
message** — it means only that the broker accepted it, never that AXIAM decided the request or recorded
the event, and this SDK does not treat one as such. Against a minimal-profile server use REST or gRPC;
`GET /health` reports `profile: minimal` and lists `amqp_authz` and `amqp_audit_ingestion` under
`unavailable`.

### The authorization requester (CONTRACT.md §8, contract 1.68; audit N2)

`AxiamAuthzRequester` publishes a signed `AuthzRequest` on `axiam.authz.request` and accepts an answer
only when it verifies as the server's signed response to **that** request. It is new in 1.4.0 (this SDK had a
consumer and no requester), and it is an AMQP client of an **AMQP-enabled** server: a minimal-profile
server never answers, and a check then times out.

```csharp
// The tenant's AMQP subkey for key_version 2 — HKDF of the key the management API returns (§8).
await using AxiamAuthzRequester requester = await AxiamAuthzRequester.ConnectAsync(
    "amqps://broker.example:5671", tenantId, tenantSubkey);          // amqps:// only (§8b)

AmqpAuthzDecision decision = await requester.CheckAsync(subjectId, "documents:read", resourceId, scope: "confidential");
if (decision.Allowed) { /* ... */ }
else Console.WriteLine(decision.ReasonCode);                         // no_grant, denied_by_rule, tenant_suspended, ...
```

- **Private reply queue.** `reply_to` is a broker-named (`amq.gen-…`), exclusive, auto-delete, non-durable queue only
  this requester consumes; a name that is empty or starts with `axiam.` is refused. Where several services of a
  tenant use AMQP authorization this is a MUST (the contract's trust-boundary clause): a valid signature proves the
  answer came from a holder of the tenant's subkey, not from the server in particular.
- **Verify the received bytes, deliver the same bytes.** The HMAC-SHA256 is checked over the delivery with its
  trailing `hmac_signature` member cut out — never over a re-serialization — and the decision is decoded from those
  same bytes. The contract's four vectors (including vector 4, whose `reason` carries `& < > " é €`) verify byte for byte.
- **A response must** carry `allowed` as a JSON boolean and `tenant_id`, `nonce` and `hmac_signature` with the
  signature as the last member, with no duplicate or case-variant keys; verify under the subkey of **your own**
  tenant and the `key_version` you sent; and match `tenant_id`, `correlation_id` and `nonce` to one outstanding
  request, which is then retired. Anything else is nacked without requeue, logged as the security event below (never with a
  signature value), never an allow, and the check keeps waiting for the genuine answer until it times out
  (`TimeoutException`, default 10 s; `AxiamAuthzRequesterOptions.Timeout`).
- **Server version, and no unsigned responses.** The AMQP authorization requester requires an AXIAM server of 1.68 or
  later (contract 1.68). Such a server signs every authorization response with the tenant's AMQP subkey and answers on
  the requester's private `reply_to` queue. A server older than 1.68 ignores `reply_to` and answers, unsigned, only on the
  shared `axiam.authz.response` queue, which this requester never reads: against it every check times out. There is no
  option to accept unsigned responses (CONTRACT 1.69 §8): no AXIAM server sends one to a reply queue, so an unsigned
  response can only have been published by someone else, and it is discarded and logged. During a rolling upgrade from a
  pre-1.68 server, use REST or gRPC authorization until every replica runs 1.68 or later.
- **The discard event (§8 consumer obligation 4).** Each discarded response logs one warning on
  `AxiamAuthzRequesterOptions.Logger` with `timestamp` (RFC 3339 UTC), `exchange`, `routing_key` (your reply queue),
  `tenant_id` (your own tenant, never the one the response claims) and `reason`: `malformed`, `unsigned`, `signature`,
  `tenant` or `unknown_request`. No signature, nonce, correlation id or other body member is ever logged.
  The reason follows the contract's normative order: not one JSON object is `malformed`; no `hmac_signature` member is
  `unsigned`, whatever else is missing; a bad signature member, or `allowed`, `tenant_id`, `nonce` or `correlation_id`
  missing or ill-typed, is `malformed`; a failing HMAC is `signature`; a foreign tenant is `tenant`; no outstanding
  request is `unknown_request`. After the requester is closed, answers are nacked without requeue, not decoded and not
  logged.
- `correlation_id` and `nonce` are fresh CSPRNG UUIDs per request. A channel you opened yourself goes to
  `AxiamAuthzRequester.CreateAsync(channel, …)`, which does not close it on dispose; disposing the requester cancels its
  consumer, so the exclusive auto-delete reply queue is deleted while your channel lives on.

## Reactors — AMQP extension actors (CONTRACT.md §22)

A **reactor** is your process, subscribed to named hook events on the AXIAM AMQP bus, answering
allow / deny / mutate inside a timeout the server declared. It is AXIAM's answer to Zitadel Actions
and Keycloak SPIs, and the difference is the whole design: those load third-party code *into* the
authorization server, and this keeps it outside, reachable only through a signed reply schema the
server validates before it believes a word of it.

```csharp
using Axiam.Sdk.Core;
using Axiam.Sdk.Reactor;
using RabbitMQ.Client;

// §8b: build the factory through ReactorConnections and the transport rules hold by
// construction — amqps:// only, TLS on, no policy error tolerated, and no argument
// anywhere that turns any of that off. The second parameter is the broker's CA, for a
// privately issued certificate; pass null for a publicly issued one.
ConnectionFactory factory = ReactorConnections.CreateConnectionFactory(
    "amqps://broker.internal:5671",
    new X509Certificate2("/etc/axiam/broker-ca.pem"));
await using IConnection connection = await factory.CreateConnectionAsync();
await using IChannel channel = await connection.CreateChannelAsync();

await using ReactorServer server = await ReactorServer.ReactorServeAsync(new ReactorServeOptions
{
    Channel = channel,
    TenantId = tenantId,
    SigningKey = Sensitive<byte[]>.Wrap(subkey),   // §22.12 — a credential, never logged
    ReactorId = reactorId,                          // the queue is the server's; we only consume it
    Handler = (e, ct) => Task.FromResult(e.Event switch
    {
        ReactorEvents.TokenPreIssue =>
            ReactorDecision.Mutated(new Dictionary<string, string> { ["ext.department"] = "engineering" }),
        ReactorEvents.LoginPostAuth =>
            Embargoed(e) ? ReactorDecision.Denied("embargoed region") : ReactorDecision.Allowed(),
        _ => ReactorDecision.Allowed(),
    }),
});
```

### Transport security (§8b)

`ReactorServeOptions.Channel` takes an already-open channel, so the SDK cannot inspect how
it was opened. §8b's requirements used to live only in that property's doc comment — "its
connection MUST have been opened over `amqps://` with a trusted CA" — which meant a caller
who built a `ConnectionFactory` from an `amqp://` URI got a working reactor, no warning,
and signed-but-readable token decisions on the wire.

`ReactorConnections.CreateConnectionFactory` is the enforcing path:

| Parameter | Meaning |
|---|---|
| `amqpUri` | Must be `amqps://` (rules 1 and 5). Every other scheme is refused, and so is a URI that will not parse — a security check must fail closed on an input it cannot read. |
| `brokerCaCertificate` | The CA behind a privately issued broker certificate (rule 2 — the common in-cluster case). Added as an extra trust anchor; the OS store still applies. |
| `clientCertificate` | Mutual TLS (rule 3). A certificate without its private key is refused, rather than silently downgrading mTLS to ordinary TLS. |

`Ssl.AcceptablePolicyErrors` is pinned to `None` and `Ssl.ServerName` is taken from the URI
(a blank `ServerName` is how hostname verification quietly becomes nothing). There is no
verification-skip parameter under any name (rule 4), and no loopback exception — §8b rules
1 and 5 carry no host carve-out, and the AXIAM server is TLS-only.

`AxiamAmqpConsumer.StartAsync` enforces the same scheme rule for §8 consumers, and has an overload that
takes `brokerCaCertificate` and `clientCertificate` (the settings of `AxiamAuthzRequester.ConnectAsync`):

```csharp
using X509Certificate2 brokerCa = X509CertificateLoader.LoadCertificateFromFile("/etc/axiam/broker-ca.pem");
using X509Certificate2 identity = X509Certificate2.CreateFromPemFile("consumer.pem", "consumer.key");

await consumer.StartAsync(
    amqpUri, "axiam.audit.events", AmqpEventType.AuditEvent, tenantId, signingKey, HandleAsync,
    logger: null, replaySkew: null, brokerCa, identity);
```

### The event consumer is typed, and logs one event per discard (§8, contract 1.69; D-8, D-9, D-10)

```csharp
await consumer.StartAsync(amqpUri, "axiam.audit.events",
    AmqpEventType.AuditEvent,   // the ONE signed type this consumer consumes
    tenantId,                   // the consumer's OWN tenant: the tenant_id of every discard event
    signingKey, handler, logger);
```

- **One type per consumer.** A body with the layout of the *other* signed type (an `AuthzRequest` on an
  `AuditEvent` consumer, or the reverse) is refused as `malformed` before the HMAC is computed and never reaches the
  handler; so is every other tenant-signed shape. To consume both types, run two consumers. This changes the
  signature of `StartAsync` (`eventType` and `tenantId` are new, required, beside the key).
- **One warning per discard** with exactly `timestamp`, `exchange`, `routing_key`, `tenant_id` (always the
  configured one, never read from the body) and `reason`, one of `malformed`, `unsigned`, `signature`,
  `key_version`, `stale`, `replay` — the first that applies in §8 rule 4's order. Never a signature, nonce, key or
  body.
- **The body's tenant (contract 1.76).** A correctly signed message whose `tenant_id` is not the `tenantId` given to
  `StartAsync`, compared as UUIDs, is discarded as `malformed`: the handler never runs and its nonce is not spent.
  Every holder of the tenant's subkey can sign, so the signature alone does not show which tenant a message is for.
  A `tenantId` that is not a UUID is refused with `ArgumentException` before anything is connected.
- **No body escapes the consumer.** A body starting with a byte-order mark (or any byte but `{`) is refused as
  `malformed`, never stripped; nothing thrown while handling one delivery leaves the delivery loop. The
  `AxiamAuthzRequester` follows the same rule.

`ReactorServeOptions` still accepts any channel: enforcing at construction cannot
retroactively constrain a channel someone else opened.

### Binding handlers per event (§22.14)

The `switch` above is the shape every multi-event reactor grows, and its `_ =>` arm —
`ReactorDecision.Allowed()` — answers on behalf of code that never ran. That is the defect §22.10
rule 2 forbids the *runtime* from committing, relocated into your file where the rule does not reach
it: an operator who set `fail_closed` on the registration has it defeated there.

`ReactorHandlers` is §22.14's declarative form, and it uses the same attribute mechanism the §11
`[AxiamAccess]` helper already uses:

```csharp
public sealed class ClaimsReactor
{
    [OnReactorEvent(ReactorEvents.TokenPreIssue)]
    public Task<ReactorDecision> EnrichAsync(ReactorEvent e, CancellationToken ct) =>
        Task.FromResult(ReactorDecision.Mutated(new Dictionary<string, string>
        {
            ["ext.department"] = "engineering",
        }));

    [OnReactorEvent(ReactorEvents.LoginPostAuth)]
    public Task<ReactorDecision> ScreenAsync(ReactorEvent e, CancellationToken ct) =>
        Task.FromResult(Embargoed(e) ? ReactorDecision.Denied("embargoed region") : ReactorDecision.Allowed());
}

ReactorHandlers handlers = ReactorHandlers.Of(new ClaimsReactor());

await using ReactorServer server = await ReactorServer.ReactorServeAsync(new ReactorServeOptions
{
    Channel = channel,
    TenantId = tenantId,
    SigningKey = Sensitive<byte[]>.Wrap(subkey),
    ReactorId = reactorId,
    Handler = handlers.Handler(),
});
```

- **A misspelled event is refused when the attribute is read** — `ReactorHandlers` accepts only
  §22.5 registry names, which is also how it refuses the three hot-path operations §22.7 excludes:
  they are in no registry row. The message names the registry, never the exclusions.
- **An unbound event abstains** — the composed handler throws `UnboundReactorEventException`, and
  `ReactorServer` publishes **nothing** for a handler that threw, so the registration's
  `failure_policy` decides (§22.8) exactly as it decides a timeout. Never a synthesized `allow`.
- Binding the same event twice throws rather than silently overwriting, and `handlers.Events()`
  feeds `ReactorEvents.DefaultFailurePolicyFor` so you can see what an unreachable reactor costs
  before you go live.

Lambdas work too — `new ReactorHandlers().Bind(ReactorEvents.TokenPreIssue, fn)` — and both
spellings are governed by the same rules. It is pure sugar: `Handler()` returns exactly the
`ReactorHandler` `ReactorServer` already takes. It opens nothing, verifies nothing, signs nothing,
does not filter a patch, and a handler's own exception — thrown synchronously or carried on the
returned `Task` — reaches the runtime unchanged so nothing is published.

Register the reactor first — the queue it consumes is declared by the **server**, from a
`POST /api/v1/reactors` registration. See [`examples/Reactor`](examples/Reactor) for a runnable one
that enriches a token and screens a login.

### Both directions are signed

The server signs the event with the tenant's HKDF-derived AMQP subkey; this SDK signs the reply with
**the same** subkey. An unsigned or stale reply is not a weak reply — the server discards it as
though the reactor had never answered, and the registration's `failure_policy` takes over.

Everything is §8 v2 verbatim (same key derivation — `ReactorProtocol.DeriveTenantKey` if you hold the
master key rather than fetching the subkey from the management API — the same `ReplayGuard` this SDK
already uses for `AuthzRequest`/`AuditEventMessage`, the same constant-time HMAC-SHA256, the same
±300 s window applied in **both** directions, the same `key_version` floor of 2) with **one**
difference, and it is the one that costs an implementer a day if it is not stated: a reactor body is
signed with `hmac_signature` **present and set to `null`**, where `Amqp/Hmac.cs` *removes* it for
§8's own two message types. `Reactor/ReactorProtocol.cs` is the only place that rule lives, and it is
proven byte-for-byte against the server-generated §22.13 vectors — including the omission rules for
`reason`, `patch` and `require_mfa` (a reply serializing `"require_mfa": false` rather than omitting
it produces a different MAC).

Before your handler runs, the runtime rejects `key_version < 2`, verifies the MAC, checks freshness
in **both** directions, and checks the nonce. A runtime that hands an unverified payload to user code
has already lost.

### Five events, and what each may change

| Event | Mutable fields (the complete allow-list) | Default failure policy |
|---|---|---|
| `token.pre_issue` | **`ext.` namespace only** | `fail_open` |
| `login.post_auth` | — (veto, or `require_mfa`) | `fail_closed` |
| `user.pre_create` | `username`, `email`, `metadata.` namespace | `fail_closed` |
| `user.pre_update` | `username`, `email`, `metadata.` namespace | `fail_closed` |
| `grant.pre_assign` | — (veto only) | `fail_closed` |

An entry ending in `.` is a namespace prefix and needs at least one character after the dot:
`ext.department` and `ext.a.b.c` are in, and `ext.`, `ext`, `extra`, `external_id` and
`evil.ext.department` are not. No standard claim is reachable from `token.pre_issue`, because none of
them begins with `ext.` — a **correctly signed** reply setting `sub` is refused exactly as a forged
one is.

A registration naming no `failure_policy` inherits the **strictest** default among its events, in
either array order (`ReactorEvents.DefaultFailurePolicyFor`). A reactor registered for both
`token.pre_issue` and `login.post_auth` can veto a login, so it gets `fail_closed`.

### `authz.check` is not hookable, and never will be

`authz.check`, `authz.check_batch` and `token.introspect` are **absent** from
`ReactorEvents.Registry` and from every constant this SDK exposes — asserted by a test against the
reflected list, not documented by a comment. The reason is arithmetic, not policy: a reactor round
trip is milliseconds and the check path's budget is microseconds. Hooking it would not produce a
slower check, it would produce a different product.

This SDK also offers no interceptor, middleware hook or callback presenting itself as the reactor
equivalent for those operations. An application that needs external input on an authorization
decision writes a **deny grant**, which the engine evaluates in the hot path at hot-path cost.

### What the runtime will not do for you

- **It will not declare topology.** No `ExchangeDeclareAsync`, `QueueDeclareAsync` or
  `QueueBindAsync`, anywhere — asserted against the AMQP client's own recorded invocations. A reactor
  that can bind is a reactor that can bind itself to `*.token.pre_issue` and read another tenant's
  issuance events. `ReactorId` names your own queue and no other.
- **It will not synthesize an `Allowed()` for a handler that threw.** Throwing publishes *nothing*,
  and the operator's `failure_policy` decides what that costs. Answering `allow` on your behalf would
  defeat a `fail_closed` setting from inside the library.
- **It will not filter your patch.** A forbidden key goes on the wire as written and the server
  refuses the whole patch. Trimming it silently would leave you believing a field was set when it was
  dropped. (`ReactorEventSpec.PatchFieldAllowed` is there so you can check a key *before* writing the
  handler — never to filter one afterwards.)
- **It will not reply late.** When your handler returns after `ReactorEvent.TimeoutMs` has elapsed,
  the reply is abandoned — the server stopped listening, and publishing anyway only adds load.
  Consult `ReactorEvent.Remaining(now)` and shed load rather than push on.
- **It will not retry a reply (§16).** A correlation is single-use and a late reply is discarded; the
  recovery mechanism for an unanswered dispatch is the server-side `failure_policy`, not a resend.
  Connection recovery is `RabbitMQ.Client`'s, left on.

`DisposeAsync` is §18-deterministic: it cancels the consumer so no new delivery starts, drains what
is in flight up to `ShutdownGrace`, is idempotent, and leaves your channel and connection open — you
own those. §19 telemetry emits one `RequestStartEvent`/`RequestEndEvent` pair per dispatch with the
event name as the path template — a closed set of five values, so it cannot become a cardinality
bomb.

### Listeners

`mode: "listen"` is fire-and-forget observation: the server never waits and never reads a reply. Set
`Listener` instead of `Handler` — its delegate returns a plain `Task`, so a listener *cannot* publish
a reply rather than merely being told not to. Write it idempotently: a redelivery after a broker
hiccup is normal.

### Logging

The signing key is a credential and is wrapped in `Sensitive<byte[]>` — never logged at any level,
never in a reconnect diagnostic. The `payload`, `patch`, `reason` and `decision` are **not** secrets
and stay readable (a handler that cannot inspect the event cannot decide anything), but they are
tenant business data: this SDK never logs the payload, and neither should you at `Information` level.
The `nonce`, `correlation_id` and `hmac_signature` are not secrets and may be logged for correlation.

## OPAQUE (`Axiam.Sdk.Opaque`, CONTRACT.md §23)

`LoginOpaqueAsync` proves the password to the server without the password — or anything from
which it can be cheaply recovered — ever crossing the wire. The server stores a **registration
record** sealed under a tenant-wide oblivious PRF seed, and what travels is a blinded group
element and a MAC, neither useful without both.

```csharp
char[] password = ReadPassword();
try
{
    LoginResult result = await client.LoginOpaqueAsync("alice", password);
}
finally
{
    Array.Clear(password);
}
```

It takes the same arguments as `LoginAsync` and returns the same `LoginResult`, MFA branch
included, so switching a tenant to OPAQUE needs no change to how the result is handled. A
runnable example, including the fallback and the enrolment call, is in
[`examples/OpaqueLogin`](examples/OpaqueLogin).

Unlike the SRP-6a it replaces, there is no separate server-proof step and nothing has been
dropped: RFC 9807's AKE authenticates the server during the handshake, so opening `KE2` **is**
the proof that it holds the record. The old contract had to mandate an `M2` check in capitals
because skipping it kept only half the protocol; there is now nothing to skip.

### The protocol is not implemented here

CONTRACT.md §23.1 forbids an SDK from writing its own OPAQUE. SRP-6a was arithmetic every
language can express, which is why `Axiam.Sdk.Srp` existed at ~670 lines of modular
exponentiation. OPAQUE is not: it needs an oblivious PRF, `hash_to_curve`,
`expand_message_xmd`, an envelope construction and a three-message AKE, and eleven independent
implementations of that is eleven chances to be subtly and silently wrong in a way that still
interoperates until it does not.

`Axiam.Sdk.Opaque` therefore contains **no cryptography**. It is a P/Invoke binding to
`libaxiam_opaque_ffi`, the same implementation the AXIAM server links, plus the ownership
bookkeeping a binding has to get right.

### Installing

Nothing to add to your `.csproj` — .NET's own P/Invoke needs no package. What you do need is
the shared library: a Rust `cdylib` published as a per-platform asset on the
[axiam release page](https://github.com/ilpanich/axiam/releases), not a NuGet package, because
there is no cross-language registry to put it on.

Put it alongside the application (in `AppContext.BaseDirectory`), or point at it by **absolute**
path:

```bash
export AXIAM_OPAQUE_LIBRARY=/opt/axiam/libaxiam_opaque_ffi.so
```

- `AXIAM_OPAQUE_LIBRARY`, when set, is the only candidate; a relative value is refused on every
  platform (it would resolve against the working directory).
- **macOS and Windows:** otherwise only the library in the application directory, loaded by
  absolute path (on Windows with `LOAD_LIBRARY_SEARCH_DEFAULT_DIRS | LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR`
  for its dependencies). The SDK never hands the request back to .NET's default probing there,
  whose last step passes the bare name to `dlopen` / `LoadLibraryEx` — a search that may consult
  the working directory.
- **Linux:** otherwise .NET's default native-library probing. Its search does not include the
  working directory, with two caveats: an **empty or relative element in `LD_LIBRARY_PATH`**
  (`a::b`, a leading or trailing `:`, `lib`) is read against it, so the SDK **refuses** default
  probing then — OPAQUE is unavailable (`DllNotFoundException` internally) until you fix
  `LD_LIBRARY_PATH` or set `AXIAM_OPAQUE_LIBRARY`; and a **relative `DT_RUNPATH` / `DT_RPATH`** in
  the host is outside the SDK's control.

Ask before you need it:

```csharp
LoginResult result = client.OpaqueAvailable()
    ? await client.LoginOpaqueAsync(user, password)
    : await client.LoginAsync(user, new string(password));
```

Unlike the `SrpAvailable()` it replaces — hard-coded `true` on .NET because `BigInteger` and
BouncyCastle are always there — this can genuinely answer `false`. It reports rather than
throwing, so an application chooses the password path up front instead of discovering the gap
mid-exchange. It also *calls into* the library rather than merely finding it: a .NET P/Invoke
does not resolve until first use, so a probe that only located the file would report "present"
and then throw at login.

### What this buys, and what it does not

OPAQUE closes holes TLS 1.3 does not:

- a TLS-terminating reverse proxy, ingress controller, CDN or service mesh sees every plaintext
  password today; under OPAQUE it sees `KE1` and `KE3`;
- an accidental request-body log, a heap dump or a crash reporter can no longer capture a
  plaintext password, because the server never has one;
- **a stolen record database is not offline-crackable on its own.** This is the substantive
  gain over SRP: cracking a record also requires the tenant's OPRF seed, which is AES-256-GCM
  encrypted at rest under a key the database does not hold.

It does **not** protect against a compromised AXIAM server, and this SDK does not claim it
does.

### Tenant policy, and the errors that are not credential failures

`opaque_mode` is an organization baseline a tenant may tighten:

| mode | `LoginAsync` | `LoginOpaqueAsync` |
|---|---|---|
| `disabled` (default) | works | `NetworkError` — the endpoint answers `404` |
| `optional` | works | works |
| `required` | `AuthzError` | works |

Which exception you get is most of what this SDK owns on this path:

| condition | exception | why |
|---|---|---|
| tenant has OPAQUE disabled | `NetworkError` | a property of the tenant, not of any user — fall back to `LoginAsync` |
| shared library absent | `NetworkError` | a deployment fact, raised before any request is sent |
| server named a KSF this build cannot perform | `NetworkError` | a configuration problem; substituting one would surface as a wrong password |
| `/start` response missing `ke2` | `NetworkError` | malformed response |
| envelope did not open / `KE2` did not verify | `AuthError`, or whatever the password login returns under `optional` | the **whole** of the credential check — see below |
| tenant refuses password login (`LoginAsync`) | `AuthzError` | the credentials were never examined |

That `AuthError` covers both halves of the mutual authentication: a wrong password, an account
that does not exist, an account with no registration record, and a server that does not hold
the record are indistinguishable by design. **Nothing is sent to `login/finish` in that case**
(§23.4 rule 7), and what happens next depends only on the `mode` the `login/start` response
carried — the tenant's `opaque_mode`:

- `optional` — `LoginOpaqueAsync` retries over `LoginAsync` with the same credentials before
  reporting anything, and hands you that call's outcome: its success on success, its error on
  failure. Under `optional` an account with no record is the ordinary case rather than an
  error — every account has none the moment an operator enables OPAQUE, and acquires one only
  as it next sets a password — so treating the failed exchange as final would lock out every
  user of a tenant mid-migration, the state `optional` exists to serve.
- `required`, an absent `mode` (a server older than contract 1.29) and any value this SDK does
  not recognise — the failure is `AuthError`, the exchange is over, and nothing is retried. Do
  not retry over `LoginAsync` yourself: that hands the plaintext to an endpoint that just
  failed to prove it holds the record, and `required` answers `403 opaque_required` for every
  principal anyway.

`mode` is **not** downgrade protection and this SDK does not present it as such: a hostile
server that wanted the plaintext could answer `404` and get a fallback whatever it puts there.
What closes that is the server refusing `/auth/login` under `required`, before it examines any
credential.

`required` refuses **every** principal in the tenant, not only the enrolled ones. Splitting the
response on whether an account has a record would turn `/auth/login` into an enumeration oracle
costing one junk password per name. It also means `required` locks out anyone not yet enrolled:
a record needs the plaintext password, and a stored Argon2id hash is not invertible, so nobody
can be enrolled retroactively. Operators turn it on last, after a password-reset campaign.

### Enrolment

The server cannot build a registration record, so any request that **sets** a password has to
carry one. `OpaqueEnrollmentAsync` produces the `opaque` object for `POST /api/v1/users`,
`/auth/password/change`, `/auth/reset/confirm` and `/admin/bootstrap`:

```csharp
OpaqueEnrollment enrolment = await client.OpaqueEnrollmentAsync(newPassword);
body["opaque"] = enrolment.ToWire();
```

The typed management API takes its own type for the same two values; convert with
`ToManagementModel()`:

```csharp
var opaque = (await client.OpaqueEnrollmentAsync(newPassword)).ToManagementModel(); // CreateUserRequest.Opaque
```

Note the parameters that are gone. There is no `identity`: the SRP version required the
account's **username**, an email there produced a verifier no login could ever satisfy — and
renaming a user invalidated their verifier outright. A record binds to a credential identifier
the server chooses, so neither is true any more. There is no `group` or `SrpKdfParams` either:
those come from the `register/start` response, so a caller cannot pick a cost the server will
not honour.

Unlike `SrpEnrollment` this is asynchronous and performs network I/O — one `register/start`
round trip. The envelope is sealed under the server's oblivious PRF, so there is no offline
computation that produces a valid record.

### Cost

`LoginOpaqueAsync` runs the tenant's key-stretching function: Argon2id at 19 MiB and t=2 by
default, which is tens to hundreds of milliseconds of CPU plus that memory, per login attempt.
That cost is the point — it is what makes a stolen record expensive to attack even by someone
holding the OPRF seed. It runs on the thread pool rather than the caller's thread, but it is
still CPU that has to come from somewhere: size your pool and request timeouts accordingly. It
is not a cost `LoginAsync` has.

### Cryptographic parameters

The ciphersuite is `OPAQUE-3DH` over **ristretto255** with **SHA-512**, HKDF-SHA-512 and
HMAC-SHA-512, fixed AXIAM-wide. It is not negotiated and not read from the server: a client
that accepted a suite from the endpoint it is authenticating would be accepting a downgrade.

The key-stretching function *is* the server's to name, per exchange, and is honoured as given
rather than cached or defaulted — a credential enrolled under one cost keeps working after a
tenant raises its policy. `argon2id` and `scrypt` are accepted; anything else is refused rather
than substituted. Costs outside the bands this SDK will act on (`memory_kib` 8 MiB–1 GiB,
`iterations` 1–10, `parallelism` 1–16, `log_n` 14–20, `r`/`p` 1–16) are refused too: a server
is trusted to name its own policy, not to name a cost that would wedge every device an account
owns.

### Zeroization

`LoginOpaqueAsync` and `OpaqueEnrollmentAsync` take the password as a `char[]` so the caller
can clear it, and clear every copy they make of it — including the UTF-8 bytes handed across
the ABI. They cannot clear the caller's array; do that yourself, in a `finally`. If your
password arrives as a `string` (from a JSON body, say), it is already immutable and already
copied; the `char[]` signature is honest about where this SDK's reach ends rather than implying
a guarantee it cannot keep.

The password crosses the ABI as **UTF-8**, explicitly, never through default string
marshalling. A password that encoded differently under a different platform default would
derive a randomized password no AXIAM server agrees with, and would surface as a wrong password
on that machine only.

## WebAuthn / passkeys (`Axiam.Sdk.Webauthn`, CONTRACT.md §24)

Six wire operations, two ceremonies, and one thing this SDK deliberately does not do.

```csharp
// Enrolment — requires a session (§24.1), refused client-side without one.
WebauthnChallenge challenge = await client.WebauthnRegisterStartAsync();
WebauthnCredential credential = await client.WebauthnRegisterFinishAsync(
    challenge.StateToken, "Alice's laptop", platformResponseJson);   // verbatim

// Sign-in with no username at all — the authenticator picks the account.
WebauthnChallenge signIn = await client.WebauthnDiscoverableStartAsync();
WebauthnLoginResult result = await client.WebauthnDiscoverableFinishAsync(
    signIn.StateToken, assertionJson);
```

**The server chooses every option and verifies every response; this SDK passes both through
byte-for-byte** (§24.0). `WebauthnChallenge.Challenge` is a raw `JsonElement`, not a modelled type:
no defaulting, no validation-that-rejects, no re-encoding. On the way back the `*Finish` body is
assembled as **text**, splicing the caller's response string in unmodified — deserializing and
re-serializing it would hand the server a byte sequence the authenticator never signed.

### The browser half, via the §24.6a JSON bridge

.NET has no authenticator, so the ceremony runs wherever the user is. `RequestJson` is the string
that half needs:

```csharp
// ASP.NET Core relying party
app.MapPost("/passkeys/start", async (AxiamClient client) =>
{
    WebauthnChallenge challenge = await client.WebauthnRegisterStartAsync();
    // §24.6a rule 1: the wire JSON, unparsed and unreassembled.
    return Results.Ok(new { challenge.RequestJson, stateToken = challenge.StateToken.Expose() });
});
```

```javascript
// Browser
const options = PublicKeyCredential.parseCreationOptionsFromJSON(requestJson);
const credential = await navigator.credentials.create({ publicKey: options });
await fetch('/passkeys/finish', {
  method: 'POST',
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify({ stateToken, response: credential.toJSON() }),  // verbatim
});
```

`RequestJson` is the inner options object — the `publicKey` wrapper belongs to the DOM's
`CredentialCreationOptions`, and the platform JSON APIs do not want it. A MAUI app relaying Android's
`registrationResponseJson`, or an Uno app relaying a `DOMException` name, uses the same two seams.

Passing something that is not JSON, or is not a JSON object, raises `AuthError` client-side with no
wire call: the SDK will not POST a body it already knows the server cannot verify.

### The two authentication ceremonies are different flows (§24.2)

`WebauthnAuthenticateStartAsync`/`FinishAsync` is a **second factor** — it continues a `LoginAsync`
that answered `MfaRequired` with `"webauthn"` among its methods, and the challenge token names the
user so the server can send an `allowCredentials` list. `WebauthnDiscoverableStartAsync`/`FinishAsync`
is a **primary factor**: nothing precedes it, `allowCredentials` is empty, and the assertion itself
identifies the user. They are not one operation with an optional token — merging them reproduces a
bug the server already fixed, which is why the token is a required argument on one and absent from
the other.

One difference a reactor author will ask about: `discoverable/finish` fires the `login.post_auth`
hook event (§22.5) and `authenticate/finish` does not. The latter continues a login already gated at
its password step; the former has no such step to have been gated at.

### Saying something useful when a ceremony fails (§24.6b rule 5)

```csharp
WebauthnFailure outcome = WebauthnFailures.Classify(domExceptionName);
string copy = outcome.Message();
```

`AlreadyRegistered` is the exclusion list doing its job, and the only classification whose remedy is
"use a different device" rather than "try again". `Cancelled` covers **both** an explicit refusal and
a silent timeout — the spec deliberately refuses to distinguish them, because telling a website which
one happened leaks whether an authenticator was present — so its copy does not accuse anyone of
cancelling.

### Two error rows that are not the §2 defaults (§24.4)

- A **403 from `register/finish`** is the tenant's *attestation policy* rejecting this particular
  authenticator. The server's message is the only place that says which one would be accepted, so it
  is lifted into the `AuthzError`'s message rather than discarded. Show it.
- A **503 from `register/start`** means the policy needs FIDO metadata the server cannot reach. That
  is a configuration state, not a transient one, and it is **not retried** — the second documented
  exception to §16 after §20's.

Session cookies: as of contract 1.28 both `*FinishAsync` authentication calls set the `axiam_access`
/ `axiam_refresh` / `axiam_csrf` triple alongside the token body, so a completed ceremony leaves the
client signed in for every cookie-driven call that follows (§24.3).

Worked end to end in [`examples/WebauthnPasskeys`](examples/WebauthnPasskeys).

## Account lifecycle and MFA enrolment (`Axiam.Sdk.Account`, CONTRACT.md §25)

Nine operations covering the things a user does to their own account — none of which is
administration, and all of which were previously reachable only by hand-rolling HTTP.

```csharp
LoginResult result = await client.LoginAsync("alice@example.com", password);

if (result.MfaSetupRequired)
{
    // The third outcome. The tenant requires MFA, this account has none, and the
    // server handed back a setup token to finish with. There is no session yet —
    // the token IS the credential.
    Sensitive<string> setupToken = result.SetupToken!;
    MfaEnrollment enrollment = await client.MfaSetupEnrollAsync(setupToken);
    RenderQr(enrollment.TotpUri.Expose());
    await client.MfaSetupConfirmAsync(setupToken, code);    // completes the LOGIN
}
```

`LoginResult` gained two components with defaults rather than changing shape, so every pre-1.28
construction still compiles and still reads `false`. **Handle the new outcome anyway.** A tenant that
turns on required MFA will start returning it, and a client that only branches on `MfaRequired`
reports a successful login that has no session.

`MfaSetupConfirmAsync` adopts credentials exactly as `LoginAsync` does, because it *is* the
completion of a login (§25.2 rule 2). `MfaEnrollAsync`/`MfaConfirmAsync` are the voluntary pair, from
inside an existing session, and they do **not** clear the §17 decision memo — the subject has not
changed, and discarding a warm memo on an unrelated profile action costs a round trip on every check
that follows.

Both halves of an `MfaEnrollment` are `Sensitive<string>`, and the second one matters: the
`otpauth://` URI *contains* the secret (§25.3). Wrapping the bare secret and then logging the URI
leaks the same bytes.

### Password reset, and the two things it will not tell you

```csharp
await client.RequestPasswordResetAsync(new PasswordResetRequest { Email = "alice@example.com" });
// returns a bare Task, whether or not that address has an account

PasswordResetContext context = await client.PasswordResetContextAsync(Sensitive<string>.Wrap(token));
if (context.Opaque is not null)
{
    // This tenant runs §23. Build a registration record from these parameters;
    // a plaintext password would be refused, and refused late (§25.4 rule 1).
}
await client.ConfirmPasswordResetAsync(new PasswordResetConfirmation
{
    // Sensitive<T>.Wrap is public for exactly this: the token arrives from a mail link as
    // a bare string, and wrapping a value can never leak it — only Expose() can.
    Token = Sensitive<string>.Wrap(token), NewPassword = Sensitive<string>.Wrap(newPassword),
    TenantId = tenantId,
});
```

`RequestPasswordResetAsync` returns nothing and throws nothing on an unknown address, and this SDK
exposes no way to tell the two cases apart. That is not an omission to improve on: a client that
surfaced a "no such user" state — even one inferred from timing — would turn the endpoint into the
account-enumeration oracle its uniform response exists to prevent. Likewise a `404` from
`PasswordResetContextAsync` means unknown, expired **or** already-consumed, and the SDK does not
distinguish them either (§25.4 rule 3).

A mailed link carries its token in the **fragment** (`…/reset-password?tenant_id=…#token=…`, §25.4
rule 4). An application with its own page reads it there, and falls back to the query only for a
link of an older server; where both are present, the fragment wins.

`VerifyEmailAsync` and `ResendVerificationAsync` are unauthenticated — a user whose address is
unverified may have no session at all — and carry the tenant as a **body** field, since §12.1 rule 2's
`?tenant_id=` convention is scoped to the `/oauth2` endpoints.

### Two resends, and picking the wrong one is silent (§25.7)

```csharp
await client.ResendVerificationAsync(email, tenantId);   // anonymous caller
await client.ResendOwnVerificationAsync();               // signed-in caller
```

Use the second whenever you have a session.

`ResendVerificationAsync` takes an address from an *unauthenticated* caller, so it returns normally
whatever happens — unknown address, already verified, over the daily limit. That constancy is the
point: anything else is an oracle for which addresses have accounts.

`ResendOwnVerificationAsync` is for a caller signed in to the account it is asking about. It takes
**no address at all** (the server reads it off your own record, and a parameter would let a session
mail an arbitrary one) and it says what happened:

```csharp
try
{
    await client.ResendOwnVerificationAsync();   // minted and enqueued
}
catch (ConflictError)
{
    // 409 — already verified, or this account may not be sent one
}
catch (NetworkError)
{
    // 429 — the daily resend limit
}
```

A profile page that called the *first* one reports success while doing nothing, which is the bug
this pair exists to separate. This SDK does not fall back from the second to the first on either
failure — that would turn both back into a normal return with an extra round-trip. And returning
means *enqueued*: delivery is asynchronous and can still fail at the provider.

### Organization-level principals (§5.2)

A completed `LoginResult` also reports whether the account is an **organization-level** principal —
one whose record lives in its organization's reserved tenant, so its global grants apply in every
tenant of that organization:

```csharp
LoginResult result = await client.LoginAsync(email, password);
if (result.OrganizationLevel)
{
    // Acts on any tenant of its organization by sending a different
    // X-Tenant-ID on the next request. No re-login: it already is a
    // principal of every tenant there.
}
```

Check it *before* offering a tenant switch. An ordinary tenant principal is a principal of exactly
one tenant, and changing the header for one of those produces a `403` — so a UI that offers the
switch to everyone has turned a distinction the server made into a failure the user discovers.
`false` against a server older than contract 1.31, which is the safe reading of absent.

#### Acting on another tenant (§5.2 rule 1, contract 1.51)

The supported way to exercise that reach is `AxiamClient.ActingTenant(Guid)` — it sends
`X-Axiam-Tenant`, a separate header from the `X-Tenant-ID` that names the session's own
tenant, on every REST request of the handle it returns:

```csharp
using AxiamClient client = new(new Uri("https://iam.example.com"), "organization", options);
await client.LoginAsync("root@acme.example", password);

using AxiamClient prod = client.ActingTenant(prodTenantId);  // refused client-side unless OrganizationLevel
await prod.Management.Groups.ListAsync(PageRequest.Of(50));  // sends X-Axiam-Tenant: <prodTenantId>
await client.Management.Groups.ListAsync(PageRequest.Of(50)); // sends none
```

- **A `Guid`, never a slug.** The server ignores a value that fails to parse and answers
  for the caller's own tenant; there is no string overload to invite one.
- **Sent only when set.** A client that never calls `ActingTenant` behaves exactly as it
  did before contract 1.51 — the wire is unchanged for every existing caller.
- **There is also a construction-time form**, `AxiamClientOptions.ActingTenant`: set it
  and the client built from those options sends `X-Axiam-Tenant` from its very first
  request, precisely as if `.ActingTenant(x)` had been called immediately — this precedes
  any login, so it is ungated client-side (a non-organization-level principal meets the
  server's own `403` on its first request instead, exactly like the on-client form before
  a login result is known).
  ```csharp
  using AxiamClient client = new(baseUrl, "acme", new AxiamClientOptions
  {
      ActingTenant = prodTenantId,
  });
  await client.Management.Groups.ListAsync(PageRequest.Of(50)); // sends X-Axiam-Tenant: <prodTenantId>
  ```
- **The acting tenant belongs to the handle**, not the underlying session.
  `ActingTenant(Guid)` returns a new `AxiamClient` sharing the same session (cookies,
  refresh guard, decision memo), so two handles can act on two different tenants from
  concurrent code without racing each other's header. `ClearActingTenant()` on a handle
  returns one that sends none again. `LogoutAsync()` does **not** clear a handle's acting
  tenant — it is baked into that specific `AxiamClient` object at construction, not part
  of the shared session `LogoutAsync()` resets; the SAME handle, if reused after another
  `LoginAsync()`, keeps sending `X-Axiam-Tenant` for whichever tenant it was built with.
- **Gated client-side once a login result is known.** `ActingTenant` refuses —
  `AuthzError`, no wire call — unless the last-known `organization_level` is `true`, and
  refuses a tenant id outside `reachable_tenant_ids` when the server reported one. A
  handle that has never completed a call carrying that information is ungated locally;
  the server's own `403` is the backstop either way.
  <br>What "known" means is exact, not "any login": `LoginAsync`, `VerifyMfaAsync`,
  `LoginOpaqueAsync`, `MfaSetupConfirmAsync` and the WebAuthn *registration*-completion
  method populate it, because their success responses carry a `LoginUserInfo` built on
  the same server code path a password login uses. `RefreshAsync`, `LogoutAsync`, the
  WebAuthn *authentication* ceremonies, and all three SSO/federation completions
  (`SsoCompleteAsync`/`SsoCompleteOauth2Async`/`SsoCompleteHandoffAsync`) reset it to
  "unknown" instead and leave it there — their responses carry no such object, so there
  is nothing truthful to populate it with, and every one of them may complete as a
  *different* principal than whatever this client last held. The reset happens **before**
  the request in every case (an attempted credential change already invalidates the
  previous state, whether or not it succeeds), and a fresh
  [`AuthenticateDeviceAsync()`](#the-mtls-device-login-contractmd-61-rules-610-contract-151)
  handle always starts unknown too, independent of its source client's own state — a
  device holds no login result. The acting tenant *value* is a different thing from this
  gate: it is not a login result, so a `.ActingTenant(x)` handle (or a client constructed
  with `AxiamClientOptions.ActingTenant` set) that then calls `AuthenticateDeviceAsync()`
  gets back a device handle that still sends `X-Axiam-Tenant: <x>` on every request it
  makes — `Management`, `Authz`, everything — exactly like the handle that created it. A
  device handle built from a client with no acting tenant set sends none, as before. This is
  tighter than the Rust reference, which also resets OPAQUE and the two setup flows to
  "unknown" rather than populating them from a response it could have trusted — the same
  choice the TypeScript, Go and Python ports made.
- **REST-only.** The gRPC transport acts on whatever tenant the bearer token itself
  names; no metadata key is invented for it, matching §5.2 rule 1's REST-only scope.
- **Scoped to the configured base URL.** `X-Axiam-Tenant` never reaches a host other than
  the client's own — the same host-isolation guard that already withholds `Authorization`
  and `X-CSRF-Token` from a foreign-host request withholds it too, with no `/oauth2/*`
  carve-out (that carve-out is `X-Tenant-Id`-only, per §12.1 note 2).
- **The §17 decision memo is keyed on the acting tenant** in addition to its existing
  key, so a memoized `Allow` for the caller's own tenant is never served back for a
  different tenant acted on through the same session.

#### Signing one in (§5.2.1)

The reserved tenant has a fixed slug, `organization`, the same in every deployment — so signing in
as an organization-level principal needs no new surface, only the ordinary constructor:

```csharp
var client = new AxiamClient(
    "https://iam.example.com",
    "organization",
    new AxiamClientOptions { OrgSlug = "globex" });
LoginResult result = await client.LoginAsync("root@example.com", password);
```

Prefer that form. The server also reads a login body naming *no* tenant as "the organization's own
scope", but §5 rule 2 still requires a tenant on the `X-Tenant-ID` header of every request after the
login, so the client needs one either way.

What §5.2.1 forbids is the third possibility: an empty-string slug. Nothing can carry one, so
`tenant_slug: ""` resolves nothing — and on `/auth/opaque/login/start` it fails on the workspace
*before* the tenant's OPAQUE mode is read, so the `404` that means "OPAQUE is not offered here"
never arrives and this SDK has no fallback to take. Sign-in then fails even against a tenant with
OPAQUE disabled. `TenantContext` already rejected a blank `tenantId`; `OrgSlug` now rejects a blank
one too. A **null** `OrgSlug` stays fine — that is the organization identifier being optional, not
blank.

Worked end to end in [`examples/AccountLifecycle`](examples/AccountLifecycle).

## Pushed Authorization Requests (CONTRACT.md §26, RFC 9126)

PAR moves the authorization request off the browser. Instead of putting `scope`, `redirect_uri`,
`state` and the PKCE challenge into a URL the user agent carries, the client POSTs them straight to
AXIAM over an authenticated back channel and puts an opaque `request_uri` in the redirect.

```csharp
OidcConfiguration config = await client.OidcDiscoverAsync();
if (string.IsNullOrEmpty(config.PushedAuthorizationRequestEndpoint))
{
    // §26 is optional; fall back to the plain OidcBegin redirect.
}

AuthorizationRequest begun = client.OidcBegin(
    config, new OidcBeginParams { RedirectUri = redirectUri, Scope = "openid profile" });

PushedAuthorizationRequest pushed = await client.OidcParAsync(new OidcParParams
{
    Request = begun, RedirectUri = redirectUri, Configuration = config, Scope = "openid profile",
});

return Results.Redirect(pushed.Url);   // ?client_id=…&request_uri=…
```

Four things worth knowing:

- **The server answers `201`,** not `200` — RFC 9126 §2.2 specifies *Created*. A success predicate
  written `== 200` treats every successful push as a failure.
- **The redirect URL carries `client_id` and `request_uri`, and nothing else that is an
  authorization parameter.** The server refuses a request that mixes a `request_uri` with inline
  authorization parameters rather than merging them; merging is where parameter confusion lives
  (§26.2 rule 2). Any query the discovered `AuthorizationEndpoint` already carried is dropped —
  **except `tenant_id`**, which is not an authorization parameter but how the endpoint is
  addressed. Contract 1.42's server publishes a tenant-scoped `authorization_endpoint` whenever
  discovery named a tenant, and its anonymous lane answers `401` without it: a browser carrying no
  AXIAM session cannot otherwise be told which tenant's client to look up. A bare
  `authorization_endpoint` still yields a two-parameter redirect — the SDK invents no parameter the
  OP did not publish.
- **`DpopJkt` is yours to compute.** `OidcParParams.DpopJkt` (RFC 9449 §10.1, contract 1.42) binds
  the authorization request to the DPoP key you will present at the token endpoint, and is sent only
  when set. This SDK implements the resource-server half of DPoP (`DpopVerifier`) and ships **no
  proof generator**, so it holds no key to thumbprint — pass RFC 7638 over the public JWK of the key
  you will sign your proofs with. There is deliberately no `request_uri` on `OidcParParams`: RFC 9126
  §2.1 makes it the one authorization parameter a client MUST NOT push, and the server models it so
  it can refuse it.
- **`OidcBegin` still owns `State`, `Nonce` and the PKCE pair.** There is no second generator (§26.2
  rule 1), and `PushedAuthorizationRequest` carries all three straight through to the exchange.

The push is **not retried** on a 5xx or a transport failure: it is a POST that creates server state,
so it falls outside §16.2's read-only eligibility exactly as `OidcExchangeAsync` does. The safe
recovery is a fresh push, which costs one round trip and cannot double-consume anything. The
`RequestUri` is `Sensitive<string>` because between the push and the redirect it is a bearer handle to
a fully-formed authorization request (§26.5).

A **FAPI 2.0 client has no alternative**: `profile: "fapi2"` refuses a registration that does not set
`require_par`, so such a client cannot authorize any other way (§21.1).

Worked end to end in [`examples/ParLogin`](examples/ParLogin).

## Management API (CONTRACT.md §27)

The administrative surface: 216 operations across 30 namespaces — users, groups, roles,
permissions, resources, scopes, service accounts, certificates, CA certificates, PGP keys, webhooks,
OAuth2 clients, federation, notification rules, e-mail config, e-mail templates, directory, SAML, SSF streams, SCIM
targets, network segments and reply profiles, settings, SCIM tokens, reactors, WebAuthn policy, audit,
privacy, organizations, tenants and platform.

The namespace handles sit **directly on the client** — `client.ServiceAccounts.RotateSecretAsync(id)`,
the form §27.3's C# row shows — and the same 30 handles are also reachable behind one accessor,
`client.Management` (§27.2 rule 4), which reads better where a call site is already dense with §1
methods. The two forms are **equivalent**: the direct properties forward to `Management`, so rule 4's
"where an SDK offers both, the two MUST return equivalent handles" holds structurally rather than by
two code paths agreeing, and the suite asserts it by comparing the method and path each actually puts
on the wire.

It is **generated** from the vendored `management-registry.json` and `openapi.json` by
`scripts/gen_management.py`, and the generated output is committed. A CI job re-runs the generator
with `--check` on every pull request, so the committed surface and the vendored contract cannot
drift apart.

```csharp
using var client = new AxiamClient(baseUrl, "acme", options);
await client.LoginAsync(admin, password);

// A namespace handle is a view over this client's session, not a connection.
// Reaching for one performs no I/O (§27.2).
Page<UserResponse> page = await client.Users.ListAsync(PageRequest.Of(25));

// Or reach the same handles behind one accessor.
Page<UserResponse> same = await client.Management.Users.ListAsync(PageRequest.Of(25));

// page.Total is the size of the WHOLE set, not of this page (§27.4 rule 4).
Console.WriteLine($"{page.Items.Count} of {page.Total}");

// ListAllAsync walks to exhaustion, stopping on an empty page even if the
// server's total disagrees.
IReadOnlyList<Role> roles = await client.Management.Roles.ListAllAsync();

// The server filters, before offset/limit, so Total counts MATCHES.
Page<UserResponse> found = await client.Users.ListAsync(PageRequest.Matching(25, "ada"));
```

Nine things worth knowing:

- **The client's org and tenant are implicit.** A route with `{org_id}` or `{tenant_id}` in it takes
  them from the client (§27.4 rule 3). The handles that carry such routes — and only those — expose
  `.InOrg(id)` / `.ForTenant(id)` to name a different one for a single call; each returns a new
  handle and leaves the original alone. Where `{tenant_id}` names the tenant being *administered*
  rather than the calling context — `Tenants`, and the signing CAs under `CaCertificates` — it is an
  ordinary argument instead, and `client.ResolvedTenantId` is what you pass it.
- **A sparse update sends only what you name.** Bodies whose properties are all optional are
  nullable with `= null` defaults, and the request writer is configured with
  `JsonIgnoreCondition.WhenWritingNull`, so a property you never named is absent from the JSON
  rather than sent as `null` — which the server reads as "clear this" (§27.4 rule 5). There is no
  builder because a C# object initializer already is one. Replacement bodies use `required`
  properties: forgetting one is a compile error.
- **Three statuses are classified, and each keeps the parent §2 gave it.** `NotFoundError` (404) and
  `ConflictError` (409) are `AuthzError`s; `ValidationError` (400/422) is a `NetworkError`. Existing
  `catch` blocks keep working; code that wants the distinction can ask for it (§27.4 rule 7).
  `ValidationError.Fields` carries the server's per-field detail when it sent any.

  404 sorts under `AuthzError` because on a multi-tenant surface "does not exist" and "is not yours"
  are *deliberately* the same answer — a server that distinguished them would let a probing caller
  enumerate another tenant's objects. 409 stays there because §2 already put it there.
- **Only GETs are retried.** A create that times out is reported, never repeated — one retried
  `POST` is two roles (§27.4 rule 8).
- **One-time secrets are `Sensitive<string>`.** A generated private key, a fresh client secret, a
  SCIM provisioning token: returned by exactly one call and never again, redacted from `ToString()`
  and from ordinary JSON serialization, and reachable only through the explicit `Expose()` (§27.5).
  Construct one with `Sensitive<string>.Wrap(...)`. Write a returned secret down before doing
  anything else that could fail.
- **A management call with no session never reaches the network.** It fails locally with an
  `AuthError` naming the missing session (§27.4 rule 1).
- **`Search` is on the page request, and the server does the filtering** (§27.4 rule 4).
  `PageRequest.Matching(25, "ada")` puts the term where `Offset` and `Limit` already live, and that
  is what makes `ListAllAsync` carry it across the whole walk — a walk that filtered its first
  request and not the rest would return the matches followed by the unfiltered tail. `Total` counts
  matches rather than rows, because the server applies the term before paging. A blank or
  whitespace-only term is the same request as none, so a box that fires on every keystroke does not
  ask a different question once it has been cleared; and the server's length cap is deliberately not
  copied here, because a client-side truncation the server would not have made is a silently
  different query.
- **Three properties arrived with contract 1.31, and each `null` means something specific**
  (§27.11). `Tenant.Kind` is `null` on a row written before organization scope existed — read it as
  `Standard`. `MtlsTrustAnchorResponse.TrustedAnchors` is `null` when nothing was reloaded, which is
  *not* zero: "the listener trusts no CAs" and "there was no listener to ask" are different states,
  and only one is a problem. `RestartRequired` can be `true` beside a number (another listener could
  not be reloaded), so do not derive one from the other; `Message` explains. `Certificate.BoundServiceAccountId` is resolved by
  `Certificates.ListAsync` and `null` on `GetAsync`; the SDK does not issue a second request to fill
  it in.

  Generated enums also gained an `Unknown` member, and `WireEnumConverter<T>` now decodes an
  unrecognised value to it rather than throwing. Throwing failed the **whole** response — one field
  of one record the caller did not ask about would take down an entire page. It is deliberately not
  the *zero* member, which is the trap the old behaviour avoided by throwing: reading `"suspended"`
  as whatever happens to be declared first would turn a new state into a wrong one. `Unknown`'s wire
  spelling is the empty string, which no server value is, so carrying an unrecognised value back
  into an update is refused by the server rather than written as a spelling it never used. A
  `switch` over these members needs an `Unknown` arm.

- **Contract 1.60's members are passed through, never adjusted** (§27.15). `WindowMinutes` on the
  notification rules is sent as given — a value outside 1 to 1440 is the server's `400`, never a
  client-side clamp — and omitted when unset. `FederationConfigResponse.AllowSha1Signatures` reads
  `false` when a server before 1.0.0 leaves it out. On `Federation.UpdateConfigAsync` the ten
  nullable members (`MetadataUrl`, `IdpSigningCertPem`, `IdpMetadataSigningCertPem`,
  `ProviderSlug`, the three OAuth2 endpoints, `AppleTeamId`, `AppleKeyId`, `ButtonIcon`) are
  `JsonNullable<string>?`: unset keeps the stored value, `JsonNullable<string>.Null` sends `null`
  and clears it (note 8).

Worked end to end in [`examples/ManagementBasics`](examples/ManagementBasics).

### What contract 1.76 changes

- **`client.EmailTemplates`** (AXIAM 1.9.0): list, read, replace and delete the mail templates of an
  organization or a tenant. `kind` is a string such as `"password_reset"`, sent as one path segment;
  `""`, `"."` and `".."` are refused locally. `SetOrgAsync`/`SetTenantAsync` replace all three texts.
  The rules for texts and placeholders are the server's.
- **`client.Privacy.GetOidcConsentClientAsync`** (AXIAM 1.9.0): what a consent screen shows about a
  client. It needs the token of a console sign-in.
- **Optional members:** `ServiceAccountResponse.TokensValidAfter`, `AccountLockReport.AddressHistory`
  (empty when absent; `ToString()` prints no address), `LinkDeletionGraceDays` on the directory models
  (a `SetAsync` without it goes back to the server's default, so carry it over in a read-modify-write)
  and `Algorithm` on the passkey models.
- **`ServiceAccounts.RotateSecretAsync`** ends every token of the account. A device handle
  (`AuthenticateDeviceAsync`) of that account drops its token when it makes the rotation itself; call
  `AuthenticateDeviceAsync` again.
- **The ASP.NET Core guard** answers every refused credential with one `401` text. The reason goes to
  the log category `Axiam.Sdk.AspNetCore.AxiamAuthMiddleware`: `Warning` when the last fetch of the
  signing keys failed, `Debug` for an ordinary refusal, never with the token.
- **`Organizations.ListAsync`** can return more than one organization (a deployment operator sees
  all): match on id or slug, never take the first.

### Network segments and reply profiles (CONTRACT.md §36, contract 1.62)

`client.Network` (also `client.Management.Network`) administers a tenant's network for an operator-run
FreeRADIUS: **segments** (a VLAN and a `Filter-Id` envelope under the reserved `/network` subtree), each with
at most one typed **reply profile**, and the tenant's `Session-Timeout` cap. Twelve operations:
`ListSegmentsAsync`/`ListSegmentsAllAsync` (with `site`), `CreateSegmentAsync`, `GetSegmentAsync`,
`ReplaceSegmentAsync`, `DeleteSegmentAsync`, `ListProfilesAsync`/`ListProfilesAllAsync`, `CreateProfileAsync`,
`GetProfileAsync`, `ReplaceProfileAsync`, `DeleteProfileAsync`, `GetPolicyAsync` and `ReplacePolicyAsync`.
The namespace is human-only: a service-account token meets `401`.

```csharp
NetworkSegmentResponse lab = await client.Network.CreateSegmentAsync(new CreateNetworkSegmentRequest
{
    Kind = NetworkSegmentKind.Access, SiteKey = "hq", Name = "lab", VlanId = 20, Rank = 1,
    FilterIds = new[] { "lab-in" },
});
// Every write is conditional on the version you read (§36.3 rule 2). A profile also carries the
// segment's version; a delete takes the version as a required argument.
await client.Network.CreateProfileAsync(new CreateNetworkReplyProfileRequest
{
    SegmentId = lab.Id, SegmentVersion = lab.Version,
    Profile = new NetworkReplyProfileInput { SessionTimeoutSecs = 3600, FilterId = "lab-in" },
});
await client.Network.DeleteSegmentAsync(lab.Id, version: lab.Version);
```

- **A `409` is a `ConflictError` whose `ReasonCode` says which** (`stale_version`, `strands_profile`,
  `has_children`, `site_gone`, `duplicate_name`, `duplicate_vlan`, `duplicate_rank`, `profile_exists`,
  `other`; open — an unknown value is surfaced verbatim). It is never retried, and no helper re-reads
  and retries for you: a `409` means another administrator wrote, and you decide.
- **The `PUT`s are `Replace*`**: full-body and version-conditional. A read of a profile is the *effective*
  one (`SessionTimeoutClamped` says it was lowered to the cap), so a read-modify-write of a clamped profile
  stores the clamped value from then on; raise the cap first, with the profile left alone, to restore the stored one.
- **Not here:** `POST /api/v1/network/decide` is FreeRADIUS's route, not an SDK's (§36.11), and this SDK
  models neither its request nor its answer. It does not validate a segment or profile locally, render
  RADIUS attributes, or cache a segment, a profile or the cap.

### Declarative manifests (CONTRACT.md §27.6)

`client.Management.Manifest` takes a description of the tenant you want and reconciles toward it.

```csharp
ManagementManifest manifest = ManagementManifest.Builder()
    .Resource("docs", "documents", "collection")
    .Scope("docs", "draft", "draft", "Unpublished work")
    .Permission("read", "document:read", "Read a document")
    .Role("editor", "Editor", "Edits documents")
    .Grant("editor", "read", null, "draft")
    .Group("staff", "Staff", "Everyone", "editor")
    .Build();

ManagementPlan plan = await client.Management.Manifest.PlanAsync(manifest);   // reads only
if (!plan.IsConverged)
{
    ApplyReport report = await client.Management.Manifest.ApplyAsync(manifest);
}
```

- **`PlanAsync` writes nothing.** Every request it makes is a read, so it is safe to run against
  production to find out what an apply would do.
- **Ordering is derived, not declared.** Resources before their scopes, permissions before the
  grants that name them, roles before the assignments; the builder checks back-references as they
  are made, so a grant naming a role that no `Role(...)` call has declared is refused at `Build()` —
  before any request, and reporting every problem at once rather than the first.
- **Omission deletes nothing but assignments.** No resource, role or subject is ever deleted, and a
  role the manifest does not name for a subject is left alone. But the bindings listed for one role are
  that subject's **whole** set of it: `apply` **removes** a direct assignment of a named role that is not
  listed. Read the `plan` first.
- **`ApplyAsync` stops at the first failure and does not roll back** (§27.6 rule 7). Everything
  before the failure stands; everything after it is reported as `NotAttempted`. An automatic
  rollback would be a second unreviewed batch of writes issued at exactly the moment the tenant is
  in an unknown state.
- **Applying twice is applying once.** A converged tenant plans nothing and takes no writes.
- **A grant's effect and scopes are compared** (contract 1.77, §27.6.1 item 5). Where they differ
  from what is stated, `apply` revokes the grant and gives it anew. Between the two calls the role
  holds neither; when the second fails, `StepOutcome.HoldsNeitherGrant` is `true`. **Losing a `deny`
  widens access**, so read the `plan` and run `apply` again after a failure. An empty
  `GrantSpec.Scopes` states the whole resource; `null` states nothing.

**§27.6.1 additions (contract 1.51): resource metadata, two-shape role bindings, service
accounts.**

```csharp
ManagementManifest manifest = ManagementManifest.Builder()
    .Resource("docs", "documents", "collection", metadata: JsonDocument.Parse("""{"region":"eu"}""").RootElement)
    .Role("reviewer", "Reviewer", "Reviews documents")
    .Group("staff", "Staff", "Everyone")
    .GroupRole("staff", "reviewer", "docs", inherit: false) // resource-scoped, does not cascade
    .ServiceAccount("bot", "review-bot", "Automated reviewer")
    .AssignServiceAccountRole("bot", "reviewer", "docs")
    .Build();

ApplyReport report = await client.Management.Manifest.ApplyAsync(manifest);
Sensitive<string> secret = report.CreatedServiceAccounts().Single().ClientSecret; // one-time
```

- **`ResourceSpec`'s optional `Metadata`** is sent on Create, and on Update when it is
  stated and differs from the server's value — JSON value equality of the *whole* object,
  never a key-by-key merge. A stated `{}` matches what the server stores for none; an
  unstated `Metadata` is silent whatever the server currently holds.
- **`RoleBinding(Role, Resource?, Inherit = true)`** is a group's, user's or service
  account's role entry — implicitly convertible from a bare role key, so every existing
  `Roles = new[] { "editor" }`-shaped call keeps compiling. `Inherit` reaches the wire
  **only as `false`**; an inheriting binding's request body is byte-for-byte what it was
  before contract 1.51. One role may be bound to one subject on **several resources**, and
  tenant-wide besides; an assignment is keyed on (subject, role, resource), and listing one pair twice
  is refused before any request, as are two specs of one kind with the same name. When the server holds
  more than one resource with the declared name under the declared parent, `PlanAsync` and `ApplyAsync` fail
  before any write and name it. New assignments are
  added before unlisted ones are removed. A new one carries the `tenant_scope` the subject's other
  assignments of the role share, and `PlanAsync` fails when they differ. A subject that does not hold
  the role yet gets no `tenant_scope`, which in an organization's scope reaches every tenant of it. Only a
  change of `Inherit` is still unassign then assign (there is no update endpoint): `tenant_scope` is
  carried across, and a failed re-assign restores the previous binding, reported on
  `StepOutcome.RestoreSucceeded` and `StepOutcome.RestoreError`. If the process ends between the two
  calls, the subject holds neither binding until the next `ApplyAsync`; when the role carries a `deny`
  grant, losing it widens access meanwhile. **Cancelling `ApplyAsync` during the pair** (contract
  1.76) does not leave the subject without the role: an unassign that was sent is not aborted but waited
  for, then the previous binding is restored with requests the cancellation does not reach (each bounded
  by `RequestTimeout`), and then the call throws
  `OperationCanceledException`, whose message and `InnerException` say so if the restore failed.
  Nothing is restored after a definite refusal of the unassign. Closing the client, signing out or
  signing in as somebody else ends the pair as well, and what is left of it is refused locally: an
  application that wants to close or sign out waits for `ApplyAsync` first. A request that exceeds
  `RequestTimeout` is a `NetworkError`, so a timed-out unassign is a failed step with no restore; run
  `PlanAsync` and look before applying again. Several resources for one role need AXIAM 1.8.0
  or later; an older one answers `409`. AXIAM's own `404` on an unassign (`error` is
  `not_found`) means the assignment is already gone: `ApplyAsync` counts it as removed and goes on.
  After a rebind whose assign and restore both failed, run `PlanAsync` and look before applying again.
  `PlanAsync` and `ApplyAsync` of one client wait for each other (the wait ends with your token), so an
  abandoned call is not overlapped; another client or process is not held back.
  Any other `404`, a gateway's for example, fails the step. A direct `Roles.UnassignFrom*Async` call
  still throws `NotFoundError`.
- **`ServiceAccountSpec(Key, Name, Description?, Roles?)`** is reconciled by `Name` — the
  server does not enforce it unique, so a name matching more than one existing account
  fails `PlanAsync`/`ApplyAsync` client-side before any write. A `Create` outcome's
  one-time `ClientSecret` is on `StepOutcome.CreatedServiceAccount` and
  `ApplyReport.CreatedServiceAccounts()`, kept even when a *later* action of the same
  apply fails — it is the only place this credential is ever retrievable. `ApplyAsync`
  never rotates one. Accounts and their bindings are reconciled **last**, after every
  other namespace (§27.6 rule 5), and read only when the manifest names at least one.

**§27.6.2 — the `network` namespace in a manifest (contract 1.62).** A site's segments, their reply
profiles and the tenant's `Session-Timeout` cap are manifest namespaces:

```csharp
ManagementManifest manifest = ManagementManifest.Builder()
    .NetworkPolicy(7200)                                                          // the cap: a singleton
    .NetworkSegment("lab", "hq", NetworkSegmentKind.Access, "lab", vlanId: 20,
                    rank: 1, filterIds: new[] { "lab-in", "lab-out" })
    .NetworkProfile("lab", sessionTimeoutSecs: 5000, filterId: "lab-in")
    .Build();
ApplyReport report = await client.Management.Manifest.ApplyAsync(manifest);      // human caller only (§36.1)
```

- **Natural keys.** A segment is `Site` + `Kind` + `Name`, where `Kind` is the **wire** spelling
  (`Access` or `Quarantine`; there is no `zones`); a profile is keyed by its segment; the policy is a
  singleton. A natural key named twice, a profile naming no segment of the manifest, two profiles for
  one segment and a segment that lists one Filter-Id twice are each refused **before any request**.
- **Order.** The policy, then the segments, then the profiles in their segments' order, after everything
  else — the cap first, because a profile's timeout is checked against it at the write. A manifest with no
  `network` section plans and reads exactly as before.
- **Judged on the read.** `PlanAsync` issues `GET`s only (`GetPolicyAsync`, `ListSegmentsAllAsync`,
  `ListProfilesAllAsync`) and compares every stated member with the value as read; a profile read is the
  **effective** one, so a stated `SessionTimeoutSecs` above a lowered cap is an `Update`, `ApplyAsync`
  sends the replace, the server refuses it (`403`, reported on the `StepOutcome` with the server's message)
  and `ApplyAsync` stops: the SDK never lowers or retries it. `filter_ids` is compared **as a set** — a
  reorder is `NoChange` — and written in the order you state.
- **Bodies.** An `Update` is a full replacement built from the read: the members you state over the read's,
  every member you do not state carried, a stated `JsonNullable<T>.Null` left out of the body (how a
  replacement clears an optional member), the version read sent exactly, and — for a profile — the
  `segment_version` of the response of the segment write this apply made first, not the one `PlanAsync` read.
- **A `409` is that action's failure.** `StepOutcome.ReasonCode` carries the `ConflictError`'s
  `reason_code` (`stale_version`, `strands_profile`, `duplicate_vlan`, ...; the vocabulary is open);
  `ApplyAsync` stops, nothing is retried or re-read, and running it again re-reads. Branch on the code,
  never the message.
- **No pruning.** As for every namespace in this SDK, a segment the manifest omits is never deleted, and
  the policy has no delete.

Worked end to end in [`examples/ManagementManifest`](examples/ManagementManifest), and combined with
§6.1 mTLS for a full device provisioning lifecycle in
[`examples/DeviceMtlsProvisioning`](examples/DeviceMtlsProvisioning).

## RFC 7592 client configuration (CONTRACT.md §28.12)

A client that registered itself through `POST /oauth2/register` (RFC 7591) received, once, a
`registration_client_uri` and a `registration_access_token`. With those two it can read, replace
and delete **its own** registration:

```csharp
var token = Sensitive<string>.Wrap(storedRegistrationToken);

ClientRegistration current = await client.ReadClientRegistrationAsync(registrationClientUri, token);

// An update is a FULL replacement: start from the read (unknown members ride along in
// current.Extra), change what you mean to change.
ClientRegistration updated = await client.UpdateClientRegistrationAsync(
    registrationClientUri, token, current with { ClientName = "Billing agent v2" });

// The token ROTATED: persist the new one before doing anything else.
Persist(updated.RegistrationAccessToken!.Value.Expose());

await client.DeleteClientRegistrationAsync(registrationClientUri, updated.RegistrationAccessToken!.Value);
```

- **Only at the configured AXIAM.** A URI whose scheme, host or port differs from the client's base
  URL — or an `http` URI unless the base URL is `http` on a loopback host — is refused with a
  `ValidationError` before any request; the message names no part of the URI.
- **Bearer only, and not the session.** The requests carry `Authorization: Bearer <token>` and
  nothing of the client's session — they go out on a separate transport with no cookie jar, no
  CSRF or tenant headers and no redirect following, and a `401` never triggers the §9 refresh.
- **Writes are never retried.** An update that lost its answer has already rotated the token; a
  delete that lost its `204` would read `401`. The read is retried per §16 on a transport failure,
  `5xx`, `408` or `429` only.
- **Errors**: an `error` body at any status is an `OAuthProtocolError` (`invalid_token`,
  `invalid_client_metadata`, …; `error_description` optional), otherwise §2.
  `RegistrationAccessToken` and `ClientSecret` are `Sensitive<string>`.

## Directory, SAML, SSF and SCIM targets (CONTRACT.md §29 – §32)

Four management namespaces generated like the rest of §27 — `client.Directory` (§30),
`client.Saml` (§29), `client.Ssf` (§32) and `client.ScimTargets` (§31) — with the call-site
warnings the contract requires in each method's XML documentation. `Directory`, `Saml` and `Ssf`
take the client's tenant; `.ForTenant(id)` names another.

```csharp
// Directory (§30): a sparse PATCH. JsonNullable<string>.Null sends an explicit null (clears);
// leaving a member unset sends nothing (keeps).
await client.Directory.UpdateAsync(new UpdateDirectoryConfig
{
    GroupFilter = JsonNullable<string>.Null,
});

// Moving the connection (url, start_tls, bind_dn, trust_anchors_pem) requires the secret again:
// the SDK holds no copy of it.
await client.Directory.UpdateAsync(new UpdateDirectoryConfig
{
    Url = "ldaps://dc2.corp.example",
    BindSecret = Sensitive<string>.Wrap(bindSecret),
});

// SAML (§29): parse an SP's metadata into a draft (nothing is stored), review, then create.
SamlSpMetadataDraft draft = await client.Saml.ParseSpMetadataAsync(
    ParseSamlSpMetadata.FromUrl("https://sp.example/metadata"));   // or FromXml(...)
SamlServiceProvider sp = await client.Saml.CreateServiceProviderAsync(draft.ServiceProvider);

// Read-modify-write for the replacements: ToInput() carries every member the read carried over.
SamlServiceProvider read = await client.Saml.GetServiceProviderAsync(sp.Id);
await client.Saml.UpdateServiceProviderAsync(sp.Id, read.ToInput() with { DisplayName = "Payroll (EU)" });

// The SCIM target's credential and the SSF stream's push header are left absent, which keeps the
// stored one. The SCIM target's ToInput() also sends the updated_at it read as
// expected_updated_at, so the write is refused 409 if another administrator wrote in between.
ScimTargetResponse target = await client.ScimTargets.GetAsync(targetId);
await client.ScimTargets.UpdateAsync(targetId, target.ToInput() with { Enabled = false });

SsfStream stream = await client.Ssf.GetStreamAsync(streamId);
await client.Ssf.UpdateStreamAsync(streamId, stream.ToInput() with { Status = SsfStreamStatus.Paused });

// The change-taking form (§32.2, contract 1.62): the stream and the changes. It sends the
// events_requested and the expected_updated_at as read, and cuts events_requested to the new ceiling.
await client.Ssf.UpdateStreamAsync(streamId, stream.ToInput(new SsfStreamChanges
{
    EventsAllowed = new[] { SsfEventType.SessionRevoked },   // lower the ceiling
}));
```

`stream.ToInput()` is the plain converter and sends the stream back as read. It cannot know that you are
about to lower the ceiling, so **cutting `EventsRequested` to the new `EventsAllowed` is your duty**
wherever you build the body another way: an `events_requested` outside the ceiling is `400`, one left
out resets the stream to every allowed event (the three meanings of §32.2), and an update conditional
on the version read is `409` once the stream has been written since. Prefer the change-taking form.

- **The directory's `external_id` attribute** (`UserAttributeMap.ExternalId`) is what binds an AXIAM
  account to its directory entry, so it must be one users cannot write on their own entry. Keep the
  defaults, `entryUUID` / `objectGUID`.
- **No secret on a response.** `DirectoryConfig`, `SsfStream`, `ScimTargetResponse` and
  `SamlIdpCredential` declare no secret or key member, and a stray `bind_secret`, `credential`,
  `authorization_header` or `private_key_pem` in a response is dropped by the decoder.
  `BindSecret`, `Credential` and `AuthorizationHeader` on the request types are `Sensitive<string>`.
- **`parse_sp_metadata` takes exactly one of `metadata_url` / `metadata_xml`**; both or neither is a
  local `ValidationError` before any request.
- **`SamlIdpInfo.ActiveCredentialId` / `NextCredentialId`** are `JsonNullable<Guid>?`: `null` means
  the member was absent, `JsonNullable<Guid>.Null` an empty slot.
- **Open values.** Unknown enum values decode to `Unknown`; an unknown `ScimTargetAuth` /
  `ScimTargetScope` `type` decodes to `ScimTargetAuthUnknown` / `ScimTargetScopeUnknown`, which
  refuses to be sent (local `ValidationError`).
- **`ScimTargetInput.ExpectedUpdatedAt` is a `string`, sent exactly as given** (§31.3 rule 4,
  contract 1.60). The server compares it with the stored version at nanosecond precision, which a
  `DateTimeOffset` cannot hold, so pass the `updated_at` string you read — `ToInput()` does it for
  you from a target this SDK decoded. A `409` (`ConflictError`) means another write landed: read
  again and retry; the SDK never retries it.
- **No write is retried**, `PATCH` included.

## SSF receiver (CONTRACT.md §32.7)

`Axiam.Sdk.Ssf.SsfReceiver` is the relying party's half: it verifies Security Event Tokens and polls
a stream.

```csharp
var receiver = new SsfReceiver(client, new SsfReceiverOptions
{
    Issuer = "https://iam.example/t/<tenant>",
    Audience = "https://rp.example",
    Keys = SsfKeySource.FromJwksUri("https://iam.example/t/<tenant>/oauth2/jwks"),
    AccessTokenProvider = async ct =>
        (await client.LoginClientCredentialsAsync(new LoginClientCredentialsParams { Scope = "ssf.manage" }, ct)).AccessToken,
});

// Push (RFC 8935). First the transmitter's Authorization header, the value set on the stream,
// compared in constant time: nobody else gets to make this endpoint parse a SET or fetch a key.
if (!CryptographicOperations.FixedTimeEquals(
        Encoding.UTF8.GetBytes(request.Headers.Authorization.ToString()), Encoding.UTF8.GetBytes(pushAuthorization)))
{
    return Results.Unauthorized();
}

// Then verify, and answer 400 {"err": ...} with the RFC 8935 code on a refusal.
try
{
    SecurityEvent e = await receiver.VerifySetAsync(compactSet);
    // e.EventType == SsfEventTypes.SessionRevoked, e.SubId, e.Event ...
}
catch (SetVerificationError refused)
{
    return Results.Json(new { err = refused.FailureReason.PushErrorCode() }, statusCode: 400);
}

// Poll (RFC 8936): acknowledge what you processed, refuse what failed — on the NEXT call. A
// `replayed` SET was accepted by this receiver before: acknowledge it, never report it (§34.2 P2).
// `page.Unjudged` (a key fetch or the store failed part-way) is neither: leave it to be re-offered.
SsfPollResult page = await receiver.PollAsync(streamId, new SsfPollOptions { ReturnImmediately = true });
Process(page.Events);
await receiver.PollAsync(streamId, new SsfPollOptions
{
    Ack = page.Events.Select(e => e.Jti)
        .Concat(page.Refused.Where(r => r.Reason == SetFailureReason.Replayed).Select(r => r.Jti))
        .ToList(),
    SetErrs = page.Refused.Where(r => r.Reason != SetFailureReason.Replayed)
        .ToDictionary(r => r.Jti, r => SetErr.FromReason(r.Reason)),
});
```

- **Nine checks, in order** (malformed → `typ` → `alg` `EdDSA` or `ES384` → `kid` in the configured JWKS →
  the JWK's signature → `iss` → `aud` → SET claim rules → replay), each refusal a
  `SetVerificationError` (an `AuthError`) with a typed `FailureReason`. Keys come only from the
  configured `jwks_uri` (or a discovery document whose `issuer` matches); `jwk`/`x5c` headers are
  never honoured. An unknown `kid` costs one JWKS refetch, at most once a minute. A JWKS that cannot
  be fetched is a `NetworkError`, not a verdict on the SET.
- **The key cache expires** `JwksCacheTtl` (5 minutes by default) after the fetch that filled it,
  and never later than 10 minutes — a longer setting is clamped for the receiver and reported as a
  `ConfigClampedEvent` (§34.2 P6). A **failed** fetch counts toward the once-a-minute limit: a SET
  inside the minute after one makes no fetch and is a `NetworkError`, so a JWKS outage is not one
  fetch per SET. A successful fetch does not count.
- **`iat` is bounded on both sides**: no older than the replay window and no more than 300 s ahead,
  so keep the clock synchronized. The default `MemoryReplayStore` forgets everything on restart and is
  not shared between instances: use a persistent, shared `IReplayStore` in production.
- **Cancellation is no failure.** SETs that need the same key fetch share it, and it is no caller's:
  cancelling `VerifySetAsync` neither counts as a failed fetch nor opens the once-a-minute limit. A
  cancelled `PollAsync` returns the events it had recorded, with the rest in `Unjudged`.
- **A verified SET is recorded.** The replay window defaults to, and cannot be set below, seven
  days (`IReplayStore` is pluggable; `MemoryReplayStore` is the default — bounded in time by the
  window, unbounded in count). A store has three answers (§34.2 P4): first sighting (`true`),
  already seen (`false`) and **cannot answer** — which is an exception, never `false`. A store that
  throws gives **no verdict**: `VerifySetAsync` raises a `NetworkError` (cause chained) with no reason
  code, the `jti` is not recorded, and the SET is never accepted nor read as `replayed` (which §34.2 P2
  would have you acknowledge, losing an event nobody processed). A push endpoint answers it `5xx`. A
  polled SET you neither acknowledge nor refuse is re-offered and then reads as `replayed` —
  acknowledge what you process.
- **A poll never keeps a `jti` it does not return** (§34.2 P1). A key fetch or a store that fails
  part-way through a batch leaves that SET **unjudged** — not recorded, in neither `Events` nor
  `Refused`, listed in `Unjudged` — and the rest of the batch asks the store nothing: a later SET
  that passes the other checks is unjudged too, one that fails them is refused as usual, and the
  SETs already judged are returned. Such a poll raises nothing, so it emits an `SsfUnjudgedEvent`
  (§19.1 `ssf_unjudged`: the count and the cause, `KeyFetch` or `ReplayStore`) to make the outage
  visible. When nothing had been recorded yet, `PollAsync` raises the failure instead.
- **`PollAsync` acknowledges nothing itself**, sends only the members you set (`{}` when none),
  carries no session, and is retried only on a transport failure, `5xx`, `408` or `429`.
- `malformed`, `invalid_type` and `replayed` are not RFC 8935 codes; `PushErrorCode()` answers them
  as `invalid_request`.

## CIBA (CONTRACT.md §33)

Client-initiated backchannel authentication, poll and ping mode, on `AxiamClient`. The client must
be confidential: `OidcClientSecret` (`client_secret_post`), or a §6.1 client certificate
(`tls_client_auth`, `client_id` only) — without either the calls fail locally with an `AuthError`.

```csharp
// Poll mode.
CibaInitiateResponse initiated = await client.CibaInitiateAsync(new CibaInitiateParams
{
    Scope = "openid payments",
    Hint = CibaUserHint.LoginHint("alice"),          // or CibaUserHint.IdTokenHint(idToken)
    BindingMessage = "Pay 42 EUR to ACME",
});
try
{
    OidcTokenSet tokens = await client.CibaAwaitAsync(initiated);
}
catch (OAuthProtocolError e) when (e.IsAccessDenied) { /* the user said no */ }
catch (OAuthProtocolError e) when (e.IsExpiredToken) { /* nobody answered in time */ }

// Ping mode: AXIAM calls your endpoint; check it, answer 204 at once, then poll ONCE.
var notification = Sensitive<string>.Wrap(RandomToken());
CibaInitiateResponse pinged = await client.CibaInitiateAsync(new CibaInitiateParams
{
    Scope = "openid",
    Hint = CibaUserHint.LoginHint("alice"),
    Delivery = CibaDelivery.Ping(notification),
});

app.MapPost("/ciba/notify", async (HttpRequest request) =>
{
    string body = await new StreamReader(request.Body).ReadToEndAsync();
    var headers = request.Headers.SelectMany(h => h.Value.Select(v => KeyValuePair.Create(h.Key, v ?? "")));
    Sensitive<string> authReqId = client.CibaHandlePing(headers, body, notification);   // no I/O
    _ = Task.Run(() => client.CibaPollAsync(new CibaPollParams(authReqId)));
    return Results.NoContent();
});

// Signed form (§33.2): the registered algorithm and your key — no defaults.
CibaRequestSigner signer = CibaRequestSigner.FromPem(CibaSigningAlg.ES256, Sensitive<string>.Wrap(pem), kid: "k1");
await client.CibaInitiateAsync(new CibaInitiateParams { Scope = "openid", Hint = CibaUserHint.LoginHint("alice"), Signer = signer });
```

- **`CibaInitiateAsync` is never retried** (any status, any transport error): each accepted call
  stores a request and may notify a person. A success proves nothing about the user — AXIAM answers
  a hint naming nobody exactly like a real one.
- **`CibaAwaitAsync`** waits one `interval` before the first poll (5 s when absent), adds 5 s per
  `slow_down` for good, loops on `authorization_pending`, `rate_limit_exceeded` and transient
  failures, and stops at `expires_in` with a local `expired_token`. It takes an `ICibaClock` for
  tests. It does not adopt the tokens as the client's credential. In ping mode do not loop: poll
  once from the ping handler, and fall back to `CibaAwaitAsync` only after half of `expires_in`.
- **`CibaPollAsync`** surfaces `authorization_pending`, `slow_down`, `access_denied`,
  `expired_token` and `invalid_grant` as `OAuthProtocolError` (not retried); a request is redeemed
  once — store the tokens first.
- **`CibaHandlePing`** checks exactly one `Authorization: Bearer <token>` with
  `CryptographicOperations.FixedTimeEquals`, and a JSON body with a non-empty `auth_req_id`.
- **Signed form**: PS256 (RSA-PSS), ES256 (P-256) and EdDSA (Ed25519, via BouncyCastle), the key
  probe-signed at construction; the form then carries only client authentication and `request`.
  `auth_req_id`, the notification token, the key and the `request` string are never rendered.
- The discovery document's `backchannel_authentication_endpoint` is used (its
  `mtls_endpoint_aliases` entry on an mTLS client — the seventh alias, §21.3.1); without it the
  server does not support CIBA and `CibaInitiateAsync` raises an `AuthError`.

## Writes are sent once (CONTRACT.md §34.2 P11)

A write this SDK does not retry (`POST`, `PUT`, `PATCH`, `DELETE`) is also not re-sent by the HTTP
library underneath it. `SocketsHttpHandler` re-sends a request that gets no response byte when the
connection drops — measured against a server that reads a request and closes the connection, a
request with **no content** reached it **four times** — and .NET has no switch to turn that off. So
every write goes on a **fresh connection that is not reused afterwards** (a private
`SocketsHttpHandler` with `PooledConnectionLifetime = TimeSpan.Zero`, `Connection: close`, and an
empty content where the caller built none), sharing the client's cookie jar and TLS policy. The
requests §16 itself retries — `Authz.CheckAccessAsync`, `BatchCheckAsync`, `CibaPollAsync` and
`SsfReceiver.PollAsync` — keep the shared pool. A write now costs a connection, which is the price
of "at most once". The gRPC channel and a handler you supply through
`IHttpClientFactory` (`AxiamHttpClientFactory.ConfigureFactoryHandler`) are not covered.

## Grpc.Tools exception

The C# SDK is the **one documented exception** to the `buf` codegen pipeline every other
AXIAM SDK uses. Rust, TypeScript, Python, Java, PHP and Go all run `buf generate` to produce
gRPC stubs from `proto/axiam/v1/`. The C# SDK uses **`Grpc.Tools` MSBuild codegen** instead:
the `.proto` files are included via `<Protobuf Include="../proto/axiam/v1/*.proto" />` in
`Axiam.Sdk.csproj` and stubs are generated into `obj/` at build time by the `Grpc.Tools`
package, not by buf. This repository therefore carries no `buf.yaml`/`buf.gen.yaml`.

This exception is intentional and approved (D-01). The C# SDK still tracks the same
`proto/axiam/v1/` definitions as the buf pipeline; only the codegen toolchain differs.

## Status

`Axiam.Sdk` (REST + gRPC + AMQP + the §22 reactor runtime + `Sensitive` + JWKS) and `Axiam.Sdk.AspNetCore`
(middleware + DI + policy authorization) are both fully implemented and tested. See
the Quickstart above and [`examples/`](examples/) for runnable code.

## Client quality-of-life (CONTRACT.md §16–§19)

### Retry policy (§16)

Read-only authorization checks retry transient failures under the contract's normative table:
**3 attempts** (1 initial + 2 retries), 200 ms base, 5 s cap, **full jitter** (uniform over
`[0, backoff]`), and `Retry-After` honored as a **floor**.

> **This is new behaviour.** `MaxRetryAttempts`, `RetryBaseDelay` and `RetryMaxDelay` have
> existed on `AxiamClientOptions` since the beginning — defaulted, documented, and asserted in
> tests — but their own doc comment said they were "not yet wired into any call path", and
> nothing read them. **The SDK performed no read-only retries at all.** They are wired now.

Only failures that could plausibly succeed on a second attempt are retried: transport errors,
`408`, `429`, `5xx`. A `401` or `403` is an answer, not a transport failure, and surfaces after
exactly one attempt. Nothing that changes server state is ever retried.

```csharp
// Turn it off if you own your own retry layer — you know your deadline, this SDK doesn't.
var options = new AxiamClientOptions { BaseUrl = baseUrl, TenantId = "acme", RetryEnabled = false };
```

**Values above the contract's are clamped down, not honored.** §16.1 permits an SDK to *lower*
the attempt cap or disable retry outright, never to raise it — a caller who could raise it turns
one client into the thundering herd the policy exists to prevent. Setting `MaxRetryAttempts = 10`
gets you 3; setting 1 gets you 1. The same applies to `RetryBaseDelay` and `RetryMaxDelay`.

### Deterministic shutdown (§18)

`Dispose()` releases the client's local resources. It is idempotent — `Interlocked` means even a
concurrent double-dispose does the work once — and any call afterwards throws
`ClientClosedError` rather than silently reconnecting. It is an `ObjectDisposedException`, the
.NET-idiomatic type, so a caller's existing handlers keep working.

**`Dispose()` does not log out.** It never reaches the network. The server-side session
deliberately outlives the client object — that is what lets a process restart and resume — so a
`Dispose()` that logged out would silently end every user's session on each deploy. Call
`LogoutAsync()` first if ending the session is what you want.

**What logout and close leave behind: nothing** (§9 rule 9, §18.1 rule 3). `LogoutAsync()` clears the client's
cookies at every path, its stored tokens, a device token and the CSRF token **whatever the server answers**: an
error status, a timeout or no answer included (the error still surfaces, and the server-side session may then
still exist until it expires). The server needs a valid access token to end a session: when yours has expired,
`LogoutAsync()` uses the refresh cookie once, for that logout only, and nothing of it is stored. A refresh refused
with `401` is an error like any other (it does not prove that the session is over), and only a `204` of the
logout is success. A refresh that was already running and failed still lets the logout be sent once with the
token held. **After a failed `LogoutAsync()` do not tell the person that they are signed out**: say that the
sign-out could not be confirmed. `Dispose()` clears them too, so a gRPC client that outlives it has no token.
Afterwards an authenticated call fails with `AuthError` without a wire call. A client that holds a credential of
its own (a §6.1 client certificate) is not affected over REST. Over gRPC the server wants an access token from
everybody, so a call without one fails with `AuthError` and is not sent, also with a client certificate, and also
when your own code supplies the token to `AuthInterceptor`.

**One client, one session at a time** (§9 rules 8 and 9). Every answer belongs to the session its request was sent
under. After a sign-in, a logout or `Dispose`:

- a late answer of the earlier session stores no cookie or CSRF token, and its late `401` is not refreshed or sent
  again;
- a sign-in that was overtaken by a later sign-in, a logout or `Dispose` sends nothing more, neither the OPAQUE
  `login/finish` nor the password of its fallback, fails with `AuthError` and is not adopted;
- `ListAllAsync`, manifest `PlanAsync`/`ApplyAsync`, a waiting §16 retry, `DeviceLoginAsync` and `CibaAwaitAsync`
  stop with `AuthError` before their next request;
- the decision memo is empty.

A device grant or CIBA answer that arrives after such a change is dropped, and `DeviceLoginAsync` or
`CibaAwaitAsync` fails with `AuthError`.

**`LogoutAsync()` ends only the session this client signed in to.** The token sets that `DeviceLoginAsync`,
`CibaAwaitAsync`, `LoginWithProviderIdTokenAsync` and `LoginClientCredentialsAsync` return are yours: the client never adopts
them, and a logout does not touch them. If you hold a refresh token of a device grant or CIBA, end that grant with
`RevokeAsync`, passing the newest refresh token, from a client with the `OidcClientId` the grant was issued to.

**A password or a single-use proof is sent once** (§5.2 rule 4). A request that carries `current_password`, a TOTP
code, a passkey answer, a provider's `state` and `code`, or a reset, verification or setup token is not sent again
after a `401`, and its `401` starts no refresh: you get the server's error. When the access cookie has already
expired, the client refreshes first and then sends the request.

A sign-in replaces the earlier session whole: its access, refresh and CSRF cookies, and the tenant
`OpaqueEnrollmentForSelfAsync` uses, go in the same step. An answer that signs nobody in changes nothing: a `200`
without an access cookie the client can send back to `BaseUrl` (a `Secure` cookie on plain `http`, for example)
fails with `AuthError`, and the earlier session stays.

### Telemetry hooks (§19)

Wire metrics without this package depending on any metrics library:

```csharp
var options = new AxiamClientOptions
{
    BaseUrl = baseUrl,
    TenantId = "acme",
    TelemetryHook = e =>
    {
        switch (e)
        {
            case RequestEndEvent end:
                histogram.Record(end.Duration.TotalMilliseconds, /* labels */);
                break;
            case RetryEvent retry:
                counter.Add(1, /* labels */);
                break;
        }
    },
};
```

- **A hook that throws cannot fail the operation that fired it.** One exception:
  `OperationCanceledException` is re-thrown rather than swallowed, since hiding a cancellation
  the caller asked for is a correctness concern rather than a metrics one.
- **No event payload can carry a token.** The event hierarchy is closed — `TelemetryEvent`'s
  constructor is `private protected`, so no type outside the assembly can derive from it — with
  fixed property lists.
- **Path templates, not URLs**, so a metric label cannot become a cardinality bomb.
- **Beyond requests:** `RetryEvent` (§16.5), `RefreshEvent` (§9), `ConfigClampedEvent` (a setting
  the SDK clamped, once, at construction) and `SsfUnjudgedEvent` (an SSF poll that left SETs
  unjudged, contract 1.60). See [`examples/TelemetryHook`](examples/TelemetryHook).

One `RequestStartEvent`/`RequestEndEvent` pair is emitted **per attempt**, so you can count real
wire calls.

### Decision memo (§17) — opt-in, off by default

An optional TTL-bounded cache for authorization checks. **Disabled by default**, because §11.2
rule 6's ban on caching authorization decisions is still the default behaviour.

```csharp
var options = new AxiamClientOptions
{
    BaseUrl = baseUrl,
    TenantId = "acme",
    DecisionMemoTtl = TimeSpan.FromSeconds(5), // TimeSpan.Zero (the default) = off
};
```

**What you are accepting.** The staleness bound is the TTL, in *both* directions: a grant
revoked on the server can still read as allowed for up to the TTL, and a grant just added can
still read as denied for up to the TTL.

> **Reads-your-own-writes is not guaranteed.** An admin UI that grants a role and immediately
> re-checks is the case that breaks, and it breaks silently. If that is your workload, leave this
> off.

The TTL is clamped to 5 seconds rather than rejected. Allows and denies are memoized identically
— asymmetric caching would leak which outcome occurred through latency. Failures are never
memoized: caching a transport error as a deny would turn a blip into a TTL-long outage. The memo
is cleared on `LoginAsync`, `VerifyMfaAsync`, `RefreshAsync` and `LogoutAsync`, since entries are
keyed by subject rather than by session. It is thread-safe.

## Server behaviour to know (AXIAM 1.8.0 or later)

- **Strict revocation over gRPC** refuses what REST refuses, with `UNAUTHENTICATED`: a user's token
  whose session is over or cannot be read (it fails closed), and a user's token that names no
  session, such as one of the device grant.
- **`prompt` and `max_age=0`.** For a client registered to honour them, an authorization request
  can end in `login_required`. Do not retry it automatically, and never send `axiam_login_hop` or
  `axiam_consent_hop`.
- **OPAQUE and the password sign-in.** If you fall back from a failed OPAQUE exchange to a password
  sign-in, one mistyped password counts as **two** failed attempts.
- **Apple sign-in settings.** Setting or clearing `apple_team_id` / `apple_key_id` on a federation
  configuration needs `client_secret` in the same request, else `400`.
- **Lock reports.** While a report is open, a `users.update` that sets `status` to `Active` or
  `PendingVerification` answers `409`, as `users.unlock` does. After an unlock do not assume that
  the account is `Active`: read `account_status` of the answer.
