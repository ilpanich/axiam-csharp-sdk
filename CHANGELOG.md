# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Limits of a check (contract 1.77, §11.2 rule 15, §8)

- `BatchCheckAsync` and `BatchCheckDecisionsAsync`, REST and gRPC, send a list of more than 100
  checks as several requests; the server refuses a longer one.
- `AxiamAuthzRequester.CheckAsync` refuses a request over 65536 bytes with a `ValidationError`, before
  it signs or publishes it; the server would drop it unread.
- A `400`, `404` or other `4xx` is no longer retried (§16.3); only a transport failure, `408`, `429`
  and `5xx` are.

### Overlapping sign-in, refresh and logout (contract 1.77, §9 rule 9)

- A sign-in that a logout, a close or a later sign-in overtakes sends nothing more: not its request when
  it was still waiting for a refresh (the server then held a session nobody used), and not the OPAQUE
  `login/finish`. The password fallback of `LoginOpaqueAsync` keeps the place of its sign-in.
- A page walk, a manifest operation, a retry or a polling loop is also stopped when the session changes
  while the credentials of its next request are attached; that one request could go out as the new user.
- The SSO completions on a closed view of an open client no longer end a sign-in of that client.

### Security

- A management call that takes its organization or tenant id from the session goes out only under that
  session's credentials, and fails locally with an `AuthError` if the session changed in between
  (contract §27.4 rule 3, R-29). `OpaqueEnrollmentForSelfAsync` does the same with the principal's tenant.
  A gRPC access check, whose message names the tenant and subject of the session, does so too.

### UMA Protection API (contract 1.77, §20.2 rule 1)

- The PAT is the only credential of a Protection API call. On a signed-in client the session token
  replaced it, and the session cookie went with it.

### Second factor, directory accounts, callback address (contract 1.77)

- New `SecondFactorRequired` (a sub-type of `AuthzError`), `SecondFactorProof`,
  `LinkProof.WithSecondFactor`, `MfaConfirmWithProofAsync`, `WebauthnRegisterFinishWithProofAsync`,
  `Users.DeleteMfaMethodWithProofAsync`, `Users.ResetMfaWithProofAsync` and `WebauthnStepUpStartAsync`.
  A request that carries one of these proofs is sent once.
- A directory account sends its directory password as the current password for every factor, the
  first included.
- `CallbackConfigId` and `Iss` on the SSO completions, and overloads of the two link completions
  that take them.
- `UserInfo.EmailVerified`; `PreferredUsername` can be absent although the `profile` scope was granted.
- A `403` or `409` whose body is not a JSON object is an `AuthzError`, not an
  `InvalidOperationException`.

### Hardening

- `BatchCheckAsync` fails with a `NetworkError`, on REST and gRPC, when the server answers another
  number of results than it was asked for; a short answer was returned as it was.
- `AxiamAuthMiddleware` exempts a `ResourceMetadataUrl` path from authentication only under
  `/.well-known/oauth-protected-resource`.

### Introspection and possession (contract 1.77, §10.3 rule 5, §12.1)

- `TokenValidation.VerifyPossession` and `TokenIntrospection.VerifyPossession` answer `false` for a
  token the server called invalid or inactive; they answered `true` when it carried no `cnf`.
- `IntrospectionResult` gains `Cnf`, `Aud` and `Permissions`, which the REST introspection dropped.

### `https` only, and the custom CA adds (contract 1.77, §6, §12.3 rule 6)

- **Breaking.** An `http` address that is not loopback (`localhost`, `127.0.0.0/8`, `[::1]`) is
  refused with a `ValidationError` before any request: base URL, gRPC target, verifier, feed and SSF
  addresses at construction, discovery-document endpoints before their first use. No opt-out.
- A custom CA now **adds** to the system roots on REST and gRPC, as it already did for AMQP.
- With `ExpectedIssuer` configured, a discovery document naming another issuer is refused.
- A request to another scheme or port of the base URL's host no longer carries the session token.

### The method on the wire decides CSRF (contract 1.77, §3)

- `AxiamAuthMiddleware` asks a cookie-authenticated request for the CSRF token when it carries
  `X-HTTP-Method-Override` or a form body, even if `UseHttpMethodOverride` made it a `GET`.

### `ES384` and the DPoP algorithms (contract 1.77, §12.4 rule 1, §21.7.2)

- Access, ID and logout tokens and SETs are verified with `ES384` as well as `EdDSA`, the algorithm
  taken from the JWK and bound to its key type; a header naming another one is refused. JWKS entries
  the SDK does not know are ignored.
- `DpopVerifier` accepts `PS256`, `ES256`, `ES384` and `EdDSA` only, and **refuses a proof whose
  `alg` header is not its key's**. A `jti` over 256 bytes is refused; its record outlives the
  freshness window by 5 s, and `InMemoryJtiStore` sweeps at intervals instead of on every claim.

### Security: the revocation feed and the SSF receiver (contract 1.77, §10.4, §32.7)

- The feed polls in the background, one fetch at a time, with a 5 s timeout; a guard no longer waits
  for a poll after the first one. The held set ages out after the document's `ttl`. `ETag`,
  `Cache-Control: max-age` and `Retry-After` are honoured.
- `new RevocationFeed(client)` fetches over the client's own HTTP stack (custom CA, TLS floor).
  Three failed polls in a row, and the next success, reach `RevocationFeed.Logger` and, for that
  constructor, the telemetry hook as `RevocationFeedEvent`.
- SSF key fetches are shared by the SETs that need them and no longer end with a caller: a cancelled
  `VerifySetAsync` counts as no failure and opens no once-a-minute limit.
- A cancelled `PollAsync` that had recorded SETs returns them; the rest are `Unjudged`.

### Security: reactor events are bounded, checked as received, and always settled (contract 1.77, §22)

- A body over 1 MiB or nested over 128 levels is refused before it is parsed (§22.3).
- The MAC is checked over the received bytes, which must end in the 64-digit signature, and the body
  is decoded once afterwards. **Breaking.** `ReactorProtocol.VerifyEvent` and `CanonicalEventBytes`
  no longer accept a body with another ending. Events for a name with an accent, or with `&`, `<` or
  `'`, no longer fail verification.
- A handler or listener is waited for only until the event's `timeout_ms` has passed; its token is
  then cancelled and the delivery settled. A reply that cannot be published settles it too.
- Replies are escaped as the server serializes them; a deny reason or patch value with an accent,
  `'` or `&` was refused by the server for its signature.
- **A reactor on `grant.pre_assign` must deny a `grantee_kind` it does not know** (§22.5); the
  `examples/Reactor` handler shows it.

### Security: the manifest sees drift of a grant's effect and scopes (contract 1.77, §27.6.1 item 5)

- `PlanAsync` reported a role grant whose effect or scopes differed from the manifest as converged, and
  `ApplyAsync` left it: a manifest stating `deny` over a held `allow` changed nothing. Both are compared
  now (scopes as a set) and applied as revoke, then grant. **Upgrade note:** the first apply after the
  upgrade can change grants that were reported unchanged.
- Between the two calls the role holds neither grant. When the grant fails,
  `StepOutcome.HoldsNeitherGrant` is `true`; losing a `deny` widens access.
- An empty `GrantSpec.Scopes` now states the whole resource, and `null` states nothing.
  `ManifestBuilder.Grant` without scope keys states nothing.

### Changed: contract 1.77 vendored (CONTRACT.md §34.21)

- `CONTRACT.md` (1.77), `openapi.json`, `management-registry.json`, `proto/` and the new
  `conformance-vectors.json` are vendored; the §27 layer has 218 operations in 30 namespaces.
- The response members 1.10.0 adds are nullable: a server up to 1.9.x omits them (§27.19).
- `FactorProof.TotpCode` and `StateToken` are `Sensitive<string>` (§5.2 rule 4).

### Security

- `SECURITY.md` states how to report a vulnerability and which releases are supported.
- CI: SonarQube analyses pull requests (not from forks) and pushes without lending the build
  its identity. SonarScanner for .NET wraps the build, which ran in the job that holds an OIDC
  token; it now runs in a container without tokens, on a copy of the checkout, and only
  checked analysis records come back. The scanner is fetched at a recorded version and SHA-512.
- CI: DocFX is installed at a recorded version and SHA-512.

## [1.9.0] - 2026-12-31

### Fixed: health, readiness and the cancel link need no session (contract 1.76, §27.4)

- `Platform.HealthAsync`, `Platform.ReadyAsync` and `Privacy.CancelDeleteAsync` were refused with `AuthError`
  without a session, so the owner of an account marked for deletion could not cancel it. They are sent now,
  a `401` to them starts no refresh, and nothing in their answer is stored.
- A sign-in answered `200` with a session and a body that is not JSON succeeds again.

### Security: a private broker CA no longer accepts a certificate that is not for a server

- With a `brokerCaCertificate`, the AMQP connection accepted a broker certificate whose extended key usage
  lacks `serverAuth` (for example `clientAuth` only). It is refused now, as REST and gRPC already did; a
  certificate without any extended key usage is still accepted.

### Fixed: the cancel link and the reset context (contract 1.76)

- `Privacy.CancelDeleteAsync` spends a single-use token and is sent once: no §16 retry, no silent repeat.
- A `200` that is not JSON is a `NetworkError`, not a `JsonException`.

### Security: discovery and broker URIs (contract 1.76)

- A discovery request (`/.well-known/…`) carries no bearer token.
- A broker URI without a host (`amqps:///vhost`) is refused; it used to dial `localhost` with an empty
  server name. **Upgrade note:** name the host.
- No redirect is followed, discovery and JWKS included (now under test).

### Fixed: the two exports return their content (contract 1.76, §27.8)

- `Privacy.DownloadExportAsync` and `Tenants.ExportAuditAsync` return `byte[]`, the body exactly as the
  server sent it. Before, it was thrown away, and the personal export's link works only once.
  **Upgrade note:** the return type changed from `Task` to `Task<byte[]>`; recompile.
- The download is sent once: no §16 retry, and no silent repeat by the HTTP stack.
- The request timeout covers the transfer: a large export can need a longer `RequestTimeout`.
- A broker URI that cannot be used is refused with an `ArgumentException` that repeats neither the URI
  (it can hold a password) nor the parser's message.

### Added: contract 1.76 (CONTRACT.md §34.20)

- `CONTRACT.md` (1.76), `openapi.json`, `management-registry.json` and `proto/` are re-vendored; the
  §27 layer has 216 operations in 30 namespaces. New: `client.EmailTemplates` (eight operations) and
  `Privacy.GetOidcConsentClientAsync`. Both need **AXIAM 1.9.0** or later.
- Optional members `TokensValidAfter`, `AddressHistory`, `LinkDeletionGraceDays` and `Algorithm` (also on
  `WebauthnCredential`).
  `AccountLockReport.ToString()` and `AddressChange.ToString()` print no address.
- A test that a JWKS with two keys verifies both and refuses an unlisted one.

### Fixed: three identifiers are text (contract 1.76, §27.1 rule 2)

- `Users.DeleteMfaMethodAsync`, `Privacy.WithdrawScopeConsentAsync` and `Privacy.DownloadExportAsync` have
  an overload that takes `string`, so `totp`, a URL client id and an export token can be sent.
- **Upgrade note:** the `Guid` overloads are obsolete: a call of one now gets compiler warning `CS0618`
  (a build error where warnings are errors). Pass the value as text.

### Added: a private CA and a client certificate for the AMQP consumer (§8b rules 2 and 3)

- `AxiamAmqpConsumer.StartAsync` has an overload that takes `brokerCaCertificate` and `clientCertificate`,
  as `AxiamAuthzRequester.ConnectAsync` does. Existing calls bind as before.

### Changed: contract 1.76

- `ServiceAccounts.RotateSecretAsync` drops the device token a handle holds for the rotated account.
- A cancelled `Manifest.ApplyAsync` restores a role binding only when the unassign may have taken
  effect, reports a failed restore also when the cancellation hit the unassign, and sends nothing of
  a rebind that was cancelled before it began (§27.6.1).
- A cancellation no longer aborts an unassign that was sent: the restore overtook it on the server,
  was answered `409`, and the subject lost the role. The answer is waited for first.
- `Manifest.PlanAsync` and `Manifest.ApplyAsync` of one client run one at a time. A second apply beside
  an abandoned one (`WaitAsync`) read the gap of a rebind and created the binding without its
  `tenant_scope`.
- A cancelled rebind that found nothing to restore says that the subject may hold no binding.
- The OIDC login callback logs a failed exchange without control characters.
- `RotateSecretAsync` compares and drops the device token under the sign-in guard.
- The ASP.NET Core guard gives every refused credential one `401` text (a token without a subject and
  a missing `DefaultTenantId` had their own) and logs the reason, never the token.

### Changed: the OIDC login callback's error text

- A `401` of the callback says an RFC 6749 error code, or else "the login could not be completed".
  It no longer repeats the query's `error_description` or an error's message; both are logged under
  `Axiam.Sdk.AspNetCore.OidcLogin`.
- `SsfReceiver.PollAsync` refuses a stream id of `""`, `"."` or `".."` before sending: encoded or
  not, it would have named another route.

### Fixed: a directory read-modify-write keeps the grace period

- `DirectoryConfig.ToInput()` did not copy `LinkDeletionGraceDays`, so writing the result back with
  `Directory.SetAsync` reset it to the server's default.

### Fixed: a timed-out management request is a `NetworkError`

- It surfaced as `TaskCanceledException`, as if the caller had cancelled, although §2 maps a timeout
  to `NetworkError`. A GET is now retried like other transport failures (§16), and a timed-out half of
  a role rebind is a failed step instead of a thrown cancellation. **Upgrade note:** code that caught
  `TaskCanceledException` for a management timeout must catch `NetworkError`.

### Added

- A private CA and a client certificate for the consumer

- The registered credential carries its algorithm; two-key JWKS tests

- The hand-checked parts of contract 1.76

### Changed

- Re-vendored `openapi.json` and `management-registry.json`. The spec gains the browser-only
  `POST /oauth2/authorize/logout`, AXIAM's own sign-out confirmation, which no SDK operation calls.
  That re-vendoring changed neither the SDK's API nor `CONTRACT.md`; contract 1.76 is above.

- Cover the refusal, retry and deadline paths of contract 1.76

- Hold the shared refresh until all five callers have started

- A large export can need a longer timeout

- re-vendor CONTRACT.md

- The sign-out question of AXIAM 1.9.0, with the logout URL in the PAR example

- Contract 1.76 in the README and CHANGELOG

- re-vendor contract 1.76 and regenerate the management surface

- Cover the logout-token clock skew limit

- re-vendor openapi.json and management-registry.json

### Fixed

- The answer to an anonymous call is not adopted

- Health, ready and cancel_delete need no session

- A sign-in with an unreadable 200 body succeeds again

- cancel_delete is sent once; no parser exception from a 200

- No bearer to discovery, no broker URI without a host

- A private broker CA requires a server certificate

- The two exports return their content

- No broker URI in an error

- One manifest run per client at a time, and the review's corrections

- Do not abort a sent unassign when the apply is cancelled

- Take the three text identifiers as text

- Repeat only an RFC 6749 error code from the login callback

- Fixed text on a refused OIDC callback; refuse an SSF stream id that names another route

- Carry link_deletion_grace_days in the read-modify-write copy

- One generic 401 text, and a log record for a refused token

- A cancelled or timed-out rebind follows contract 1.76 §27.6.1

- Drop the held token when its account's secret is rotated

- Keep a nonce through the last instant its message is accepted

- Refuse a signed body that names another tenant

### Added: tests for the logout-token clock skew limit

- Tests show that `VerifyLogoutTokenAsync` never allows more than 60 seconds of drift, whatever
  `OidcClockSkewSeconds` says, and uses 60 for zero or a negative value. No behaviour change.

### Fixed: the AMQP event consumer refuses a body of another tenant (contract 1.76)

- A correctly signed message whose `tenant_id` is not the consumer's `tenantId`, compared as UUIDs, is
  nacked without requeue as `malformed`; the handler does not run and the nonce is not recorded
  (CONTRACT.md §8).
- **Upgrade note:** `AxiamAmqpConsumer.StartAsync` now throws `ArgumentException` for a `tenantId` that is
  not a UUID (a tenant slug, for example), before it connects.

### Fixed: a nonce is kept through the last instant its message is accepted

- `ReplayGuard` dropped it exactly there, so a replay at that instant was accepted. It now keeps it
  one second longer, as the other SDKs do.

## [1.8.0] - 2026-12-28

### Fixed: closing releases the refresh guard's cancellation source

- `RefreshGuard.Dispose` now disposes the source it cancels and may be called again. A caller that
  races the close still gets `AuthError`, never `ObjectDisposedException`.

### Added

- `Opaque.OpaqueEnrollment.ToManagementModel()` gives the type `CreateUserRequest.Opaque` takes; the
  two had to be converted by hand.

- `AxiamOptions`/`AxiamClientOptions`: `ExpectedAudiences`, `AcceptAnyTenantAudience`, `AcceptPermissionTokens`
  (and the same three on `JwksVerifier`); `JwksVerifier.ReadPermissions`;
  `ClaimsPrincipal.GetAxiamPermissions()`.
- `AxiamOidcLoginOptions.TenantId`.
- Manifests bind one role to one subject on several resources; `PlanChange.Remove`, `ApplyStatus.Removed`.
- `ReplayGuard.Forget` is public.
- `IdTokenFailureReasons.IdTokenMissing`.

- Convert an OPAQUE enrolment for user requests; assertions in conformance cases

- Vendor the final contract 1.75; client_ip and registration-token revocation

- MyProviderLinks.Managed; document what a person can do next (contract 1.75)

- step-up, proof choice and link offers (contract 1.75)

- Verify the v2 signature (H-131, CA-08)

- Record the further hybrid groups as declined (PQ-1)

- One role on several resources for one subject (RS-1)

### Fixed: an empty tenant scope is refused, not dropped (CONTRACT §5.2.3 rule 1)

- A role manifest no longer carries an empty `TenantScope` the server holds as an absent one, which
  would reach every tenant: the plan is refused before any write. The read models keep `[]` as sent
  instead of turning it into `null`.

### Fixed: a sign-in sends nothing of the previous session (CONTRACT §9 rule 10)

- A sign-in request, the start of an OPAQUE login included, no longer carries the previous session's
  access or refresh cookie, CSRF cookie or header, or bearer. The federation binding cookie is still
  sent.

### Fixed: `LoginOpaqueAsync` surfaces the pending MFA setup (§23.2)

- **Upgrade note:** a `403 mfa_setup_required` from the OPAQUE login is now the same
  `MfaSetupRequired` result `LoginAsync` returns, not an `AuthzError`. Check it before treating a
  result as signed in, as for `LoginAsync`.

### Fixed: an empty tenant scope is refused, not dropped (CONTRACT §5.2.3)

- **Upgrade note:** `Roles.AssignToUserAsync`, `AssignToGroupAsync` and
  `AssignToServiceAccountAsync` with an empty `TenantScope` now throw `ValidationError` and send
  nothing. Before, the field was left out, which assigns the role for every tenant it reaches. Pass
  `null` for that. The three request records no longer turn an empty list into `null`.

### Added: the rest of contract 1.75

- `TokenExchangeParams.ClientIp`: the end user's address as your backend saw it, sent as
  `axiam_client_ip` (§15.2 rule 11). It is a statement, not evidence.
- `Oauth2Clients.RevokeRegistrationTokenAsync` ends an initial access token that was not used
  (`ConflictError` for a used one), and `RegistrationTokenResponse.RevokedAt`.
- `AccountLockReport.PreviousStatus`. After an unlock, do not assume the account is `Active`.
- `ManagesAccounts` on federation configurations and `AllowedClientIds` and `SingleUse` in the token
  exchange block; a server up to 1.7.1 does not send them and they read as `false`, `[]`, `false`.
- Vendored `CONTRACT.md`, `openapi.json` and `management-registry.json` are the final 1.75
  (207 operations).

### Documentation

- The directory's `external_id` attribute must be one users cannot write; `RestartRequired` can be
  `true` beside a number; only AXIAM's own `404` counts as a removed assignment; which `tenant_scope`
  a new manifest assignment carries.

### Added: `MyProviderLinks.Managed` (CONTRACT §38 rule 19, contract 1.75)

- `true` when a provider manages the account's links; `false` when the server does not send it.

### Changed: the webhook signature header is read as the contract says (CONTRACT §13.3, contract 1.75)

- An element without `=` is a key with an empty value, so a bare `t` or `v2` counts; only spaces and
  tabs are removed around keys and values. The 40 shared vectors pass.
- The README deduplication example answers `503` for a delivery still in progress.

### Changed: only a confirmed logout is success (CONTRACT §9 rule 9, contract 1.75)

- **Upgrade note:** `LogoutAsync` now throws when the refresh it needs is refused with `401` (before:
  it completed), and for any answer of the logout other than `204`. The client is cleared either way.
  After an exception, do not tell the person that they are signed out.
- A refresh already running that fails, a `401` included, no longer ends the call: the logout is
  sent once with the access token held, and no second refresh is made.

### Added: provider linking, step-up and link offers (CONTRACT §38, contract 1.75)

- `StartProviderLinkStepUpAsync`, `CompleteProviderLinkStepUpAsync` (`ProviderLinkStepUp`),
  `StartProviderLinkWithProofAsync`, `UnlinkProviderWithProofAsync`, `LinkProof` with `LinkProof.Password` and
  `LinkProof.StepUpToken`.
- `GetProviderLinkOfferAsync` (`ProviderLinkOffer`), `DeclineProviderLinkOfferAsync`,
  `AcceptProviderLinkOfferAsync`.
- `MyProviderLinks.StepUp` and `.FirstPassword`, `LinkedProvider.CanStepUp`; `AuthzError.ReasonCode`,
  `.ServerMessage`, `.LinkOffer`; `AuthError.ErrorCode`, `.ReasonCode`, `.ServerMessage`.
- Each new operation is sent once; a `401` starts no refresh.

### Webhook signature v2 (CONTRACT §13, contract 1.75)

- `AxiamWebhooks.Verify` has an overload taking `WebhookVerifyOptions` (`DeliveryId`, `EventType`, the
  `X-Axiam-Delivery` and `X-Axiam-Event` headers as received; `RequireV2`; `Tolerance`). It checks the `v2`
  signature, which covers both values: with a `v2` present and both given, a wrong `v2` is refused whatever
  `v1` says. A header with only `v2` is accepted. The old form stays and checks `v1`.
- New: `WebhookVerifyOptions`, `WebhookSignatureVersion`, `WebhookEvent.SignatureVersion`.
- **Behaviour changes:** `WebhookEvent.DeliveryId` is no longer the body's `id`. It is the signed
  `X-Axiam-Delivery` after `v2`, and `null` after `v1`: do not deduplicate on the body's `id`. After `v2`,
  `EventType` is the signed `X-Axiam-Event` value. `t` must be digits only, and a stale delivery is now
  reported as stale before its signature is checked.
- Upgrade order: the server, then the SDK, pass the two headers, then switch `RequireV2` on.
- Deduplicate by claiming the key atomically with a short lease, extending it to at least 24 hours after the
  work succeeded and releasing it on failure.
- After `v1` the event type is the body's `event` member, which AXIAM's user events do not have. Do not read
  `X-Axiam-Event` in its place: `v1` does not sign it.

### Fixed: a manifest `ApplyAsync` treats a `404` on an unassign as removed

- AXIAM 1.8.0 or later answers `404` when a role is unassigned on a scope the subject does not hold it on.
  `Manifest.ApplyAsync` counts that as removed (for a `Remove` and for the first half of an update, which then
  restores nothing) and goes on; other errors are reported as before. A direct `Roles.UnassignFrom*Async` call
  still throws `NotFoundError`.
- Only AXIAM's own `404` counts: the body must be a JSON object whose `error` is `not_found`. A proxy's or
  ingress's `404` (HTML or empty) fails the step, as before the change. `AuthzError.ErrorCode` carries the
  body's `error` member.
- When an update finds the old assignment already gone and the new assignment then fails, the failure says that
  the subject holds no such binding.

### Upgrade notes: what stops working, and what to set

- **Manifest `PlanAsync`/`ApplyAsync` refuse a tenant that holds two resources with the declared name under the
  declared parent**, with `NetworkError` and before any write. They used to reconcile whichever the server listed
  first. Rename or remove one of the two, then run it again.
- **`OidcExchangeAsync` refuses an answer without an `id_token`** (`AuthError`, reason `id_token_missing`), and with
  it "Login with AXIAM" answers `401`. AXIAM issues one for every such exchange; if you see this, look at what
  answers your token endpoint. Refreshes and the other grants are unaffected.
- **A sign-in answered `200` without an access cookie fails with `AuthError`** and leaves the earlier session as it
  was. It used to be reported as a success. The usual cause is a server that marks its cookies `Secure` while
  `BaseUrl` is plain `http`, or a proxy that drops `Set-Cookie`. **Tests** whose fake server answers a sign-in must
  set the `axiam_access` cookie.
- **A gRPC call without an access token fails with `AuthError` and is not sent**, also with a client certificate and
  also when your own function supplies `AuthInterceptor`'s token (`null` or empty). The server refused such calls
  with `UNAUTHENTICATED`, so catch `AuthError` where you caught that `RpcException`.
- **`OpaqueEnrollmentForSelfAsync` needs a sign-in that reported the user.** After a logout, or after a passkey or
  SSO sign-in, it fails with `NetworkError` ("no principal tenant is known") instead of using the earlier user's
  tenant.
- **A `401` on a single-use proof is no longer refreshed and sent again**: `MfaConfirmAsync`,
  `WebauthnRegisterFinishAsync`, `MfaSetupEnrollAsync`, `WebauthnSetupRegisterStartAsync`, `VerifyEmailAsync`,
  `PasswordResetContextAsync`, `ConfirmPasswordResetAsync`, `Privacy.CancelDeleteAsync` and
  `Federation.OidcCallbackAsync`. You get the server's `AuthError`. If the server ended the access token early, sign
  in or call `RefreshAsync()`, then ask the user for a new code.
- **`DeviceLoginAsync` and `CibaAwaitAsync` fail with `AuthError` when the client signed in, signed out or was
  closed while the grant was being answered.** They used to return the tokens. Start the grant again, or run it on a
  client of its own.
- **`LogoutAsync()` on a device handle succeeds** and sends nothing. It threw `AuthError`; remove a `catch` you had
  for that.
- **AXIAM policies ask only about the user the middleware verified in this request.** A `user_id` claim set by
  your own authentication handler, a cookie sign-in or a hand-built `ClaimsPrincipal` passed to
  `IAuthorizationService` is now refused without a server call. Use `AxiamAuthMiddleware` to authenticate, keep
  `UseAuthentication()` before it, and do not copy its identity into a new `ClaimsIdentity`.
- **`AxiamOptions.ExpectedIssuer` is enforced also when you register your own `AxiamClient`.** A token from
  another issuer, or without `iss`, is now `401`.
- **AXIAM's authorization services now apply whatever the registration order.** An application that called
  `AddControllers()` or `AddAuthorization()` first had the framework's ones, so AXIAM policies did not work;
  they do now. An application that registered its own result handler or policy provider first keeps it for
  everything that is not AXIAM's, and AXIAM policy denials get the SDK's answers. A custom
  `IAuthorizationHandler` for `AxiamRequirement` that does not derive from
  `AuthorizationHandler<AxiamRequirement>` now runs beside the default one.
- **A policy you registered under a `resource:action` name is now the one that applies.** It used to be replaced
  by a synthesized AXIAM permission check. Remove it, or add the requirement to it, if you relied on that.
- **A tolerance over 3650 days is refused** with `ArgumentOutOfRangeException` (AMQP and reactor skew, DPoP
  leeway, webhook tolerance, SSF replay window). Set a real one.
- **A guard without an audience no longer starts.** `AxiamAuthMiddleware` throws `ValidationError` while the
  pipeline is built, and `JwksVerifier.VerifyAsync`/`VerifyWithProofsAsync` throw it on the first call. Set
  `ExpectedAudience` (`"axiam:user"` for people, `"axiam:m2m"` for machines) or `ExpectedAudiences`; to keep
  accepting any audience of the tenant, set `AcceptAnyTenantAudience`.
- **UMA permission tokens are refused** by the guards. A UMA resource server sets `AcceptPermissionTokens`.
- **Tokens without a non-empty `sub`, or with a time claim that is `null`, a string, negative or past the year
  9999, are refused.** So is a logout token whose `sid` or `sub` is present but empty or not a string.
- **A `nbf` in the future is refused** on logout tokens (beyond the clock skew, at most 60 s) and on SSF SETs
  (beyond 300 s).
- **`LogoutAsync` now ends the session at the server after the access token has expired.** It used to fail with
  `AuthError`. With a refresh cookie it refreshes once for the logout alone, stores nothing from it, and sends
  the logout; the same happens when the logout is answered `401`. So one `LogoutAsync` can make
  three calls (logout, refresh, logout).
- **A retry or a poll does not continue under another session.** When you sign in, sign out or close the client
  while a call waits to be retried, or while `DeviceLoginAsync` or `CibaAwaitAsync` is polling, the call ends with
  `AuthError` before its next request. A program that signs in on the same client while such a loop waits must
  start the loop again, or use a separate client for it.
- **A call on a closed client raises `ClientClosedError`**, a new `ObjectDisposedException`. A `catch` for
  `ObjectDisposedException` still catches it; a test that expects exactly that type (`Assert.Throws<T>`) must name
  the new one. It now also covers the calls of an `ActingTenant` view whose client was disposed. A gRPC client
  that outlives `Dispose` keeps failing with `AuthError`.
- **Of two sign-ins that overlap on one client, only the later one is kept.** The earlier one fails with
  `AuthError`, as does a sign-in that a logout or `Dispose` overtakes. Before, whichever answered last won.
- **`ListAllAsync` and manifest `PlanAsync`/`ApplyAsync` stop with `AuthError` when you sign in, sign out or close
  the client while they run**, before their next request. An `apply` stopped this way is partly applied; run it
  again in the session you mean.
- **A login, logout or close that overtakes a token refresh** makes the callers waiting on that refresh fail with
  `AuthError`; their requests are not replayed. A login or logout waits for that refresh to finish first.
- **A `401` that arrives after a login, a logout or a close is final.** The request is not refreshed and not sent
  again, over REST and gRPC: the caller gets `AuthError` and decides whether to repeat it. This also holds when the
  login was refused, or is still running.
- **`LogoutAsync` and `Dispose` clear the client's credentials whatever the server answers.** After a failed,
  timed-out or cancelled logout you are signed out locally; sign in again to retry anything, and note that the
  server-side session may still exist until it expires. A logout also waits for a running token refresh even
  when its own token is cancelled.
- **A call that needs a signed-in caller fails with `AuthError`, without reaching the server, when the client
  holds nothing to authenticate with** (never signed in, or after a logout or close). A client with an access or
  refresh cookie, a device token or a client certificate is unaffected. **Tests** that drive a client against a
  fake transport must give it a session (the fake sets no cookie).
- **`RefreshAsync` always calls the server.** It used to return without a call while the last refreshed token was
  still fresh. A `401` on the refreshed token now gets a new refresh too. Each call rotates the refresh token, so
  do not call it in a loop.
- **SSF:** a SET whose `iat` is older than the replay window or more than 300 s ahead is refused. Keep the
  clock synchronized. `IReplayStore.CheckAndRecord` now receives the window plus 600 s.
- **Empty AMQP signing keys and webhook secrets are refused**, and infinite tolerances (`TimeSpan.MaxValue`,
  `Timeout.InfiniteTimeSpan`) on webhooks, DPoP, AMQP, reactors and SSF.
- **A JWK that names another algorithm than `EdDSA` verifies nothing.**
- **Manifests: `apply` now removes assignments.** For a role a subject's bindings name, every direct
  assignment of that role that is not listed is removed. Run `plan` first. Binding one role on several
  resources needs AXIAM 1.8.0 or later. Two specs with one natural name are refused.
- **A `MapAxiamOidcLogin` application whose client has a tenant slug and never signs in** must set
  `AxiamOidcLoginOptions.TenantId`; the login route now throws `ValidationError` instead of failing at the
  callback.
- **Source:** `ApplyStatus` gains `Removed` (an exhaustive `switch` needs the case).

### Changed

- A client timeout that a sign-in under load does not reach

- re-vendor CONTRACT.md (1.75, §5.2.3 rule 1 clarified)

- Test, docs: contract 1.75 final review points

- The late-401 mock answers the logout with 204

- Put two summaries on their own members

- Name the server version as AXIAM 1.8.0 or later

- What an interrupted role rebind leaves behind

- A late 401 of the same session is replayed without a second refresh

- Register the logout before the held refresh is released

- What the guards do not cover on SignalR

- A sid or sub alone, or null, is refused

- Upgrade notes for the late-refresh and nbf rules

- Fix the telemetry hook's build and a doc reference

- Upgrade notes for the audience, permission-token and manifest changes

- State the audience and sign in the client that asks

- Pass the version with /v: on release tags

### Security

- Guards require an audience decision, a non-empty `sub`, and refuse permission tokens unless opted in; an
  opted-in one authorizes only what it lists (`[AxiamAccess]` and policy guards).
- A JWKS key naming another algorithm is unusable.
- A SET's `iat` is bounded on both sides.
- A code exchange without an ID token is refused, and its other tokens are dropped.
- A sign-in replaces the earlier session whole: its access, refresh and CSRF cookies go in the same step. Before, an
  answer that set no refresh cookie left the earlier user's, and the next refresh signed that user in again.
- A manifest is not applied when the server holds more than one resource of the declared name and parent, so roles
  are not bound on the wrong one.
- A gRPC call without an access token is refused locally.
- A single-use proof (a TOTP code, a passkey answer, a state and code, a mailed or setup token) is sent once, as a
  request with `current_password` already was.
- The tokens of a device grant or CIBA that is answered after a login, logout or close are dropped.
- A refresh overtaken by a login, a logout or a close brings nothing back.
- Logout and close clear the client's own credentials: both cookie jars at every path, the device token, the
  stored token pair and the CSRF token (§9 rule 9, §18.1 rule 3). A gRPC client or an acting-tenant view that
  outlives `Dispose` has no token.
- A response belongs to the session its request was sent under: the cookies and CSRF token of a late answer are
  not stored after a sign-in, logout or close (§9 rules 8 and 9). A logout drops the credentials before it is
  sent, so its late answer cannot touch a session signed in meanwhile. A sign-in is stored whole, once its body
  has arrived, and only from a `200`.
- A §16 retry, a device-grant poll and a CIBA poll are not sent after the session has changed (§9 rule 8).
  Before, a retried check could be answered for the newly signed-in user and returned to the earlier caller.
- A request belongs to the session it was sent under: its late `401` never refreshes or replays it under a newer
  one (§9 rule 8).
- `ServeProtectedResourceMetadata` accepts the one audience whether `ExpectedAudience` or `ExpectedAudiences`
  names it.
- Time claims are range-checked on the raw payload before any conversion, and freshness tolerances must be
  finite.
- Empty AMQP keys and webhook secrets are refused.
- OPAQUE: a password holding a NUL character is refused with an `ArgumentException` before the native library
  is called, which would otherwise use only the part before it. **Upgrade note:** an account enrolled with such a
  password was enrolled with the truncated value.
- The AMQP event consumer releases a delivery's nonce when a failed handler requeues it, so the redelivery is
  processed instead of being discarded as a replay.

### Fixed

- `RevokeAsync` works for a public client: without `OidcClientSecret` it sends `client_id` alone. It failed before
  the request, so such an application could not end a grant.
- `ListMyProviderLinksAsync` is refreshed and sent once more on a `401`. It failed until another call refreshed.
- A request with a password or a single-use proof goes out with a fresh token when the access cookie has expired:
  the refresh comes first. A request with a password used to go out without a token and was refused.
- The principal tenant that `OpaqueEnrollmentForSelfAsync` uses ends with its session, and is shared with the
  `ActingTenant` handles of one client. Before, it survived a logout and a sign-in as somebody else.
- A passkey-setup sign-in replaces the session whole: both cookies are adopted, the earlier session's are
  removed, and none stays in the anonymous transport. Before, the client could keep the earlier user's refresh
  cookie and become that user again on the next refresh.
- A client that has been idle longer than the access token lives can refresh again. The server's access cookie
  expires with the token, and the SDK read the tenant and organization for the refresh from it; it now remembers
  them with the session, until logout or close. gRPC clients refresh first where only that cookie has expired.
- The duplicate-name manifest error names the shared name as well as both keys.
- A sign-in call that is refused locally (a blank or missing argument, an already cancelled token) no longer
  fails the requests that are waiting on a token refresh.
- Closing the refresh guard no longer disposes its gate: a queued caller cannot hang, and later calls get
  `AuthError`.
- The text of `AxiamClientOptions`, `DpopVerifier.DpopRequest` and `CibaUserHint` no longer contains the client
  secret, the access token or the hint. `AxiamOptions` is documented as not to be logged with its properties.
- A settled refresh is no longer handed out as if it were current (§9 rule 6(d)): an access token invalidated
  early is refreshed again instead of failing until it nears expiry. A late `401` of a request sent with the
  previous token is still served by the settled refresh.
- Cancelling one caller no longer aborts the token refresh the others are waiting for, and all callers
  waiting on a failing refresh receive that one failure instead of each sending their own.
- `OpaqueExchange` no longer leaks its native state when a server message is missing.
- Cancelling a manifest `ApplyAsync` while it moves a role binding restores the previous binding before the
  cancellation reaches you. If the restore fails, the exception's message says the subject may hold neither.
- A permission check that was still in flight when you signed in as someone else is no longer kept in the
  decision memo, so the new user cannot get the previous user's answer from it.
- A token refresh also clears the decision memo (§17.1 rule 9).
- A device-credentialed client now keys memoized decisions by its `ActingTenant`, and can refresh its token once
  you have signed in with it. The device token itself is still never refreshed.

- A call made while the guard closes gets AuthError

- Dispose the refresh guard's cancellation source on close

- Review findings (carried empty tenant scope, late-challenge tests)

- A sign-in sends nothing of the previous session; refuse an empty tenant scope

- Read the signature header by the contract's rules; 40 vectors (contract 1.75)

- Only a 204 is success; a refused refresh is an error (contract 1.75)

- Count only AXIAM's own 404 as removed; review fixes

- Treat a 404 on unassign as removed (S2-R6)

- Send a single-use proof once (R6, R7)

- Drop a grant answered after a session change (R8)

- Logout on a device handle discards the token and succeeds

- A public client can revoke a token

- A call without an access token fails locally

- A sign-in replaces the earlier session whole (L6, L7, L10)

- Refuse a code exchange without an ID token

- Refuse a manifest the server's resources make ambiguous (M2)

- A retry or a poll is not sent after the session changed (row 18)

- A logout after the access token expired still ends the session (row 17)

- A call on a closed client raises the SDK's own error (O7)

- A cancelled rebind restores the previous binding (O6)

- A late answer changes nothing in a newer session (session matrix)

- A decision memo and a device handle keep to their own session (O3, O4, O5)

- A passkey-setup sign-in replaces the session whole

- Refresh after the access cookie has expired

- Take the user only from the identity AXIAM verified

- Require the configured issuer with an application-registered client

- Registration order, and keep the application's authorization services

- Name the duplicate natural name

- Validate a sign-in call before it changes the session

- A closed refresh guard answers with AuthError

- Refuse tolerances that overflow a date

- Keep secrets out of ToString

- A settled refresh is not handed out again (9 rule 6d)

- Logout and close clear the client's credentials

- A late 401 is not replayed under a newer session

- Serve the metadata when the list option names the one audience

- A late refresh does not bring a session back (9 rule 8)

- Refuse a future nbf on logout tokens and SETs

- Bound time claims and tolerances, require token subjects

- A cancelled caller does not abort the shared refresh (9 rule 8)

- The packaged login handlers carry the tenant (12.8 rule 5)

- One natural name, one manifest spec (RS-1)

- Refuse empty AMQP keys and webhook secrets (D1-D3)

- Bound a SET's iat on both sides (H-116)

- A JWK naming another algorithm verifies nothing (CA-07)

- Guards state their audience and refuse permission tokens (H-059)

- Do not drop a requeued event as a replay (H-058)

- Refuse an OPAQUE password with an embedded NUL (H-054)

### Declined

- `SecP256r1MLKEM768`/`SecP384r1MLKEM1024` and `prefer_strongest_kex` (§6.2 rules 7 and 8): .NET has no
  per-connection key-exchange group setting. See the README.

## [1.7.1] - 2026-12-22

### Changed

- Monthly dependency refresh (2026-12): `RabbitMQ.Client` 7.3.1 (was 7.2.2), `Google.Protobuf` 3.37.1 with
  `Grpc.Tools` 2.86.0, `Microsoft.Extensions.Http` / `Logging.Abstractions` 11.0.1, SourceLink 11.0.101; test
  tooling (`Microsoft.NET.Test.Sdk` 18.13.0, xunit runner 4.0.2, `Mvc.Testing` 10.0.16 / 11.0.1). Target
  frameworks unchanged (net10.0, net11.0).

- Monthly dependency and toolchain update (2026-12)

## [1.7.0] - 2026-12-21

### Added

- **Contract 1.74.** Re-vendored `CONTRACT.md`, `openapi.json` and `management-registry.json` (206
  operations). New `users` operations: `ListLockReportsAsync`, `GetLockReportAsync`,
  `ResolveLockReportAsync`, `InviteProviderLinkAsync`.
- **§38 provider linking (browser flow):** `ListMyProviderLinksAsync`, `StartProviderLinkAsync`,
  `CompleteProviderLinkAsync`, `UnlinkProviderAsync`. The native ID-token link is a MAY and is not
  implemented.
- **§5.2 rule 4 step-up:** optional `currentPassword` on `MfaConfirmAsync`, `WebauthnRegisterFinishAsync`,
  `Users.DeleteMfaMethodAsync` and `Users.ResetMfaAsync`; `UpdateUserRequest.CurrentPassword` and
  `OidcAuthorizeRequest.CurrentPassword` are `Sensitive<string>`. A request carrying `current_password`
  is never re-sent behind a §9 refresh.

- Implement contract 1.74 — provider linking, lock reports, role sources, step-up

### Changed

- **Source-breaking:** `Users.ListRolesAsync` returns `IReadOnlyList<UserRoleAssignment>` (was
  `RoleAssignment`), which adds `Source` (`direct`/`group`, open), `GroupId` and `GroupName`.
- **Behaviour:** `MfaConfirmAsync` and `WebauthnRegisterFinishAsync` gained a parameter before
  `cancellationToken`; a caller passing the token positionally must recompile. `OidcAuthorizeResponse`
  has a required `State`; `OidcCallbackResponse` a required `ExternalAccount`.
- The manifest planner reconciles only a user's direct role assignments (group-sourced rows are skipped).
- A sign-in refused for account status is now a `401` "invalid credentials" (U-5); no SDK change.
- Contract 1.72: re-vendored `CONTRACT.md`. §12.8 now binds the Go SDK's login glue; no new rule, no
  new operation.
- **TLS 1.3 minimum on every transport (contract 1.73, CONTRACT.md §6.3).** REST (including JWKS and
  discovery fetches and §6.1 mTLS), the `IHttpClientFactory` alt path, gRPC and every AMQP connection
  factory now set TLS 1.3 as their minimum protocol version, per client and with no opt-out. The AMQP
  factories previously accepted TLS 1.2. A TLS 1.2-only server, terminator or broker now fails the
  handshake. `Contract173Tls13FloorTests` proves the refusal and the TLS 1.3 success on each transport.
- ASP.NET Core error and metadata responses (`AxiamAuthMiddleware`, `AxiamPolicyHandler`,
  `MapAxiamOidcLogin`, the MCP metadata endpoint) are written with `HttpContext.RequestAborted`, so a
  write is cancelled when the client disconnects (Sonar S8949).

- Share SSO start body, gRPC call and JWT claim helpers

- Leave generated code out of duplication detection

- re-vendor contract 1.73 (TLS 1.3 minimum renumbered from 1.72)

- Import coverage into SonarQube analysis

- Add SonarQube Cloud analysis with secretless (OIDC) authentication

- re-sync CONTRACT.md to 1.72 (SB-05)

### Fixed

- Resolve Roslyn diagnostics reported by SonarQube

- TLS 1.3 minimum on every transport (contract 1.72 §6.3); pass RequestAborted (S8949)

- wave-7 review follow-ups (SB-31, N26/N27)

- Load the OPAQUE library by absolute path (SB-31, N26/N27)

- Pin attestation verification to the release workflow and tag (SB-26 review, N11)

- Resolve origin/main unambiguously in the tag-on-main gate (SB-23, N9)

### Security

- **The OPAQUE library is never resolved by bare name on macOS or Windows (SB-31, audit lead
  N26).** With `AXIAM_OPAQUE_LIBRARY` unset, the `DllImport` resolver returned `nint.Zero`, handing
  `axiam_opaque_ffi` back to .NET's default probing, whose last step is a bare-name `dlopen` /
  `LoadLibraryEx` that may consult the working directory — which could then supply the image that
  later receives the password. On macOS and Windows the resolver now loads only the library in
  the application directory (`AppContext.BaseDirectory`) by absolute path, with
  `DllImportSearchPath.SafeDirectories | UseDllDirectoryForDependencies`, and otherwise refuses;
  OPAQUE then reports unavailable. Linux keeps default probing, whose search reads the
  working directory only through an empty or relative `LD_LIBRARY_PATH` element (refused, see
  below) or a relative `DT_RUNPATH`/`DT_RPATH` of the host (the deployer's).
- **`AXIAM_OPAQUE_LIBRARY` must be an absolute path** on every platform (on Windows,
  drive-qualified or UNC), and is the only candidate when set: a relative value is refused, and
  an override that fails to load no longer falls back to default probing.
- **Linux: an `LD_LIBRARY_PATH` with an empty or relative element is refused** when
  `AXIAM_OPAQUE_LIBRARY` is unset (wave-7 review): the loader reads such an element as the working
  directory, so default probing could find a planted library. The resolver throws
  `DllNotFoundException` (never returns `nint.Zero`) and OPAQUE reports unavailable.
- **Upgrade note (macOS, Windows):** a library found only through the platform loader's search is
  no longer loaded; put it in the application directory or set the variable to its absolute path.

## [1.6.0] - 2026-12-16

### Changed

- Maintenance release — no notable changes since v1.5.7.

## [1.5.7] - 2026-12-15

### Changed

- re-sync CONTRACT.md, openapi.json and the management registry

## [1.5.6] - 2026-12-10

### Changed

- Maintenance release — no notable changes since v1.5.5.

## [1.5.5] - 2026-12-10

### Changed

- Maintenance release — no notable changes since v1.5.1.

## [1.5.1] - 2026-12-07

### Added

- **Contract 1.70 (CONTRACT.md §6.2) — post-quantum key exchange.** REST, gRPC and AMQP offer the hybrid group
  `X25519MLKEM768` first wherever the platform TLS stack does — on Linux, OpenSSL 3.5 or later as loaded by .NET —
  with X25519 kept as the fallback and P-256 listed; it is never required, and below the floor the handshake is
  classical and nothing fails. .NET has no per-connection group setting, so the SDK takes the runtime default and
  changes no process-global TLS state. New capability query `AxiamClient.PostQuantumKexAvailable` /
  `PostQuantumKex.PostQuantumKexAvailable` (`PostQuantumKexAvailability(Rest, Grpc, Amqp)`), derived without
  network I/O from the `ClientHello` the platform stack actually writes. The negotiated group is not exposed:
  `SslStream` cannot report it. `Contract170PostQuantumKexTests` runs the three §6.2 tests per transport against a
  test-only Go TLS 1.3 server built at test time (CI installs Go 1.24); the server's certificate and key are minted
  in-test, none is committed.

- Implement contract 1.70 §6.2 (post-quantum key exchange)

### Changed

- re-sync CONTRACT.md at contract version 1.71

- re-sync CONTRACT.md with all eleven §6.2 posture rows

## [1.5.0] - 2026-12-06

### Added

- **Contract 1.71 (CONTRACT.md §34.15) — ECDSA P-384 and P-521 keys.** `CONTRACT.md`, `openapi.json` and
  `management-registry.json` are re-vendored from `ilpanich/axiam` (`proto/` unchanged) and the §27 surface
  regenerated (`scripts/gen_management.py`): `KeyAlgorithm` gains `EcdsaP384` and `EcdsaP521`, accepted by
  `certificates.generate`, `ca_certificates.generate` and the signing-CA routes. `key_algorithm` on every
  certificate and CA certificate response and list stays an open enum (§27.13 rule 2): an unrecognised value
  decodes to `KeyAlgorithm.Unknown`, which is written as the empty string and so never re-sent as a server
  spelling (§34.4 R-22). A `switch` over `KeyAlgorithm` without a default arm now sees two more members.
  A PEM PKCS#8 P-384 or P-521 key loads as a §6.1 client identity and is presented, and a P-384 / P-521
  server chain trusted through `CustomCaPem` verifies (loopback mutual-TLS tests on Linux; the CA, server and
  client keys and certificates are minted in-test, none is committed). Use `EcdsaP384` for a `Server`
  certificate a browser will validate; browsers refuse Ed25519 and a P-521 TLS leaf.

- Implement contract 1.71 §34.15 (ECDSA P-384 and P-521 keys)

### Changed

- Mint the §34.15 ECDSA TLS material in-test, commit no keys

## [1.4.2] - 2026-12-05

### Changed

- Maintenance release — no notable changes since v1.4.1.

## [1.4.1] - 2026-12-05

### Changed

- Maintenance release — no notable changes since v1.4.0.

## [1.4.0] - 2026-11-28

### Security

Contract 1.68 (security audit 2026-11-14, Wave 2; CONTRACT.md §34.12). **This release changes behaviour:** the
login glue (C7, C6) and the access-token path (N14) refuse what they used to accept, and the `typ`
rule is required from this first release. Read the migration notes below before upgrading. `CONTRACT.md`,
`openapi.json` and `management-registry.json` are re-vendored from `ilpanich/axiam` (contract 1.68; `proto/`
unchanged) and the §27 management surface regenerated (`scripts/gen_management.py`: the audit-log entry gains its
organization member, one description moved), which changes no operation.

- **C7 — login CSRF in `MapAxiamOidcLogin` (§12.8 rule 1).** The callback now completes only for the browser that
  called the login route. The login route sets `__Host-axiam_oidc_bind` (32 CSPRNG bytes, base64url;
  `HttpOnly; Secure; SameSite=Lax; Path=/`, no `Domain`, `Max-Age=600`) and stores its SHA-256 on the state entry
  as the new `OidcStateEntry.BindingDigest`; the callback consumes the entry first and then refuses a missing,
  different or digest-less binding with the uniform `401 authentication_failed`, without exchanging the code and
  without calling `OnSuccessAsync`. Every callback response clears the cookie. On a plain-HTTP loopback
  `RedirectUri` the cookie is `axiam_oidc_bind` without `Secure`, and only there.
- **C6 — open redirect via `?return_to=` (§12.8 rule 3).** `return_to` is kept only as a same-origin relative path
  (a single leading `/`, not `//` or `/\`, no backslash, no control character), at login and again before the
  redirect; anything else falls back to `SuccessRedirect` or the JSON summary. New optional
  `AxiamOidcLoginOptions.AllowReturnTo` widens the rule for values the default refuses; a throwing predicate
  accepts nothing.
- **Login glue, further properties of the C7/C6 release.** The `Location` header of the callback's `302` carries the percent-encoded form of the destination, written by the glue
  (login-glue Decision 7): characters outside the URL-safe set are UTF-8 percent-encoded, a well-formed `%XX` is kept and any
  other `%` becomes `%25`, a lone surrogate becomes U+FFFD, `\` is kept, and the result is pure ASCII (a CR/LF a predicate
  admitted cannot split the header; Kestrel refuses non-ASCII header values).
  The binding cookie is `IsEssential`, so a cookie-consent policy does not suppress it (and every sign-in with it).
  An exception from the store, the hook or the exchange is logged and answered `500 internal_error` with every header
  set so far dropped (a cookie-authentication cookie the hook appended before throwing is not delivered; state the hook
  committed elsewhere, or a cookie registered with `Response.OnStarting`, is not undone) and the clearing cookie on
  the response (§12.8 rule 1d). An `OperationCanceledException` that is not the client's abort (an `HttpClient` or
  database timeout in the hook) takes the same path. `MemoryOidcStateStore` is bounded at
  `MemoryOidcStateStore.MaxEntries` (10 000; the oldest is evicted).
- **C5 — JWKS fetch amplification (§12.4 rule 2).** `JwksVerifier` re-fetched the JWKS for every token with an
  unknown `kid` (50 forged `kid`s caused 50 fetches). It now re-fetches at most once per 60-second window, whatever the
  `kid`, while the cache is otherwise fresh, and rejects the rest from the cache with no network call; a rotated `kid` is
  accepted after the window.
- **N14 — access-token rules 10 and 11 (§10.1).** The access-token path refuses a `typ` other than `at+jwt`
  (compared case-insensitively, with or without `application/`; a header with no `typ` is not refused by this
  rule) and any token whose claim set contains a `purpose` member (the MFA-challenge and WebAuthn-state tokens).
  Rule 12 (`kid` required, no single-key fallback) was already enforced and is pinned by a test.
- `JwksCacheTtl` is clamped: above 300 s becomes 300 s (contract 1.69, see Fixed; earlier 1.4.0 drafts clamped to 10 minutes), zero or negative becomes the 300 s default.
  `OidcExchangeAsync` refuses an empty expected nonce (`AuthError`,
  `nonce_mismatch`) before the code is spent; the ID-token validator no longer treats an empty expectation as a
  match for `"nonce": ""`.

### Added

- **`AxiamAuthzRequester` (§8 "Signed authorization responses"; N2, D-9).** The AMQP authorization requester:
  a signed `AuthzRequest` with a fresh unpredictable `correlation_id` and `nonce` on `axiam.authz.request`, a private
  exclusive auto-delete broker-named `reply_to` queue, and strict verification of the answer over the **received**
  bytes (HMAC-SHA256 under the requester's own tenant subkey and the `key_version` sent; `tenant_id`,
  `correlation_id` and `nonce` bound to one outstanding request; an unsigned response is discarded). `CreateAsync(IChannel, …)` and
  `ConnectAsync(amqps://…, …)`; `CheckAsync` returns `AmqpAuthzDecision`. Disposing a requester cancels its consumer
  (so the reply queue goes away even on a caller-owned channel), and a broker-side cancel of the queue closes it, so a
  later `CheckAsync` throws `ObjectDisposedException` at once instead of timing out. Tests: the four contract vectors, the
  discard matrix, the opt-out, and an end-to-end run over a fake channel.
- `OidcStateEntry.BindingDigest` (optional; a pre-1.68 five-member constructor and the five-out `Deconstruct` are kept) and
  `AxiamOidcLoginOptions.AllowReturnTo`.
- README: the `typ`/`purpose`/`kid` rows of §10.1, the `roles`-claim-only note for `[Authorize(Roles = …)]`, the
  login-glue binding, and the requester.

- **`net11.0` target framework.** .NET 11 went GA on 2026-11-10, so both packages now multi-target `net10.0;net11.0` and ship a `lib/` folder for each; `SupportedFrameworks.Newest` is `"net11.0"`. The test suite runs once per framework, every example builds for both (pass `-f net10.0` or `-f net11.0` to `dotnet run`), and CI installs the 10.0.x and 11.0.x SDKs. The `net10.0` floor is unchanged (supported through 2028-11-14).

### Changed

- Monthly dependency refresh (2026-11): `Microsoft.Extensions.Http` 11.0.0 (it targets `net10.0` too, matching `Microsoft.Extensions.Logging.Abstractions` 11.0.0); the ASP.NET Core test project pins `Microsoft.AspNetCore.Mvc.Testing` per framework (10.0.15 / 11.0.0).

- re-vendor CONTRACT.md 1.69 (§9 rule 7: oidc_refresh single-flight per tenant and token)

- re-vendor CONTRACT.md after the server merged ilpanich/axiam#893

- Mark the simulated application cookie HttpOnly and Secure

- Wait for the callback's middleware before asserting the abort test

- re-vendor CONTRACT.md 1.69 (typed consume, BOM refusal, bounded JWKS stale-if-error; axiam#883)

- re-vendor CONTRACT.md 1.69 wire-form clarification (axiam#883)

- re-vendor CONTRACT.md, openapi.json and the management registry

- Add the net11.0 target framework (monthly update 2026-11)

- Bump coverlet.collector and 3 others

- Bump Microsoft.SourceLink.GitHub from 10.0.403 to 11.0.100

- Bump Microsoft.Extensions.Logging.Abstractions from 10.0.14 to 11.0.0

- Bump the minor-patch group with 6 updates

### Removed

- The AMQP authz requester's unsigned-response opt-out (`AxiamAuthzRequesterOptions.AllowUnsignedResponses`) and the
  `AmqpAuthzDecision.Unsigned` flag, added earlier in 1.4.0 and never released: no AXIAM server sends an unsigned response
  to a reply queue, so the option could admit only a forged one (CONTRACT 1.69 §8, server #881). The requester requires a
  1.68 server; a response with no `hmac_signature` is discarded as `unsigned`. During a rolling upgrade from a pre-1.68
  server use REST or gRPC authorization.

### Fixed

- **Cross-SDK alignment, wave B2 (OI-35; axiam#883; owner decisions D-8, D-9, D-10; contract 1.69).**
  - **D-8, the discard event.** `AxiamAmqpConsumer` logs, for every discard, exactly one warning with `timestamp`,
    `exchange`, `routing_key`, `tenant_id` (the consumer's own configured tenant, never read from the body) and `reason`
    (`malformed`, `unsigned`, `signature`, `key_version`, `stale`, `replay`), in the normative order of §8 rule 4; no
    signature, nonce, key or body is logged. The reason now distinguishes the v2 gates.
  - **D-9, typed consume (breaking).** `StartAsync` takes `AmqpEventType eventType` and `string tenantId`. The consumer
    checks the canonical bytes against that type's layout only; a body with the other signed type's layout (a genuine
    signed `audit_event` on an `AuthzRequest` consumer, or the reverse) is refused as `malformed` before the HMAC and
    never reaches the handler. The match-any-layout check is gone. The verified bytes must decode into the type (UUID
    members, an integer `key_version`, an RFC 3339 `issued_at`) or the body is `malformed`, after the HMAC and before
    the `key_version`, freshness and replay gates; a nonce is recorded only after every gate passes.
  - **D-10, BOM and no escape.** The event consumer and the `AxiamAuthzRequester` refuse a body whose first byte is not
    `{` (a byte-order mark, whitespace, an empty body) as `malformed`, never strip it, and let nothing thrown while
    handling a delivery (a failing nack, a throwing logger) leave the delivery loop. The requester already refused a
    byte-order mark; it now refuses other prefixes as `malformed` too.
  - **D-10, JWKS stale-if-error (§12.4 rule 2).** `JwksVerifier`'s TTL is the configured one (a set value wins), else the response's
    `Cache-Control: max-age`, at most 300 s (was 10 minutes), default 300 s. Its age runs from the last successful fetch
    (a `200` with at least one key, or a `304` to the `If-None-Match` refresh). A failed refresh (transport error, other
    status, non-JWKS body, an empty key set) no longer discards the held keys (it used to refuse every token) and never
    moves the age; held keys verify until exactly TTL + 300 s, then every token is refused until a fetch succeeds. A
    failed attempt counts toward the 60 s re-fetch window. A configured `JwksCacheTtl` above 300 s emits one
    `config_clamped` event at construction.
  - **Review round 1 (JWKS refresh).** The fetch is single-flight on a scope detached from the caller (the SDK's own
    30 s bound); a usable held key answers without waiting for it, and a caller's cancellation neither fails the fetch
    nor opens the unknown-`kid` window. A negative age (clock stepped back) refuses held keys; a cooldown window that
    began more than 60 s in the future is over; every TTL-driven refresh respects the 60 s window. The event consumer
    treats only an exact `hmac_signature` member as a signature (`HMAC_SIGNATURE` alone is `unsigned`), requires an
    RFC 3339 `issued_at` with `Z` or an offset, and UUIDs in form D.

- **AMQP alignment with contract 1.69 §8 (OI-13, axiam#882, axiam#883).** `AxiamAuthzRequester` now picks the discard
  reason in the contract's normative order: a body with no `hmac_signature` member is `unsigned` whatever else is
  missing (it was `malformed` when `allowed` was absent), and a missing or ill-typed `allowed`, `tenant_id`, `nonce` or
  `correlation_id` is `malformed` before the HMAC is checked (it was `signature`). After the requester is closed,
  answers are nacked without requeue, never decoded or dispatched, and raise no event. `Hmac.Verify` and the event
  consumer require exactly 64 hex digits for the signature. The vendored `CONTRACT.md` and
  `v2_reference_vectors.json` (which gains `wire_json`) are re-synced; the consumer is tested against `wire_json` and
  the full negative list.

- **#882 / D-5 — `Hmac.Verify` verifies the received bytes.** It re-serialized the parsed body, so a genuine message
  whose fields held `& < > '`, a non-ASCII character or a control-character escape failed verification (System.Text.Json
  and serde_json print them differently). It now cuts the trailing `hmac_signature` member out of the body and HMACs the
  remaining bytes as received, refuses a body that is not one object with unambiguous keys (duplicate or case-variant
  keys, content after the object) or whose signature is not the trailing member, and the consumer hands the handler those
  same verified bytes. The consumer also nacks (no requeue) a validly signed message that is
  not the `AuthzRequest` or `AuditEventMessage` layout of §8 v2 (a republished cache-invalidation message, say).
- **#883 — the requester's discard event** (§8 consumer obligation 4): one warning per discard with `timestamp`,
  `exchange`, `routing_key` (the reply queue), the requester's own `tenant_id` and `reason` (`malformed`, `unsigned`,
  `signature`, `tenant`, `unknown_request`); never a signature, nonce or body member.
- **#880 — contract 1.69, logout-token `kid`.** `VerifyLogoutTokenAsync` already selected the key by `kid` and refused a
  token without one; new tests pin it with a server-shaped token (header exactly `alg`, `typ: logout+jwt`, `kid`) against
  a two-key JWKS, the kid-less and unknown-`kid` refusals, and that §10.1 rules 10 and 11 stay off the logout and ID-token
  paths.
- **CSH-R5-1, CSH-R5-2** (login glue): the documentation states what `Response.Clear()` guarantees, and an
  `OperationCanceledException` that is not the client's abort takes the 500 / clearing-cookie path.
- **`OidcRefreshAsync` single-flight keyed per refresh token (§9; #130).** A call with refresh token B made while a
  refresh of a different token A was in flight (or in its publish-before-vacate window, rule 6a) joined A's flight and
  returned A's token set; B was never sent. The flight is now keyed by a SHA-256 digest of the refresh token and the
  tenant (the raw token is never a key, logged or in an error): callers presenting the same token still form one
  burst, a different token gets its own wire call and its own result, a key's slot is removed once vacated, and a
  caller inside the publish-before-vacate window now joins the published outcome instead of starting a second wire
  call. The §1 `RefreshAsync` (the session's own token) is unchanged.
  The tenant is resolved once, before the guard, and that one value keys the flight and goes on the wire (a
  login or logout during discovery can no longer give the key one tenant and the request another). The shared flight
  runs on a token detached from every caller and bounded by a timeout derived from the client's own `RequestTimeout`, retry attempts and backoff (never below one `RequestTimeout`, capped at the token source's ~24.8-day limit, and infinite when `RequestTimeout` is infinite), surfaced to every caller as `NetworkError` when it fires; each caller waits on its own token, so
  one caller's cancellation never cancels the flight or another caller. Flights of different keys run concurrently and
  no lock is held across the wire call.

- Never leave a refresh flight unsettled on an extreme timeout (#130)

- Derive the refresh flight bound from the client and surface it as NetworkError (#130)

- Resolve the refresh tenant once and detach the shared flight (#130)

- Key the oidc_refresh single-flight per refresh token (#130)

- OI-35 review round 2 (axiam#883)

- OI-35 review round 1 (axiam#883)

- Typed consume, discard event fields, BOM refusal, bounded JWKS stale-if-error (OI-35, axiam#883)

- Align with contract 1.69 §8 (OI-13 alignment, axiam#882, axiam#883)

- Assert the RequestAborted branch from the server side (OI wave B, round 2)

- Consumer layout check, abort-branch test, shared SignedJson (OI wave B, round 1)

- received-bytes HMAC, discard event, no unsigned opt-out, login-glue fixes (OI-13, #125, axiam#880, axiam#881, axiam#882, axiam#883)

- Drop hook-set headers on the callback 500, close requester on broker cancel (wave 3, round 4)

- Migration note, essential binding cookie, consumer cancel, ASCII Location, bounded state store (wave 3, round 2)

- JWKS refetch window, bound login glue, safe return_to, access-token rules, authz requester (SA-23, C5/C6/C7/N14/N2)

### Documentation

- **N15 — `[Authorize(Roles = …)]` reads the `roles` claim only (§11.1).** This SDK never mapped `scope` to roles
  (the defect was in the Java, Kotlin and PHP SDKs); the README now says so and says that a token with no `roles`
  claim has no roles. Tests pin it: `scope: "openid admin"` with no `roles` is `403`, `roles: ["admin"]` is `200`.
  **Your application must request the `roles` scope** (the server emits the claim only for a client that requested
  it and is allowed it) for role guards to work. The claim is a snapshot, stale for at most one access-token
  lifetime (§11.2 rule 11e), and role names compare exactly (`"Admin"` does not satisfy `Roles = "admin"`; pinned).
  **Declined:** no `[AxiamScope]` / `require_scope` helper (§11.1, a SHOULD) is added in this release, and the identity
  does not distinguish "no `roles` claim" from `roles: []` (§11.2 rule 11b); the README lists both as declined.

### Migration notes (1.3.1 → 1.4.0)

- **Login glue (C7).** If you replace `IOidcStateStore`, persist `OidcStateEntry.BindingDigest` and return it
  unchanged; a store that rebuilds entries from a fixed field list refuses every sign-in. Sign-ins in flight at the
  upgrade fail once (their entries carry no digest) and restart. The callback must reach the application on the
  same browser that started the login, over HTTPS (or plain HTTP on loopback in development); a reverse proxy that
  strips `Cookie` headers breaks it. Tests that drive the callback directly must send the cookie the login set.
- **`return_to` (C6).** An absolute or scheme-relative `return_to` is no longer followed. If you relied on one, set
  `AllowReturnTo` to an allowlist, or set `SuccessRedirect`.
- **Access tokens (N14).** A token whose header says `typ: JWT` (or anything but `at+jwt`) is refused, and so is one
  with a `purpose` claim. The AXIAM server types its access tokens `at+jwt` from contract 1.67; the access tokens of servers
  before 1.67 carry `typ: JWT` and **are refused**. Upgrade the server to 1.67 or later first: the server's
  `AXIAM__AUTH__REQUIRE_ACCESS_TOKEN_TYP=false` does not relax this SDK, and until the server is upgraded and holders
  have refreshed (within one access-token lifetime) every request through `AxiamAuthMiddleware`, and every verified
  gRPC identity resolution, answers 401. Test fixtures that minted `typ: JWT` must use `at+jwt`.
- **Cookie policy.** The binding cookie is `IsEssential` (consent-gated apps now sign in). A cookie policy that forces
  `SameSite=Strict` still breaks the callback, which is a cross-site top-level navigation; keep `Lax`.
- **`JwksCacheTtl`** above 300 s (5 minutes) is now 300 s, and one `config_clamped` telemetry event is emitted when the
  client is constructed with such a value (contract 1.69, §12.4 rule 2).
- **`AxiamAmqpConsumer.StartAsync`** takes the one signed type it consumes (`AmqpEventType`) and the consumer's own
  tenant id, both required, beside the key (contract 1.69, §8 step 2c and rule 4). A consumer that fed both
  `AuthzRequest` and `AuditEventMessage` to one handler must be split into two typed consumers.
- **`OidcExchangeAsync`** with an empty `Nonce` now throws `AuthError` instead of accepting an ID token that carries
  an empty nonce.

## [1.3.1] - 2026-11-11

### Changed

- Bump actions/setup-dotnet from 6.0.0 to 6.1.0

## [1.3.0] - 2026-11-08

### Changed

- Maintenance release — no notable changes since v1.2.5.

## [1.2.5] - 2026-11-06

### Changed

- re-vendor openapi.json and the management registry (axiam 1.2.3)

## [1.2.2] - 2026-11-04

Contract 1.65 (the 1.2.0 platform release, CONTRACT.md §34.9) and contract 1.66 (§34.10). Additive: no existing
signature changes and nothing here is source-breaking. The release number is the maintainer's.

### Added

- **Contract 1.66 re-sync** (`CONTRACT.md`, `openapi.json` 1.2.0 and `management-registry.json` re-vendored byte
  for byte from `ilpanich/axiam` `5f9d079`; `proto/` unchanged; spec digest `sha256:09419a6e…4656e`). **No API
  change**: the regenerated management surface is identical. A federated sign-in is now bound to the client that
  started it (§12.1 rule 12b): the start and the completion of one sign-in must go through the same `AxiamClient`
  (one §4 cookie jar). The optional `reauthenticate` start input (rule 12c) is not exposed.
- Test `SsoStartBindingCookie_IsPresentedOnSsoComplete_FromSameClientOnly` (§12.1 rule 12b), against a real
  loopback `HttpListener` and the real `CookieContainer`: the `Set-Cookie: axiam_fed_bind=…` of an `SsoStartAsync`
  response is presented on the following `SsoCompleteAsync` from the same client and absent from a second
  client's. It passes against the existing §4 jar; no code change was needed.

- **`AxiamClient.LoginWithProviderIdTokenAsync(provider, idToken, nonce, scopes?, resource?, tenantId?,
  configuration?, cancellationToken)`** (§37): native sign-in with a Google, Apple or
  Facebook ID token, one `POST /oauth2/token` with
  `grant_type=urn:axiam:params:oauth:grant-type:provider-id-token`, returning the ordinary `OidcTokenSet`. `provider`
  is sent verbatim, the nonce is the raw one, no scope is added, empty inputs are refused before any request,
  the call is never retried, `invalid_grant` is surfaced unrefined, and neither the provider token nor the raw nonce
  is logged or kept. The result is not adopted as the client's credential (§37.2 rule 9); there is no `adoptAsCredential` parameter.
- **`AxiamClient.NativeNonce()`** (static, synchronous, no I/O) and the **`ProviderNonce(Raw, Hashed)`** record
  (§37.4): 32 CSPRNG bytes as base64url without padding, wrapped in `Sensitive<string>`, and its lower-case
  hexadecimal SHA-256 for the provider's SDK.
- **`OidcBeginParams.IdpHint`** and **`OidcParParams.IdpHint`** (§12.1, §26.2 rule 8): the optional provider hint,
  emitted once as `axiam_idp_hint` on the authorization URL, or pushed in the PAR body and never on the redirect.
  Empty and over-256-byte values are refused with `ArgumentException`.
- `AxiamClient.ProviderIdTokenGrantType`, the grant URN.
- Tests: all thirteen §37.9 tests by their names, the five `idp_hint` tests plus `ParIdpHintFromBeginUrlPushed` and `ParIdpHintArgumentWins`, and the §9 refresh-reuse confirmation
  (`invalid_grant` on `OidcRefreshAsync`: one wire call, every concurrent waiter gets that one error, the spent
  token is never presented again).

- Native sign-in with a provider ID token and idp_hint (contract 1.65 §37)

### Changed

- **A `3xx` answer to an `/oauth2/*` POST is a `NetworkError`** (§12.1 rule 3, C165-25): `MapOAuth2ErrorAnyStatusAsync` now checks the status before the body, so a redirect whose body carries `error` is no longer an `OAuthProtocolError`.
- **Vendored** `CONTRACT.md` (contract 1.65), `openapi.json` (1.2.0), `management-registry.json` and `proto/` from
  AXIAM `76d35d9`, byte for byte. The README states conformance at contract 1.65 and §37.
- **The §27 management layer is regenerated** (still 202 operations in 29 namespaces): new members
  `default_idp` on the OAuth2 client request/response models, `refresh_reuse_response` (new `RefreshReuseResponse`
  enum) on `OAuth2Policy`, `SetOrgSettings`, `TenantSettingsOverride` and `SecuritySettings`, `native_login`
  (`NativeLoginTrustRequest`, `NativeLoginTrustResponse`) on the federation config models.
  `FederationConfigResponse.NativeLogin` is a required response member, as the server always sends it.
- **Server floor:** federation-config admin calls (`federation.create_config`, `get_config`, `list_configs`,
  `update_config`) of this 1.2-line SDK need an AXIAM server **1.2.0 or later**: `FederationConfigResponse.NativeLogin`
  is required from 1.2.0, and a response from an older server fails to decode.
- **`OidcParAsync`** now pushes the `axiam_idp_hint` that the begin URL carries when `OidcParParams.IdpHint` is
  unset; the argument wins when both are set (§26.2 rule 8, D-N36). Previously `OidcBegin(IdpHint: "x")` followed
  by `OidcParAsync(request)` pushed no hint.
- **`OAuthProtocolError.RetryAfter`** is now public (additive; it was `internal`), so a caller can honour the
  server's `Retry-After` on the `429` of §37.3.
- **Vendored** `CONTRACT.md` re-vendored as amended 2026-10-31 (AXIAM `d93976b`, sha256 `95ee87ba…59529`); the
  other vendored files are unchanged.
  `TokenRequest` and `PushedAuthorizationRequest` are not management models in this SDK; the new
  `provider`/`id_token`/`nonce` and `axiam_idp_hint` fields are reached through the hand-written operations above.

- re-vendor CONTRACT.md 1.66 as amended at ilpanich/axiam 5f9d079

- re-sync contract 1.66 and openapi.json; confirm the federated sign-in cookie binding (§12.1 rule 12b)

- Bump the minor-patch group with 1 update

- re-vendor openapi.json and the management registry (logout/reset-mfa 500, D-N44)

- re-vendor openapi.json and the management registry (end_session 500, D-N42)

- re-vendor contract 1.65, openapi 1.2.0 and the management registry

### Fixed

- Contract 1.65 review sweep 2 (C165-25)

- Contract 1.65 review findings (C165-04, C165-11, C165-17, C165-18)

### Behaviour to know about (server side, no SDK change)

- A **replayed refresh token now ends the session**: with the platform's default
  `oauth2.refresh_reuse_response = revoke_session`, presenting an already-rotated refresh token is still answered
  `400 invalid_grant` but also invalidates the session and revokes every refresh token under it, the successor
  included (an organization can set `refuse` to keep the 1.1.x behaviour). Treat `invalid_grant` on
  `OidcRefreshAsync` as "the session is over" and authorize again; never retry with the same token. The §9
  single-flight guard is what keeps this SDK from causing it, but it is per client instance: refreshing the same
  token from two processes is a defect.

## [1.1.3] - 2026-10-29

Dependency and toolchain refresh. **The `net8.0` target framework is dropped**: .NET 8 reaches end of support on
10 November 2026, so both packages now ship `lib/net10.0` only. No API signature changes.

### Changed

- **`net10.0` is the floor; `net8.0` is no longer built, tested or shipped.** `Axiam.Sdk` and `Axiam.Sdk.AspNetCore`
  (and every example and test project) target `net10.0` alone, as a single `<TargetFramework>`, so
  `dotnet run --project examples/<name>` needs no `-f`. A project still targeting `net8.0` will fail to
  restore this release; stay on 1.1.2 or retarget to .NET 10 (LTS, supported through November 2028).
  `SupportedFrameworks.Floor` is now `"net10.0"`, the same as `SupportedFrameworks.Newest`, and
  `SupportedFrameworks.All` lists it once. .NET 11 is not yet GA, so no newer leg is added.
- **CI installs only the 10.0.x SDK** in all three workflows (`sdk-ci-csharp.yml`, `coverage.yml`,
  `docs-publish.yml`); the 8.0.x entry is removed. `VersionPolicyTests` still asserts one SDK per declared
  framework, and its newest-versus-floor check now allows the two to be the same framework.
- **`Microsoft.AspNetCore.Mvc.Testing`** (test-only) is a single unconditioned `10.0.14` reference; the
  `8.0.33` reference for the `net8.0` leg is gone.
- **`Grpc.Tools`** (build-only, `PrivateAssets=all`) 2.84.0 -> 2.85.0.
- Tests use `Convert.ToHexStringLower` and `X509CertificateLoader`, which the `net8.0` leg could not.

- Drop net8.0, raise the floor to net10.0

- Bump Grpc.Tools to 2.85.0 and Mvc.Testing to 10.0.14

- Bump the minor-patch group with 4 updates

- Bump actions/setup-python from 7.0.0 to 7.1.0

## [1.1.2] - 2026-10-23

Contract 1.64 and the 1.63 conformance follow-ups (#110). `CONTRACT.md`, `openapi.json`, `management-registry.json`
and `proto/` are re-vendored byte for byte from `ilpanich/axiam` `356a6da` (platform PR #793 merge; `CONTRACT.md` is the twice-amended 1.64 text, `proto/` is unchanged); the
§27 surface is regenerated unchanged (202 operations across 29 namespaces). No signature changes: a patch (the
exception type of the `plan` refusal below narrows to a subclass, so a `catch (NetworkError)` still matches).

### Fixed

- **A `429 rate_limit_exceeded` on a device poll is waited out (§14.2 rule 9, §14.6; contract 1.64 item (b)).**
  `DeviceLoginAsync` treated a `429` like a transport failure: no wait beyond the interval, and the `Retry-After`
  ignored. It now waits the `Retry-After` (a minimum: the longer of it and the interval), capped at the `expires_in`
  deadline (past it, the `expired_token` of rule 4, nothing sent after), counts the wait as one interval, does not
  raise the interval and polls again. The status decides, not the body: any `429` on a poll is this wait, and a
  `429` whose body says `slow_down` does not raise the interval (only the `400` does; C164-04). **A single
  `DevicePollAsync` now raises the §2 `OAuthProtocolError` (`rate_limit_exceeded`) for a `429` with the error
  body, as §14.2 rule 9 has required since 1.63; 1.1.1 raised a `NetworkError`, so a hand-rolled loop that
  catches `NetworkError` around `DevicePollAsync` must also catch `OAuthProtocolError` with
  `Error == "rate_limit_exceeded"` (C164-22).** Tests: `Contract164DevicePollRateLimitTests`, with a recorded sleep.
- **A `5xx` on a device poll is a transport failure whatever its body (§14.2 rule 6; C164-03).** AXIAM answers a
  datastore fault at `/oauth2/token` with `500 {"error":"server_error"}`; the first cut of the change above read that
  body, raised `OAuthProtocolError("server_error")` and ended an approved flow. The status is now read before the body,
  as `ciba_poll` does: the poll raises a `NetworkError` and `DeviceLoginAsync` retries it at the same interval.
- **A `5xx` or transport failure on a device poll is retried inside the attempt under §16 (§14.2 rule 6, §14.6; C164-25).**
  `DevicePollAsync` sent the poll once, so with retry on (the default) a transient failure cost the loop a whole
  interval. It now goes through the same §16 runner as `ciba_poll`, retrying only a transport failure or a `5xx`
  (never a `429`, which is the loop's rule-9 wait), at most `MaxRetryAttempts` requests, none when `RetryEnabled` is
  off. The `200` is parsed outside the retry, and `DeviceLoginAsync` bounds the retry waits by the `expires_in` deadline.
  A single `DevicePollAsync` therefore may make up to three requests before it surfaces a `NetworkError`.
- **The deadline never cancels a request already sent (§14.2 rule 4, §14.3 rule 4; C164-40).** The first cut of the in-poll
  retry armed a cancellation token at the deadline and handed it to the whole poll, so a `200` still being read when the
  deadline passed (or the JWKS fetch for its `id_token`) was cancelled after the server had redeemed the device code, and the
  caller got `expired_token` or a misleading signature error for a grant that succeeded. The deadline now governs only the
  decision to send and the §16 retry waits: a wait that would reach it is not served and raises the typed `expired_token`
  at once (so `Retry-After: 120` with 30 s left costs no 120 s sleep), and the request in flight keeps the caller's own
  token. Tests: a `200` arriving after the deadline returns the token set; `Retry-After` past the deadline inside the
  poll is not served; a `200` that does not parse is one request, not a retry (C164-41).
- **Round 4 (C164-46, C164-48).** `DeviceLoginAsync` serves the in-poll §16 waits on the same sleeper and clock as its own
  (`DevicePollDelay`, `DevicePollTime`), and refuses a wait that would reach the deadline *before* the `retry` telemetry
  event announces it, so no retry is reported that is never sent. The C164-40 tests now cross the deadline in real time
  (a `200` body that takes 1.5 s, and an `id_token` whose JWKS answers 1.5 s late) and fail against a deadline token armed on
  the real clock. A caller's cancellation during `id_token` or `logout_token` signature verification now propagates as an
  `OperationCanceledException` in every grant, instead of being reported as an invalid signature (tested).
- **Round 5 (C164-54), tests only.** The in-poll §16 waits are pinned to the loop's sleeper (the interval plus two recorded
  waits), no `retry` telemetry event is emitted for a wait the deadline refused, and a wait that ends exactly at the deadline is
  refused; the Retry-After-past-the-deadline test fails in 10 s, not minutes, if the bound is dropped. (The round-4 commit message
  attributed that guard to the wrong test; this is the test it belongs to.)
- **The `expires_in` deadline is measured on the clock (§14.2 rule 4; C164-05).** It was `expires_in` minus the
  waits slept, so a slow request or the user-code callback let the loop poll after the real deadline. It is now a
  point in time taken when the authorization returns; no poll is sent once `now + wait` reaches it.
- **`plan` refuses an unknown open-enum value with a `ValidationError` (§27.6.2 item 4; C163-07, C163-10).**
  The refusal of 1.1.1 was a `NetworkError`; it is now a `ValidationError` with a `FieldError` per member. The
  message names the member and quotes the value the server sent, which `NetworkReplyProfile` now keeps internally
  (`RawTerminationAction`, `RawServiceType`, set when the response is decoded, never re-sent); where the SDK did not
  decode the profile itself, it says the value is unknown (contract 1.64 (c)). The quoted value is capped at 64
  characters and a control character is shown as `?` (C164-21). The kept spellings are held in an internal object
  whose equality is always true, so a decoded profile still equals one built from its public members (C164-23). `ValidationError` derives from
  `NetworkError`, so a `catch (NetworkError)` around `PlanAsync`/`ApplyAsync` still matches.
- **The cookie-less `/oauth2/*` transport pools its connections (C163-20).** It was built with
  `PooledConnectionLifetime = TimeSpan.Zero`, so every device poll opened a new TLS connection. Requests the SDK
  itself re-sends (the device poll, §14.2 rule 6; `ciba_poll`) now share a pooled, cookie-less (`UseCookies = false`)
  handler with the default lifetime; every other write on `/oauth2/*` keeps a fresh connection (§34.2 P11).
  `AxiamHttpClientFactory.ConfigureFactoryHandler` now documents that a hand-composed handler keeps its own jar and
  would send it to `/oauth2/*`.

### Tests

- C164-32/33: the `DevicePollAsync` and `DeviceLoginAsync` remarks say what a hand-rolled loop does not see (a `429`'s status and
  `Retry-After` are internal); the `StopsAtExpiresIn` test now runs on a fake clock instead of a wall-clock boundary.
- C163-08: `Contract163OAuth2NoCookieTests` gains a real `AxiamClient` over a loopback server whose login sets
  `axiam_access` and `axiam_csrf`: `LoginAsync`, then the device authorization, the device poll and a token call
  carry neither `Cookie` nor `X-CSRF-Token`, then a management `POST` carries both (full-path lookup).
- C163-09: a `NoChange` is asserted for `service_type` as well as `termination_action`.

## [1.1.1] - 2026-10-20

Contract 1.63 and the 1.62 conformance follow-ups (#107). `CONTRACT.md`, `openapi.json` and
`management-registry.json` are re-vendored byte for byte from `ilpanich/axiam` `d919ba0cc` (branch
`claude/release-1.1.1`; `proto/` is unchanged); the §27 surface is regenerated unchanged (202 operations
across 29 namespaces). Not source-breaking: a patch.

### Fixed

- **No session cookie and no CSRF header on `/oauth2/*` (§6.1 rule 11, §12.1 rule 3, §14.6; contract 1.63
  item (a)).** A request to `/oauth2/*` or `/t/{tenant_id}/oauth2/*` (device authorization, device poll,
  token, introspection, revocation, registration) left through the same cookie jar as every other call, so
  an `axiam_*` session cookie rode along, and `X-CSRF-Token` was added to the state-changing ones. Both are
  now withheld: the primary handler sends these requests through a cookie-less transport (a response's
  `Set-Cookie` on that path is not kept either), and the CSRF header is not applied. A credential set on that
  one request (RFC 7591 / 7592) is unchanged. Test: `Contract163OAuth2NoCookieTests`, on the wire.
  A caller who supplies its own `SocketsHttpHandler` through `AxiamHttpClientFactory.ConfigureFactoryHandler`
  owns that handler's jar; the SDK cannot withhold cookies from it per request.
- **`plan` refuses an unknown open-enum value instead of leaving the member out (§27.6.2 item 4; C162-06).**
  A profile `Update` that would carry a `termination_action` or `service_type` this SDK decoded as `Unknown`,
  with the member not stated in the manifest, used to leave it out of the replacement body, so the server wrote
  its default over a value nobody stated. `PlanAsync` and `ApplyAsync` now refuse before any write, naming the
  member (a `NetworkError`, like every manifest refusal here); a manifest that states the member resolves it,
  and a `NoChange` is not refused.

### Planned

- **2.0.0 (source-breaking, no code now; C162-15).** `PrivacyApi.CancelDeleteAsync(string? token = null)`
  will take `token` as a required argument, as the registry marks `privacy.cancel_delete`'s `token`. Until
  then the optional parameter stays.

### Notes

- `DeviceAuthorizationRequest.client_id` is optional in the 1.63 spec (§14.1, #683). This SDK has no model of
  that request (the device grant builds its form from the configured client), so nothing changes.
- The SDK ships no helper that builds or signs an `AuditEventMessage` (its AMQP surface is a consumer), so the §8 producer-side refusal of a
  `tenants.` / `gdpr.` action (contract 1.63, MAY) has no code to live in. It generates no DPoP proofs, so the
  §21.7.4 rule (keep the key as long as the refresh token; `invalid_grant` is terminal) does not apply.

## [1.1.0] - 2026-10-16

Contracts 1.61 and 1.62, released together with the AXIAM 1.1.0 platform. Release 1.0.1 was never
tagged, so its section is merged here and there is no `[1.0.1]`. `CONTRACT.md`, `openapi.json` and
`management-registry.json` are re-vendored byte for byte from `ilpanich/axiam` `d25413506` (branch
`claude/release-1.1.0`; `proto/` is unchanged), the §27 surface is regenerated (**202 operations across
29 namespaces**, from 190 across 28), and the README states conformance at contract 1.62. The SemVer
promise in the README now says that a contract record may add a member or widen a type with a minor
bump and that a removal waits for 2.0.0.

### Breaking changes

Source-breaking, wire-additive. Each entry says what to change.

- **`CreateCertificateRequest.UserId` and `SignCertificateCsrRequest.UserId` are `string?`, not `Guid?`
  (§27.11 rule 5, contract 1.62 item (i)).** The request member is passed as the text of a UUID, untyped,
  so that a value that is not a UUID reaches the server and its `400` surfaces as a `ValidationError`; a
  `Guid?` made the malformed value unrepresentable, which is a client-side judgement of it. The wire is
  unchanged for a valid value. *Migration:* pass `userId.ToString()`; code that assigned a `Guid` no
  longer compiles. The **response** members, `Certificate.UserId` and `GeneratedCertificate.UserId`,
  stay `Guid?`. An explicitly assigned `null` is "none": the key is omitted and `null` is never sent.
- **`ManagementManifest`, `PlanTarget` and `StepOutcome` grew** (contract 1.62 item (n)): three
  properties, three enum members appended and an optional trailing `StepOutcome.ReasonCode`. Existing
  code compiles and plans exactly as before; a `switch` over `PlanTarget` without a default arm gains
  a warning for the new members, and a positional deconstruction of `StepOutcome` needs the extra element.
- **A `403` from a management call carries the server's `message`** after the operation name in
  `AuthzError.Message` (`Action` and `ResourceId` are unchanged). Code that compared the message text
  for equality should branch on `Action` or on the type instead.

### Added

- **The `network` namespace (§36, contract 1.62 item (l)).** Twelve operations on `client.Network` and
  `client.Management.Network`: `ListSegmentsAsync` / `ListSegmentsAllAsync` (with `site`),
  `CreateSegmentAsync`, `GetSegmentAsync`, `ReplaceSegmentAsync`, `DeleteSegmentAsync(id, long version)`,
  `ListProfilesAsync` / `ListProfilesAllAsync`, `CreateProfileAsync`, `GetProfileAsync`,
  `ReplaceProfileAsync`, `DeleteProfileAsync(segmentId, long version)`, `GetPolicyAsync` and
  `ReplacePolicyAsync`, with their models (`NetworkSegmentResponse`, `NetworkReplyProfile`,
  `NetworkPolicyResponse`, the create and replace requests, `NetworkSegmentKind`,
  `RadiusTerminationAction`, `RadiusServiceType`; every enumeration open, decoding an unknown value to
  `Unknown`). The two deletes cannot be called without the version. The decision route
  (`POST /api/v1/network/decide`) is not SDK work and has no method (§27.0, §36.11).
- **`ConflictError.ReasonCode` (§36.4).** The `409` body's `reason_code`, verbatim and open
  (`stale_version`, `strands_profile`, `has_children`, `site_gone`, `duplicate_name`, `duplicate_vlan`,
  `duplicate_rank`, `profile_exists`, `other`); `null` when the server sent none.
- **`network` in a §27.6 manifest (§27.6.2, items (n), (u), (v), (w)).** `ManagementManifest.NetworkPolicy`
  (a singleton), `NetworkSegments` and `NetworkProfiles`, and `ManifestBuilder.NetworkSegment` /
  `NetworkProfile` / `NetworkPolicy`. A segment is keyed by site + kind + name (the wire spelling,
  `access` or `quarantine`), a profile by its segment. Planned after everything else: policy, segments,
  profiles; `PlanAsync` issues `GET`s only and judges every stated member on the read (a profile's
  effective timeout, so a value above the cap is an `Update` whose apply the server refuses `403` and
  the apply stops); `filter_ids` is compared as a set, a duplicate within one segment refused before any
  request; an `Update` is a full replacement built from the read, with the version read sent exactly and a
  profile's `segment_version` taken from the segment write's response; a `409` stops the apply and its
  `reason_code` is on `StepOutcome.ReasonCode`. There is no pruning in this SDK, for `network` either.
- **The change-taking form for an SSF stream (§32.2, contract 1.62 item (e)).**
  `stream.ToInput(new SsfStreamChanges { ... })` sends the `events_requested` and the
  `expected_updated_at` as read (the server's own string; `[]` stays `[]`) and cuts `events_requested` to
  the new `events_allowed`. The plain `ToInput()` remains and its documentation names the caller's duty.
  `expected_updated_at` as the response's own string (item (g)) was already this SDK's form.
- **The device grant authenticates its client (§14.1, contract 1.62 items (m) and (t)).**
  `DeviceAuthorizeAsync` and `DevicePollAsync` send `client_secret` in the form body when the client was
  built with one (never `Authorization: Basic`), a client configured with a certificate presents it, and a
  public client sends `client_id` alone and is not refused. A `401` `invalid_client` is an
  `OAuthProtocolError` after one request. This SDK has no `private_key_jwt` assertion and generates no
  DPoP proof, so it cannot drive a client registered for either.
- **`Certificate.UserId` (§27.11 rule 5).** On `Certificate` and `GeneratedCertificate`
  (`Guid?`): `null` and an absent member both decode as "no account named" (a server before 1.0.1
  omits it); never required, coalesced or synthesised from `metadata` or the subject.
  `CreateCertificateRequest.UserId` and `SignCertificateCsrRequest.UserId` are sent exactly as
  given and the key is omitted, never `null`, when the caller names no account.
- **`SsfStreamInput.ExpectedUpdatedAt` (§32.2, §32.3 rule 4).** A `string?` — the `updated_at` of
  the stream as read, sent on `Ssf.UpdateStreamAsync` exactly as given (a `DateTimeOffset` cannot
  hold the server's nanoseconds or keep an offset) and omitted when unset; a `409` is a
  `ConflictError` and is not retried. An `EventsRequested` of `[]` is sent as `[]` and an unset one
  is omitted (the three meanings of §32.2). `SsfStream.ToInput()` now sends the
  `EventsRequested` and the `updated_at` it read — the server's own string, kept as
  `SsfStream.UpdatedAtAsRead` like `ScimTargetResponse`'s. This answers ilpanich/axiam#631.
- `CibaPendingList.total_pending` / `truncated` (§33.3 rule 16) are not modelled: no registry
  operation returns the type and the generator emits only the models its operations carry (contract
  1.62 item (d): "not modelled" is conformant).

### Changed

- **Contract 1.62 corrections (re-vendored from `d25413506`) and C162-05.** The re-vendor carries the
  corrected §34.6 items, §36 and the Conformance Statement sentence; the README now names §36 and states that
  manifest pruning is not offered in any namespace (§27.10). `AxiamHttpMessageHandler` no longer attaches a
  session's access token, or an adopted device / §6.1 bearer, as `Authorization` to any `/oauth2/*` request
  (either issuer form; §6.1 rule 11, §12.1 rule 3, §14.6): `device_authorize`, `device_poll` and the token
  requests carry none. A credential the caller sets on that one request (RFC 7591 / RFC 7592, §28.12) is kept.

- **`openapi.json` and `management-registry.json` re-vendored from `ilpanich/axiam` `e8722b668`** (release PR
  #716, the atomicity-race fixes): the spec documents the `409` responses (and `403`/`404` on the
  account-deletion cancel) the server gained; digest
  `sha256:7c3a5091d9d515b1aa3e157e74d342faf64a2c88e735f3c873b66951b3fac8a1`. `CONTRACT.md` and `proto/` are
  unchanged, the generated §27 surface is unchanged (`python3 scripts/gen_management.py --check` is clean)
  and no source changed.

- **`/oauth2/device_authorization` joins the paths whose `401` never enters the §9 refresh guard**
  (§14.1 rule 4). It did not, so a signed-in client's `invalid_client` there would have called
  `/api/v1/auth/refresh`.
- The `Ssf.UpdateStreamAsync` documentation states, where the call is documented, the three meanings of
  `events_requested` (absent resets to all of `events_allowed`, `[]` is none, a list is stored as given
  and refused `400` outside `events_allowed`), the defaults of the omitted members and the raw-API-client
  sentence (§32.2, contract 1.62 item (h)).
- `SsfStream` is now a `partial` record (as `ScimTargetResponse` is), to carry the wire version.
- The generated `Certificate`, `GeneratedCertificate`, `CreateCertificateRequest`,
  `SignCertificateCsrRequest` and `SsfStreamInput` gain an optional `init` property each; XML docs
  follow the 1.62 `openapi.json`.
- The 2026-10-13 change-log line of the contract (item (j)) reads "wire-additive; source-breaking in
  Rust, Java, Kotlin and PHP, released as 1.1.0". For this SDK the contract-1.61 members were
  source-compatible; the source-breaking change above is item (i) of contract 1.62.
- Both packages are version `1.1.0`.

### Tests

- `Contract162ModelsTests` (§36.8 tests 1 to 5; the request `user_id` as an untyped string and an assigned
  `null` as "none"), `NetworkManifestTests` (§27.9 "Manifest, `network`", over a stateful fake that keeps
  the version rules), `Contract162SsfTests` (§32.8 test 7 and the call-site documentation check),
  `Contract162DeviceGrantTests` (§14.6's 1.62 assertions), and the generated surface cases for the twelve
  operations.
- `Contract161ModelsTests`: §27.11 rule 5's required test; §32.8 test 1's additions
  (`expected_updated_at` as given and absent, `[]` as `[]`), the `409`, and `ToInput()`.

## [1.0.0] - 2026-10-10

The first stable release. `Axiam.Sdk` 1.0.0 and `Axiam.Sdk.AspNetCore` 1.0.0 are a .NET client for
AXIAM, built for `net8.0` and `net10.0`, over all three of its transports — REST (`HttpClient`, with
the §6 strict-TLS policy), gRPC (`Grpc.Net.Client`, stubs generated at build time from the vendored
`proto/`) and AMQP (signed messages, §8, and the §22 reactor runtime) — plus ASP.NET Core
middleware, DI and policy authorization. From this release both packages follow Semantic
Versioning. They conform to **contract 1.60** (`CONTRACT.md`, `openapi.json`,
`management-registry.json` and `proto/` vendored byte for byte from axiam `8df0e11`): §1–§13 with
§6.1 mTLS and the §6.1 device login, §1.1 and §1.1.1, §12.7, §14, §15, §17, §19, §20, §21, §22,
§23 (OPAQUE), §24 (WebAuthn, without the §24.6b ceremony helper a server runtime cannot honestly
offer), §25, §26, §27 (the Management API: 190 operations across 28 namespaces, with the §27.6
declarative layer), §28 and §28.12, §29, §30, §31, §32 with the §32.7 SSF receiver, §33 with §33.2
signed requests (PS256, ES256, EdDSA), and §34 — every row of §34.4 that names C# or every SDK.
§35 is informative and has no SDK surface.

### Breaking changes

Since `v1.0.0-beta17`. Each entry says what to change.

- **A custom CA no longer waives the hostname check (§6, contract 1.60).** The additive custom-CA
  trust used to accept a certificate signed by the configured CA for *any* host name, and passed a
  missing certificate on to the chain build. Now only the chain is resolved against the custom CA;
  a name mismatch or no certificate is refused, on reads and writes alike. *Migration:* the server
  certificate must name the host the client connects to, as a SAN entry rather than only the CN.
- **`UpdateFederationConfigRequest`: an explicit `null` clears (§27.15 note 8).** Its ten nullable
  members — `MetadataUrl`, `IdpSigningCertPem`, `IdpMetadataSigningCertPem`, `ProviderSlug`,
  `AuthorizationEndpoint`, `TokenEndpoint`, `UserinfoEndpoint`, `AppleTeamId`, `AppleKeyId`,
  `ButtonIcon` — are `JsonNullable<string>?` instead of `string?`. Unset is not sent and keeps the
  stored value; `JsonNullable<string>.Null` is sent as `null` and clears it. *Migration:* assigning
  a string still compiles (implicit conversion); code that reads these properties gets a
  `JsonNullable<string>?` (`.Value`, `.IsNull`). Assigning a `string?` variable that holds `null`
  now sends `null` and **clears** the member — leave the property unset to keep it.
- **`OidcConfiguration` has eight more optional positional parameters** — the four CIBA members
  (§21.5, §33) and the four revocation and introspection authentication members (§21.5, contract
  1.60). *Migration:* none for code that reads the properties or decodes the document; code that
  calls the constructor positionally past the old last parameter, or deconstructs the record,
  must name the new parameters (or recompile, for the constructor's binary signature).
- **`NotificationRuleResponse.WindowMinutes` is required (§27.15 note 1).** Reading a notification
  rule from a server before 1.0.0, which does not send `window_minutes`, now fails to decode
  (`NetworkError`). *Migration:* use a 1.0.0 server.
- **`TelemetryEvent` has a new subtype, `SsfUnjudgedEvent`.** *Migration:* a `switch` over
  telemetry events that must be exhaustive needs a case or a default for it.

### Added

- **Contract 1.60 management members (§27.15, §31), generated.** `WindowMinutes` on the
  notification-rule request and response models, passed through as given and never clamped (a value
  outside 1 to 1440 is the server's `400`). `AllowSha1Signatures` and `IdpMetadataSigningCertPem` on
  the federation configuration models; `FederationConfigResponse.AllowSha1Signatures` reads `false`
  when a server before 1.0.0 leaves it out. `ScimTargetInput.ExpectedUpdatedAt`, a `string` sent
  exactly as given: the server compares it with the stored `updated_at` at nanosecond precision,
  which a `DateTimeOffset` cannot carry, so `ScimTargetResponse` keeps `updated_at` exactly as the
  server sent it and `ManagementReplacements.ToInput(ScimTargetResponse)` sends that as
  `expected_updated_at` — an update built from a read is refused `409` (`ConflictError`, never
  retried) if another administrator wrote the target in between (§31.3 rule 4).
- **Four management namespaces (§29 – §32)**, generated like the rest of §27: `Directory`, `Saml`,
  `Ssf` and `ScimTargets` (`Directory`, `Saml` and `Ssf` take the client's tenant;
  `directory.update` is a sparse `PATCH`), with direct accessors on `AxiamClient`, the contract's
  call-site warnings in the XML docs, `JsonNullable<T>` for the members where `null` is not absent,
  `ParseSamlSpMetadata.FromUrl` / `FromXml` (both or neither refused locally with a
  `ValidationError`) and `ManagementReplacements.ToInput` for read-modify-write replacements. The
  open unions `ScimTargetAuth` / `ScimTargetScope` decode an unknown `type` to an `...Unknown` arm
  that renders its discriminator for a log line and is refused by the request encoder; URI-valued
  enum members are named by their last path segment (`SsfEventType.SessionRevoked`).
- **The SSF receiver (§32.7)**: `Axiam.Sdk.Ssf.SsfReceiver` — `VerifySetAsync` (nine checks in
  order, each refusal a `SetVerificationError` with a typed `SetFailureReason`) and `PollAsync`;
  `SetErr`, `IReplayStore`, `MemoryReplayStore` (bounded in time, unbounded in count),
  `SsfEventTypes`.
  - A replay store has three answers (§34.2 P4): seen, not seen, and **cannot answer**, which is an
    exception. That gives no verdict: `VerifySetAsync` raises `NetworkError` with no reason code
    and the store's failure as its cause, the `jti` is not recorded, and the SET is never read as
    `replayed`. An `AuthError`, `AuthzError` or `NetworkError` the store raises passes through;
    anything else, `SetVerificationError` included, is wrapped.
  - A poll never keeps a `jti` it does not return (§34.2 P1): a key fetch or a store that fails
    part-way through a batch leaves that SET unjudged — not recorded, listed in
    `SsfPollResult.Unjudged` — and the rest of the batch asks the store nothing (a later SET that
    fails the other checks is refused as usual); the SETs judged before are returned. When nothing
    had been recorded yet, the poll raises instead.
  - The key cache expires `JwksCacheTtl` after its fill and never later than 10 minutes (a longer
    setting is clamped for the receiver and reported as `ConfigClampedEvent`); a failed fetch
    counts toward the once-a-minute refetch limit, so within the minute after one a SET makes no
    fetch and is a `NetworkError`; a successful fill does not count (§34.2 P6).
  - A `replayed` SET is acknowledged, not reported in `SetErrs` (§34.2 P2), as the docs and the
    README example show.
- **`SsfUnjudgedEvent` (§19.1 `ssf_unjudged`, contract 1.60):** emitted when a poll returns
  leaving SETs unjudged, with the count and the cause (`KeyFetch` or `ReplayStore`) and no `jti`.
  The `TelemetryHook` example handles it.
- **CIBA (§33):** `CibaInitiateAsync` (never retried), `CibaPollAsync`, `CibaAwaitAsync` (an
  injectable `ICibaClock`; the deadline anchored at `CibaInitiateResponse.ReceivedAt`) and the
  synchronous `CibaHandlePing` (constant-time bearer check); the signed request form through
  `CibaRequestSigner` (PS256, ES256, EdDSA); `OAuthProtocolError.IsAccessDenied` /
  `IsExpiredToken`. A `5xx` on `CibaPollAsync` is retried whatever its body and never ends
  `CibaAwaitAsync` (§33.8 test 8, §34.2 P8).
- **RFC 7592 client configuration (§28.12):** `ReadClientRegistrationAsync`,
  `UpdateClientRegistrationAsync`, `DeleteClientRegistrationAsync` and `ClientRegistration`
  (tolerant decoding, unknown members kept in `Extra`, `RegistrationAccessToken` and
  `ClientSecret` `Sensitive`); a same-origin check before any I/O, bearer only on a session-free
  transport, writes never retried.
- **Discovery (§21.3.1, §21.5):** `MtlsEndpointAliases.BackchannelAuthenticationEndpoint` (the
  seventh alias), the four CIBA members, and the four revocation and introspection authentication
  members on `OidcConfiguration`, all optional — a document from a server before 1.0.0, and
  §21.3.1's vector A, still decode. They describe the deployment and never change how the SDK
  authenticates.

- The four revocation and introspection discovery members, optional; refresh scope pinned (contract 1.60)

- The key cache expires within 10 minutes, a failed fetch counts, ssf_unjudged (contract 1.60)

- Contract 1.60 models, re-vendored from axiam 3ed6547

- CIBA initiation, polling and ping helpers, signed form (CONTRACT §33, §21.3.1)

- SSF stream management tests and the receiver helper (CONTRACT §32, §32.7)

- Directory namespace semantics and generator infrastructure (CONTRACT §30)

- RFC 7592 client configuration operations (CONTRACT §28.12)

### Changed

- **Every write is sent once, on its own connection (§34.2 P11).** `SocketsHttpHandler` re-sends a
  request that gets no response byte when the connection drops — measured on .NET 8, a request
  with no content reached a server that dropped it unanswered four times. Every `POST`, `PUT`,
  `PATCH` and `DELETE` now goes through a private handler whose connections are never reused,
  with `Connection: close` and an empty content where the caller built none; the cookie jar,
  redirect policy, proxy, mTLS identity and custom-CA trust are shared. The requests §16 retries
  itself — `Authz.CheckAccessAsync`, `BatchCheckAsync`, `CibaPollAsync`, `SsfReceiver.PollAsync`
  — keep the shared pool. Expect a TLS handshake per write on a deployment that sends many.
- **A refresh's `scope` is the token's (§12.1, contract 1.60).** `OidcRefreshAsync` already took
  the response's `scope` — which a server narrows when the client's registration was narrowed
  since the grant — and never the original grant's; a test now pins it.
- `/oauth2/bc-authorize` joins the endpoints whose `401` never enters the §9 refresh guard.
- **Documentation.** The token-exchange docs and README example obtain the `actor_token` from the
  same client's `client_credentials` grant: a token issued to another client is answered
  `invalid_request` and surfaces unchanged, after one request (§15.2 rule 9). The README says a
  broker confirm is not evidence that AXIAM saw a message, and that a minimal-profile server
  (`AXIAM__AMQP__ENABLED=false`) reads no AMQP queue (§8). The README states conformance at
  contract 1.60 and the semver policy.

- re-vendor at axiam 8df0e11 (the R1W1 tls_client_auth note, the spec digest)

- README at contract 1.60; the 1.0.0 changelog

- Contract 1.60 actor token, minimal-profile note and changelog (15.2 rule 9, 8)

- re-vendor CONTRACT.md at contract 1.60 (axiam 58df4ee)

- Keep the t08 note outside the scripted answers (format)

- Contract 1.59 conformance statement and changelog (F-59-05)

- The generated docs say what the types do (R-28, CS-06)

- re-vendor CONTRACT.md at contract 1.59 (axiam fe369eb)

- Contract 1.58 conformance statement, usage, changelog

- scim_targets namespace required tests (CONTRACT §31)

- Saml namespace required tests (CONTRACT §29)

- re-vendor contract 1.58 artifacts and regenerate §27 surface

- re-vendor openapi.json + management-registry.json after utoipa 6

- Bump the minor-patch group with 3 updates

### Fixed

- **A `401` on a tenant-path OAuth2 endpoint no longer enters the §9 refresh guard (§34.2 P11,
  R-16).** `/t/{tenant_id}/oauth2/bc-authorize`, `…/token`, `…/introspect` and `…/revoke` are
  recognised like their `/oauth2/…` forms; before, a `401` on the tenant-path CIBA initiate was
  re-sent after a refresh, though §33.7 rule 1 says it is never sent twice.
- **The generated management docs say what the types do (R-28):** a replacement body's optional
  members are no longer called required, `ParseSamlSpMetadata` is no longer called a sparse body,
  and an unset member of a replacement is documented as taking the server's default.

- A custom CA does not waive the hostname check

- A replay store that cannot answer gives no verdict, as the section 2 type (contract 1.60 B1, P4)

- A write the SDK never retries is not re-sent by .NET either (contract 1.60 A6, P11)

- A 5xx on ciba_poll is transient whatever its body (§33.8 t8, P8)

- An unknown union arm renders for a log line and is refused only by the request encoder (R-21, CS-10)

- A poll cut short by a non-verdict failure returns what it recorded and leaves the rest unjudged (R-1, CS-02)

- A 401 on a tenant-path /oauth2 endpoint never enters §9 or re-sends the CIBA initiate (R-16, CS-01)

### Security

- **The custom-CA hostname check** (see Breaking changes): a certificate from the configured
  custom CA issued for another host is refused, closing a man-in-the-middle path for any holder of
  a certificate from that CA. Tested over a real TLS server: the wrong host and no certificate are
  refused on reads and writes, the right host is accepted.
- **Writes are never re-sent by the HTTP stack** (see Changed): a dropped `DELETE` or bodiless
  `POST` can no longer reach the server more than once.

## [1.0.0-beta17] - 2026-09-25
Contract **1.51**, the dogfooding remediation (CONTRACT.md §1.1.1, §5.2 rule 1, §6.1 rules
6–10, §10.1 rule 9, §27.6.1, §27.13). The vendored `CONTRACT.md`, `sdks/openapi.json`,
`management-registry.json` and `proto/` come from axiam `56fbe44`.

### Added

- Metadata, two-shape role bindings, service accounts (CONTRACT §27.6.1, contract 1.51)

- Validate_token / introspect_token (CONTRACT §1.1.1, §10.3, contract 1.51)

- Authenticate_device(), the mTLS device login (CONTRACT §6.1 rules 6-10)

- Acting tenant, X-Axiam-Tenant (CONTRACT §5.2 rule 1, contract 1.51)

- Re-vendor contract 1.51 and regenerate the §27 surface

- **Acting tenant** (§5.2 rule 1). `AxiamClient.ActingTenant(Guid)` returns a new handle
  over the same session that sends `X-Axiam-Tenant` on every REST request;
  `ClearActingTenant()` returns one that sends none.
  - A `Guid`, never a slug — the server ignores a value that fails to parse and answers
    for the caller's own tenant.
  - The header is sent **only when set**; a client that never calls `ActingTenant` is
    byte-for-byte what it was before this release.
  - The acting tenant belongs to the *handle*, not the session, so two handles over the
    same login can act on two different tenants concurrently without racing each other's
    header.
  - Gated client-side once a login result is known: refuses (`AuthzError`, no wire call)
    unless the principal is `OrganizationLevel`, and refuses a tenant outside
    `ReachableTenantIds` when the server reported one. Ungated for a handle that has
    never completed a call whose response carried that information — see the "Acting on
    another tenant" README section for exactly which calls do and don't populate it (not
    every credential-changing call does).
  - The §17 decision memo is now keyed on the acting tenant in addition to its existing
    key.
  - REST-only: gRPC acts on the token's own tenant; no metadata key is invented for it.

- **`AxiamClient.AuthenticateDeviceAsync()`**, the mTLS device login (§6.1 rules 6–10). It
  is `POST /api/v1/auth/device` with no body and returns a fresh `AxiamClient` plus
  `DeviceToken { AccessToken: Sensitive<string>, TokenType, ExpiresIn }`.
  - Throws `AuthError` with **zero wire calls** on a client built with no client
    certificate configured.
  - The returned handle's bearer credential comes from the device token, on a fresh
    cookie jar — the original session's cookie is withheld, never leaked onto the new
    handle, since the server reads the `axiam_access` cookie first and a leftover session
    would otherwise silently win.
  - No refresh: a `401` on the login call itself, or on any later call through the
    returned handle, is surfaced as-is and never sent to the refresh guard. A `429` is a
    `NetworkError`, not an `AuthError`, and is not retried.
  - New example: `examples/DeviceMtlsProvisioning`.

- **gRPC `ValidateTokenAsync` / `IntrospectTokenAsync`** (§1.1.1, §10.3) on the new
  `Grpc/TokenGrpcClient.cs`.
  - Every response field is modelled, including `CnfClaim` as a nullable message type —
    absent and empty (`{}`) stay distinct, which `TokenGrpcClientTests` pins.
  - `TokenStatusHelper` classifies `Inactive` / `Bearer` / `SenderConstrained` /
    `Unverifiable`, read from `cnf`, never from `token_type`.
  - `VerifyPossession(PresentedProofs)` applies §10.1 rule 9's table; an empty `CnfClaim`
    is refused, not treated as absent.
  - The inspected token is a required, separate `Sensitive<string>` parameter from the
    caller's own bearer credential. With no caller session the call fails with zero wire
    calls. A token belonging to another tenant comes back with `Valid: false` — not an
    exception.

- **`JwksVerifier.VerifyWithProofsAsync(token, tenantId, PresentedProofs, ct)`**, the full
  §10.1 rule set applied *with* rule-9 evidence. `Auth/SenderConstraintRule.Verify` is the
  one implementation of the rule-9 table, shared between local JSON-claims verification
  and the gRPC path's proto-based one, so the two cannot drift on the table's nine rows.

- **Manifest additions** (§27.6.1, §27.5 rule 5).
  - `ManagementManifest.ResourceSpec.Metadata` (`JsonElement?`), compared as the whole
    JSON object via `ManifestApi.JsonElementDeepEquals`.
  - `ManagementManifest.RoleBinding(Role, Resource?, Inherit = true)`, implicitly
    convertible from a bare role key, on `GroupSpec`, `UserSpec` and
    `ServiceAccountSpec`. `Inherit` is sent only when `false`. One role bound twice to
    one subject is refused before any request. A changed binding is unassign-then-assign,
    carries the server's `tenant_scope` across, and restores the previous binding when
    the re-assign fails (`StepOutcome.RestoreSucceeded`).
  - `ManagementManifest.ServiceAccountSpec(Key, Name, Description?, Roles?)`. Reconciled
    by name; an ambiguous name fails `PlanAsync`/`ApplyAsync` before any write. A
    `Create` carries the one-time `ClientSecret` on `StepOutcome.CreatedServiceAccount`
    (and `ApplyReport.CreatedServiceAccounts()`), kept even when a later action of the
    same apply fails. `ApplyAsync` never rotates one.
  - `ManifestBuilder` gains `Resource(..., metadata:)`, `GroupRole`/`AssignRole`/
    `AssignServiceAccountRole`'s `resourceKey`/`inherit` parameters, and
    `ServiceAccount`/`AssignServiceAccountRole`.
  - `webhooks` stays unimplemented in the manifest — contract 1.51 names it without
    specifying a shape, and no consumer of this SDK has asked for it.

- **Contract 1.51 model changes** (§27.13), from the regenerated `Models/` surface:
  - `CertificateType.Server`;
  - `SubjectAltName` (externally-tagged `Dns`/`Ip` union) and `SubjectAltNames` on the
    leaf certificate-issuance requests;
  - `ServerCertAllowedNames` on the certificate-policy and settings DTOs;
  - `Inherit` on the three assign requests and on every role-assignment listing
    (`RoleAssignment`, `RoleUserAssignment`, `RoleGroupAssignment`,
    `RoleServiceAccountAssignment`), decoding an **absent** `inherit` as `true` — the
    value every assignment written before the field existed already has.

### Changed

- Re-vendor CONTRACT.md at contract 1.52

- Say LogoutAsync() does not clear a handle's acting tenant

- Pin N5.6's case-insensitive reach comparison; fix a stale remark and README gaps

- Correct which credential-changing calls populate the §5.2 gate

- Cover the contract-1.51 branches coverage.yml's 96% floor missed

- README conformance at contract 1.51, CHANGELOG for the whole port

- Bump the minor-patch group with 3 updates

- **CONTRACT.md re-vendored at contract 1.52.** Copied byte for byte from axiam `80bc7aa`
  (sha256 `c7954eec…`), the merge of the C-12 cross-SDK conformance review
  (ilpanich/axiam#500). 1.52 changes no wire behaviour: it writes rules N1–N6, which
  this SDK's C-12 fixes (#97) already implement. The README's conformance line
  moves to 1.52.

- **A manifest binding of a plain role key over a server assignment that is
  resource-scoped is now an `Update`, not a match.** Before contract 1.51, presence
  alone was compared; §27.6.1 defines the plain shape as "no resource", so the next
  `ApplyAsync` re-binds it tenant-wide. `ManifestAdditionsTests.
  APlainBindingOverAScopedAssignmentIsAnUpdate` pins the new reading.

- `ManifestApi.ReadAsync` now reads the **subject-side** role-binding listings
  (`GroupsApi.ListRolesAsync`/`UsersApi.ListRolesAsync`/`ServiceAccountsApi.ListRolesAsync`)
  instead of the role-side ones, since reconciling a subject's two-shape bindings needs
  that subject's own list. Each read is gated on the subject's manifest spec actually
  stating `Roles`, so a manifest that never mentions roles for a subject costs no extra
  request.

- `scripts/gen_management.py` now emits an externally-tagged `oneOf` as a proper union
  type (see Fixed), and gives a response-side `inherit` boolean a `true` default rather
  than treating it as `required`.

### Fixed

- Evaluate the device-credential refresh exemption per call, not at construction

- Release the device credential only once the call succeeds

- Never route a device credential's UNAUTHENTICATED through the refresh guard

- Refuse a malformed 200 rather than adopt an empty-string credential

- Report a failed rebind's restore error as data, not only inside a message

- Refuse a non-global role bound with inherit: false and no resource

- Release the device credential on a later session-establishing call

- Withhold X-Axiam-Tenant from foreign-host requests

- Carry the creating handle's acting tenant onto the device handle

- Send X-Axiam-Tenant on the §24.1 setup pair when set (§5.2.2 rule 4)

- Send X-Axiam-Tenant on the device-login POST when set

- Withhold the prior session's cookie/Authorization from the device-login POST

- An SSO completion resets the §5.2 gate and the decision memo

- JwksVerifier enforces §10.1 rule 9 at its default entry point (contract 1.51)

- **A gRPC `UNAUTHENTICATED` on a device credential was routed through the refresh guard,
  replacing the server's own message with the guard's internal one** (CONTRACT 1.52 N4.5
  (C-12) — "Never refreshed, on either transport… It surfaces the server's message, never
  the refresh guard's" — not in c12-findings.md's C# section). The REST transport
  (`AxiamHttpMessageHandler`) already checks `staticBearerToken is not null` and skips its
  reactive-refresh branch entirely for a device-credentialed handle, so the server's own
  `401` body surfaces untouched; the gRPC `AuthInterceptor` had no equivalent check — any
  `UNAUTHENTICATED`, on any credential, was unconditionally routed through
  `RefreshGuard.RefreshIfNeededAsync`. For a device handle that guard's delegate is built
  to always throw (there is no refresh token to spend), so the caller received THAT
  internal exception's message ("unreachable: a device-credentialed handle never attempts
  a token refresh…") instead of the server's actual `UNAUTHENTICATED` detail, and gRPC's
  gate `_refreshGuard` was invoked at all even though "never refreshed" is what it says
  right on its own `AuthenticateDeviceAsync` remarks.
  - Added `AxiamClient.HasStaticBearerToken` (internal) and a new `AuthInterceptor`
    constructor parameter, `refreshExempt` (`null`/omitted reads as always `false`, so
    every existing caller is unaffected), wired from
    `AxiamGrpcAuthzClient`/`TokenGrpcClient`. When it reads `true`, an `UNAUTHENTICATED`
    is never caught by the refresh-and-retry branch at all — it propagates to the
    caller's own `ErrorMapper.FromGrpcStatus` mapping, exactly like a non-device
    credential's second (post-retry) failure already does.
  - **Follow-up:** `refreshExempt` is a `Func<bool>`, re-evaluated on every
    `UNAUTHENTICATED`, not a `bool` read once when the gRPC client is built — a gRPC
    client built from a device handle before a later `LoginAsync()` on that SAME handle
    released the device credential (N4.4) would otherwise keep skipping the refresh
    guard forever, even once the handle held a real cookie session with a refresh token
    to spend. `AxiamGrpcAuthzClient`/`TokenGrpcClient` now pass
    `() => client.HasStaticBearerToken` rather than a snapshot. A `bool`-taking
    constructor overload remains for source compatibility, wrapping the value in a
    constant delegate.

- **A malformed `200` on the device login was adopted as an empty-string bearer
  credential** (CONTRACT 1.52 N4.2 (C-12) — "A refused or malformed device login changes
  no client state" — not in c12-findings.md's C# section, but the identical defect the
  C++ SDK had, storing an empty token and setting `device_session = true`).
  `AuthenticateDeviceAsync()` read `access_token` with `ReadString`, whose "absent means
  empty string" reading is correct for an optional field but was applied here to a
  REQUIRED one: a `200` with no `access_token` (or an empty one) built and returned a
  device handle carrying `""` as its bearer credential, reporting success. Now refused
  with `NetworkError` before any state changes — no device handle is built, matching the
  already-refused shape a `401`/other non-`200` status gets.

- **A role-binding rebind whose restore also failed discarded the restore's own error**
  (CONTRACT 1.52 N6.3 (C-12) — "The outcome is reported as data, naming whether the
  restore succeeded and, when it did not, the restore's own error. It is not only a
  message." — not in c12-findings.md's C# section). `RebindAsync` caught the restore's
  exception only to set a `bool restored = false`; the exception's own message (`ex2.Message`)
  was never captured anywhere, so `StepOutcome` had no way to report it — a caller could
  learn a restore failed, but never why. Added `StepOutcome.RestoreError` (a new `string?`,
  `null` unless `RestoreSucceeded: false`) and threaded the restore's `Exception.Message`
  through `BindingUpdateFailedException` to populate it.

- **A non-global role bound with `inherit: false` and no resource was accepted and sent to
  the wire** (CONTRACT 1.52 N6.2 (C-12) — "An object binding requires resource. inherit
  without a resource is refused client-side" — not in c12-findings.md's C# section, but
  the identical defect the C++ SDK had). `ManifestValidation.RoleBindings` only refused
  `inherit: false` with no resource when the bound role was GLOBAL; a non-global role in
  the same shape (reachable through the public builder,
  `GroupRole(groupKey, roleKey, resourceKey: null, inherit: false)`, e.g.) passed
  validation and reached `AssignAsync` as `inherit: false` with no `resource_id` — a
  binding `inherit` cannot mean anything for, since there is no resource hierarchy for it
  to withhold. Now refused client-side, zero wire calls, like the global case already was.

- **A later session-establishing call performed on a device handle itself never actually
  took effect** (CONTRACT 1.52 N4.4 (C-12) — "held until replaced" — not in
  c12-findings.md's C# section, but the identical architectural gap N4.4 caught in the
  Kotlin SDK). `AxiamHttpMessageHandler.ApplyHeaders` always preferred a set
  `staticBearerToken` over reading the cookie jar, and `AxiamClient.OnCredentialChange()`
  (called at the top of `LoginAsync`, `VerifyMfaAsync`, `LogoutAsync`, `LoginOpaqueAsync`,
  `MfaSetupConfirmAsync`, the WebAuthn ceremony-completion methods, and all three SSO
  completions) never cleared it. A device handle that then called, say, `LoginAsync()`
  would establish a real cookie session server-side, but every subsequent request that
  handle made kept silently sending the OLD device token forever — the new session was
  never used. `AxiamClient` now releases the device credential (on both itself and the
  shared `AxiamHttpMessageHandler`) once each of those methods has actually SUCCEEDED and
  adopted the new session — after its status check, not up front alongside
  `OnCredentialChange()` — so a REFUSED later call (a rejected password, an invalid TOTP,
  a failed SSO exchange…) leaves the device credential exactly as it was: it established
  no session, so there is nothing to replace it with. `RefreshAsync` never releases it
  ("refresh does not clear it"); `LogoutAsync` is the one exception to "only on success" —
  it still releases unconditionally, because logout clears the credential whatever the
  server answers. A no-op for a handle that was never device-credentialed. Mirrors Rust
  (`absorb_session_cookies`), C++ and Kotlin, which all release only on the success path —
  Kotlin's own regression test for this is literally titled "a refused later login leaves
  the device credential in place".

- **`X-Axiam-Tenant` reached a host other than the client's configured base URL**
  (CONTRACT 1.52 N5.1 (C-12)). It is a `DefaultRequestHeaders` entry on `AxiamClient`'s own
  `HttpClient` (set at construction and by `ActingTenant()`/`ClearActingTenant()`), so —
  unlike `X-Tenant-Id`, `Authorization` and `X-CSRF-Token`, which `AxiamHttpMessageHandler`
  derives per request from its own state — it was already merged into the outgoing
  request's headers by the time the handler's host-isolation guard ran, and that guard
  never named it among the headers it strips. A foreign-host request (an off-origin
  `/oauth2/*` endpoint a discovery document advertised, for instance) carried it. The guard
  now withholds it on every foreign-host request, with no `/oauth2/*` carve-out — unlike
  `X-Tenant-Id`, §12.1 note 2 says nothing that exempts the acting-tenant header.

- **The device handle `AuthenticateDeviceAsync()` returns dropped the creating handle's
  acting tenant** (CONTRACT 1.52 N4.6 (C-12)). The returned handle's `_actingTenant` was
  hard-set to `null`, so a caller who had configured `AxiamClientOptions.ActingTenant` or
  called `.ActingTenant(x)` before authenticating as a device lost the header on every
  request the device handle went on to make — `Management`, `Authz`, and everything else.
  The acting tenant a caller set is not a login result (only the §17 memo and the §5.2
  gate start fresh/unknown for a device handle, per rule 11's "a device holds no login
  result"), so it now survives onto the returned handle, with the same
  `X-Axiam-Tenant` `DefaultRequestHeaders` entry the public constructor and the
  `ActingTenant()`/`ClearActingTenant()` copy-constructor already add. Tested both the
  `AxiamClientOptions.ActingTenant` form and the on-client `.ActingTenant(x)` form
  (`DeviceAuthTests`); the no-acting-tenant case is pinned unchanged (I4 twin).

- **`JwksVerifier.VerifyAsync`, and so `AxiamAuthMiddleware` (the SDK's default token-verify
  entry point) and `AxiamPolicyHandler`, accepted sender-constrained tokens as ordinary
  bearer tokens.** A token bound to a certificate (`cnf.x5t#S256`, which every §6.1
  device token now carries) or to a DPoP key (`cnf.jkt`) was admitted with no proof of
  possession checked, against §10.1 rule 9. `VerifyAsync` now refuses any token carrying
  `cnf`, because it has no evidence to check it against. See Breaking.

- **The generator emitted `SubjectAltName` as a record with no fields.** It compiled and
  serialized as `{}`, which the server refuses on every certificate-issuance request that
  named one. It is now an externally-tagged union (`SubjectAltName.Dns(string)` /
  `SubjectAltName.Ip(string)`) with a custom `System.Text.Json` converter, pinned by
  `Contract151ModelsTests`' round-trip tests.
  - **In this SDK specifically**, decoding an unrecognised discriminant threw rather than
    falling back to a safe default, which would have taken down an entire response for
    one field the caller may not have read.

- **The three role-side assignment listings, and now the subject-side ones this release
  adds, would have failed to decode `inherit`'s absence** against a server that predates
  it. The manifest's `ReadAsync` reads exactly these to plan. Absent now decodes as
  `true` — the reading every pre-1.51 assignment already has — rather than failing the
  whole response or silently reading as `false`.

- **None of the three SSO/federation completions (`SsoCompleteAsync`,
  `SsoCompleteOauth2Async`, `SsoCompleteHandoffAsync`) reset the §5.2 acting-tenant gate
  or the §17 decision memo.** Each establishes a session, possibly as a *different*
  principal than whatever this client last held, but — unlike every other
  credential-changing method (`LoginAsync`, `VerifyMfaAsync`, `RefreshAsync`,
  `LogoutAsync`, `LoginOpaqueAsync`, `MfaSetupConfirmAsync`, the WebAuthn
  ceremony-completion methods) — none of them called `OnCredentialChange()`. After a
  restrictive login (`organization_level: false`) followed by an SSO completion as a
  different (organization-level) principal, `ActingTenant(x)` still refused on the
  *previous* principal's report, and the decision memo could still answer from the
  previous principal's cached decisions. All three now call `OnCredentialChange()` at the
  same point (before the request) every other credential-changing method does.

- **`AuthenticateDeviceAsync()`'s own `POST /api/v1/auth/device` carried a prior session's
  cookie and derived `Authorization` header, on a client that had one.** The call ran over
  `_httpClient` — the same transport whose `CookieContainer` and
  `AxiamHttpMessageHandler` belong to this client's own session — so a caller that logged
  in earlier and then switched to a certificate for the device login sent both the stale
  `axiam_access` cookie and the `Authorization: Bearer` header
  `AxiamHttpMessageHandler` derives from it on the login request itself (CONTRACT.md
  §6.1 rules 6–10). The server reads `axiam_access` before `Authorization`, so the login
  could be evaluated against the earlier principal instead of the certificate presenting
  it. The *returned handle*'s own fresh cookie jar was never affected — only the login
  POST itself leaked. It now runs over `_anonymousHttpClient` (§24.1's existing
  permanently-empty-jar transport, built from the same client-certificate/CA/TLS
  configuration as `_httpClient`), with `X-Tenant-Id` added by hand since that transport
  is never wrapped in `AxiamHttpMessageHandler`.
  - **Send-back on that same fix:** moving the login POST to `_anonymousHttpClient`
    dropped `X-Axiam-Tenant` for a handle with an acting tenant set (the configured
    `AxiamClientOptions.ActingTenant`, or an `ActingTenant(id)` handle) — the header is
    attached to `_httpClient.DefaultRequestHeaders` per handle, and
    `_anonymousHttpClient` is a single instance SHARED across every acting-tenant handle
    built over one client, so it was never a candidate for a per-handle default header
    in the first place. CONTRACT.md §5.2 rule 1 sends the header on every REST request
    when set, gated on nothing when no login result is held yet — exactly a device
    login's own shape. Now applied per-request from the calling handle's own acting
    tenant via a small shared helper (`ApplyAnonymousTenantHeaders`).

- **`PostAnonymousRawJsonAsync` — the §24.1 WebAuthn setup pair's transport
  (`WebauthnSetupRegisterStartAsync`/`WebauthnSetupRegisterFinishAsync`) — had the same
  gap, pre-existing before the device-login fix above.** It already applied `X-Tenant-Id`
  by hand for the same reason (it bypasses `AxiamHttpMessageHandler`), but never applied
  `X-Axiam-Tenant`. CONTRACT.md §5.2.2 rule 4 is explicit that a self-service/setup call
  is *not* exempt from sending the acting-tenant header — "an SDK MUST NOT work around
  that by clearing or rewriting `X-Axiam-Tenant`" — so a handle with an acting tenant set
  silently dropped it on both setup calls. Now uses the same `ApplyAnonymousTenantHeaders`
  helper the device login uses.

### Breaking

- **A guard built directly on `JwksVerifier.VerifyAsync`, or the ASP.NET Core middleware
  pipeline (`AxiamAuthMiddleware`/`AxiamPolicyHandler`), now answers `401` to a
  certificate- or DPoP-bound token for which it has no evidence.** To accept device
  tokens, either route the request through `AxiamAuthMiddleware` (which now supplies
  `PresentedProofs` from `HttpContext.Connection.ClientCertificate` automatically), or
  call `VerifyWithProofsAsync` yourself with the connection's evidence — **never** from a
  header, which is exactly what an attacker without the private key can also send. An
  unbound token (no `cnf`) is unaffected.

- `GroupSpec.Roles` and `UserSpec.Roles` are `IReadOnlyList<RoleBinding>?`, not
  `IReadOnlyList<string>?`. `Roles = new[] { "editor" }` no longer compiles as a bare
  array literal (C#'s array-literal type inference does not reach through
  `RoleBinding`'s implicit conversion) — write `new ManagementManifest.RoleBinding[] {
  "editor" }`, or build the same manifest through `ManifestBuilder`, which is
  unaffected.

- `ManagementManifest` gains `ServiceAccounts`; `ManagementManifest.ResourceSpec` gains a
  trailing `Metadata` parameter. Existing positional-record construction still compiles
  (both are optional, defaulted), but a caller pattern-matching on `ResourceSpec`'s
  exact arity should switch to named construction.

- `ManagementPlan`'s `PlanTarget` enum, and `ManagementPlan`'s `Kind`-adjacent
  `ApplyStatus`/`StepOutcome` types, gain new members/fields (`ServiceAccount`,
  `ServiceAccountRole`, `StepOutcome.RestoreSucceeded`, `StepOutcome.CreatedServiceAccount`).
  A `switch` over `PlanTarget` with no default arm needs one.

## [1.0.0-beta16] - 2026-09-19

### Added

- Resource-server helpers (CONTRACT.md §28, contract 1.48)

- MCP resource-server helpers — RFC 9728 protected-resource metadata and the RFC 6750
  bearer challenge (CONTRACT.md §28, contract 1.48)

- **The resource-server half of the Model Context Protocol authorization handshake.**
  Two pure operations on `Axiam.Sdk.Mcp` — `AxiamMcp.ProtectedResourceMetadata` and
  `AxiamMcp.BearerChallenge` — plus one ASP.NET Core minimal-API endpoint extension,
  `IEndpointRouteBuilder.ServeProtectedResourceMetadata`, and one new
  `AxiamOptions.ResourceMetadataUrl` guard option. AXIAM is the authorization server and
  implements none of this; an application hosting an MCP server on this SDK is the
  resource server, and this is its side.

  ```csharp
  ProtectedResourceMetadata metadata = AxiamMcp.ProtectedResourceMetadata(new ProtectedResourceMetadataOptions
  {
      Resource = "https://mcp.example.com/mcp",
      AuthorizationServers = new[] { "https://axiam.example.com" },
      ScopesSupported = new[] { "mcp:read", "mcp:tools" },
  });
  builder.Services.AddAxiamAspNetCore(options =>
  {
      options.ExpectedAudience = metadata.Document.Resource;
      options.ResourceMetadataUrl = metadata.MetadataUrl;
  });
  app.UseMiddleware<AxiamAuthMiddleware>();
  app.UseAuthorization();
  app.ServeProtectedResourceMetadata(metadata);
  ```

  **Neither operation performs network I/O**, so §16's retry policy and §9's
  single-flight refresh do not apply and neither touches the shared `AxiamClient`'s own
  session — both are pure local computation, like `OidcBegin` and `UmaChallenge.Parse`,
  and carry no `Async` suffix for the same reason. The *client* half of the handshake is
  deliberately not shipped: a helper that read a 401 and acted on it would send a
  credential to whatever host the 401 asked it to.

- **Opt-in and off by default, and a new regression test proves it.** With
  `ResourceMetadataUrl` unset, `AxiamAuthMiddleware`, `AxiamPolicyHandler` and
  `AxiamAuthorizationMiddlewareResultHandler` are byte-for-byte what they were before
  §28 existed: no `WWW-Authenticate` header on any response, no status changed, no body
  changed, no path exempted. The new test asserts the header's *absence* explicitly on
  every response shape (401, 403, 200), rather than asserting the status alone — a 401
  that grew a header is still a 401.

- **`ExpectedAudience` is now mandatory when `ResourceMetadataUrl` is set, and the
  invalid configuration is impossible to run rather than merely discouraged.** Every
  AXIAM guard singleton that reads `ResourceMetadataUrl`
  (`AxiamAuthMiddleware`, `AxiamPolicyHandler`, `AxiamAuthorizationMiddlewareResultHandler`)
  validates the pair once, in its own constructor — which ASP.NET Core resolves while
  building the request pipeline, so a misconfigured app fails at that point rather than
  on the first request. A resource server that publishes "tokens for me carry this
  `aud`" and then does not check `aud` has published a claim it does not honour, and a
  token minted for a *different* resource server opens it — that is the confusion
  RFC 8707 exists to prevent.

  This changes nothing for an existing deployment: `ResourceMetadataUrl` is new, so
  there is no configuration that was valid before and is refused now.

- **The document's path is derived from the resource, not chosen**, and exactly one
  route is registered — RFC 9728 §3.1's insertion between the authority and the path,
  with a trailing slash carried through rather than trimmed. `ServeProtectedResourceMetadata`
  serves it `200 application/json` with `Cache-Control: public, max-age=3600` and
  `Access-Control-Allow-Origin: *` (never `Access-Control-Allow-Credentials`), and
  **without authentication**: `AxiamAuthMiddleware` separately exempts that one path
  itself, derived from `ResourceMetadataUrl`, so the route is reachable even when a
  caller happens to attach a stale or garbage bearer token while probing it.

- **One class of 403 gains a header, and only one.** An `[AxiamAccess(action, resource)
  { Scope = "…" }]` (or legacy `"resource:action"` policy-string) denial whose decision
  came back `AxiamReasonCode.NoGrant` now carries `error="insufficient_scope",
  scope="…"`. The JSON body does not change — it is still `authorization_denied`, and
  `insufficient_scope` appears only in the header. `AxiamReasonCode.DeniedByRule`, an
  absent or unrecognised reason code, and a denial from a requirement with no `Scope`
  all carry no header. Where a §20.3 `UmaChallenger` is also registered, its challenge
  wins and exactly one `WWW-Authenticate` value is ever emitted for one 403.
  `AxiamPolicyHandler` now calls `AuthzRestClient.CheckAccessDecisionAsync` (rather than
  the bare-`bool` `CheckAccessAsync`) so the reason code is available to read.

- **The challenge never says why.** Expired, not yet valid, wrong tenant, wrong
  audience, bad signature, `alg` confusion, an unsatisfiable `cnf`, a revoked `sid` — all
  of them are `invalid_token`, indistinguishably, and no guard in this package adds an
  `error_description`, a header or a body field that tells them apart. A request that
  carried *no* credential gets a challenge with no `error` parameter at all, which is a
  different answer and deliberately so. `AxiamMcp.BearerChallenge` **refuses rather than
  escapes** any value outside RFC 6750's character sets, raising `ValidationError`
  rather than emitting `\"`.

- **Validation refuses; it never repairs.** `AxiamMcp.ProtectedResourceMetadata` applies
  every §28.2 rule at construction — absolute URI with no query and no fragment,
  `https` except on `127.0.0.1`/`[::1]`/`localhost`, at least one issuer with no
  duplicates and no query, `NQCHAR` scope tokens in the caller's order,
  `BearerMethodsSupported` exactly `["header"]` — and raises `ValidationError`
  (`Axiam.Sdk.Management.ValidationError`, this SDK's §27.4 rule 7 sub-type of
  `NetworkError` — §2's taxonomy, unchanged; §28 adds no error type) rather than
  normalising, trimming, lowercasing or re-encoding anything to make it pass. An empty
  `ScopesSupported` and an absent `ResourceDocumentation` omit their document members
  rather than emitting `null`. Nothing in the document may come from a request, and
  there is no option that would let it.

- **Tests**: §28.9's five required tests, on the fixture §28.9 names —
  `tests/Axiam.Sdk.Tests/Mcp/AxiamMcpTests.cs` for the two framework-independent ones
  (document shape and validation negatives; challenge quoting and its refusals) and
  `tests/Axiam.Sdk.AspNetCore.Tests/Mcp/McpResourceServerTests.cs`, against a real
  `TestServer`, for the three that need one (401 with the challenge, including the
  unauthenticated metadata `GET`; 403 `insufficient_scope`; a token whose `aud` is not
  the resource), plus the off-by-default regression.

- **Not ported: a gRPC or AMQP form of the challenge.** CONTRACT.md §28.5 rule 8 makes a
  gRPC `WWW-Authenticate` metadata attachment optional for "an SDK whose guard also
  covers gRPC" and forbids an AMQP form outright. This SDK's `Axiam.Sdk.Grpc` and
  `Axiam.Sdk.Amqp` namespaces are this SDK's own **client** halves of those transports
  (`AxiamGrpcAuthzClient` calls AXIAM's `AuthorizationService`; `AxiamAmqpConsumer`
  verifies HMAC-signed messages AXIAM's own bus sends to this application) — neither
  authenticates an inbound call from an MCP client the way `AxiamAuthMiddleware` does,
  so there is no server-side gRPC or AMQP guard here for the optional rule to extend.
  Documented on the PR as a justified divergence rather than shipped as a defect.

- **Contract**: the vendored `CONTRACT.md` is re-synced to **1.48** from
  `ilpanich/axiam`'s `claude/t21-2a-public-clients` branch, ahead of `axiam` `main`
  until Phase 21 lands there. `proto/` is byte-identical between that branch and the
  copy already vendored here, so it needed no update. **`openapi.json` is deliberately
  *not* re-synced in this change**: that branch's copy also carries T21.2a/T21.4's
  Dynamic Client Registration schema additions (new `OidcPolicy` fields, a new
  `ManagedBy` model, `CreateOAuth2ClientRequest`/`OAuth2ClientResponse` changes, two new
  `/api/v1/oauth2-clients/registration-tokens` operations) — unrelated work, not yet
  reviewed or landed on `axiam` main, that a full re-sync would silently pull into the
  committed §27 management surface via `scripts/gen_management.py`. §28 itself needs no
  `openapi.json` change: every §28 operation is pure local computation with no server
  API surface of its own (§28.0). `openapi.json`'s own re-sync — including T21.3's RFC
  8707 `resource` parameter, which §28's CONTRACT.md changelog note folds in — is left
  for a change that also updates `management-registry.json` and regenerates the §27
  surface deliberately, once T21.2a/T21.4 have their own review. **That
  deliberate change now has a name and a schedule: F-28-01 below.** The T21.9
  T9d cross-SDK review upheld this decision and made it the rule for all
  eleven SDKs.

### Changed

- Re-sync CONTRACT.md 1.50 and management-registry.json from axiam main @ da94e1d04

- F-28-01 — re-sync CONTRACT.md 1.49, openapi.json and management-registry.json from axiam main @ e4c62180e

- Conformance statement at contract 1.48; record F-28-01 (T21.9 T9d)

- **Contract conformance statement corrected** (CONTRACT.md Closing Notes,
  §28.11 row R-3, T21.9 T9d). The README named §28 correctly but still claimed
  *contract 1.38*, while the vendored `CONTRACT.md` was already at 1.48. The
  contract's own rule is that the statement follows the code; it now reads
  *contract 1.48*.

- **F-28-01 — `CONTRACT.md`, `openapi.json` and `management-registry.json`
  re-synced from `ilpanich/axiam` `main` @ `e4c62180e`, with the §27
  management surface regenerated in the same commit.** This resolves the
  F-28-01 follow-up previously recorded under *Deferred*, and is the
  deliberate `openapi.json` re-sync this repository declined to take from a
  phase branch during T21.9 T9c (above). Contract 1.49 requires a vendored
  artefact to be re-synced from a **merged** `main`; the three artefacts are
  now byte-identical to that commit:

  | Artefact | Git blob |
  |----------|----------|
  | `CONTRACT.md` (contract **1.49**) | `2493348c32852fd1972696d3c1672021cb8f878c` |
  | `openapi.json` | `b75e30eaa3597d2e1063bb50e7c0e469634ba60b` |
  | `management-registry.json` | `4619f441aac0b1f4ed18da7ad45178ca14a3f449` |

  `proto/` was already byte-identical to `main` and is untouched. Contract 1.49
  is clarifying only, so no hand-written SDK behaviour changes with it; the
  README's conformance statement now names *contract 1.49*, and its two §27
  operation counts read 162 (they had lagged at 158).

  `python3 scripts/gen_management.py` regenerated the §27 surface from the new
  registry and spec; the operation count moves **160 → 162** across the same
  24 namespaces. Because this repository's previous `openapi.json` predated
  T21.2a/T21.3/T21.4, the regeneration carries all of Phase 21's management
  schema deltas at once:

  - `ManagementApi.Oauth2Clients` gains `CreateRegistrationTokenAsync`
    (`POST /api/v1/oauth2-clients/registration-tokens`, 201 →
    `CreateRegistrationTokenResponse`) and `ListRegistrationTokensAsync`
    (`GET` on the same path → `IReadOnlyList<RegistrationTokenResponse>`) —
    the T21.4 initial access tokens for RFC 7591 dynamic client registration.
  - **Public clients (T21.2a).** `ClientAuthMethod` gains `None`, and
    `OAuth2ClientCreatedResponse.ClientSecret` becomes nullable — see the
    first **BREAKING** entry below.
  - **Externally managed clients (T21.4/T21.5).** New `ManagedBy` enum
    (`admin`, `dcr`, `cimd`); `OAuth2ClientResponse` gains `required`
    `ManagedBy`, `required` `AllowedResources` and optional
    `LastAuthorizedAt` — see the second **BREAKING** entry below.
  - **RFC 8707 resource indicators (T21.3).** `CreateOAuth2ClientRequest` and
    `UpdateOAuth2ClientRequest` gain `AllowedResources`.
  - **Tenant/org OIDC policy.** New `CimdPolicy` model (T21.5 client ID
    metadata documents); `OidcPolicy`, `SetOrgSettings` and
    `TenantSettingsOverride` gain `Cimd`, `DcrAllowedRedirectHosts`,
    `DcrAllowedScopes`, `DcrMaxClients`, `DcrUnusedClientTtlDays`,
    `DynamicRegistration` and `ExternalClientAllowedResources`, all optional.
  - `ManagementSurfaceGeneratedTests` and `ManagementSparseBodiesGeneratedTests`
    regenerated with the surface; nothing was hand-edited.

- **BREAKING** — `OAuth2ClientCreatedResponse.ClientSecret` changes from
  `required Sensitive<string>` to `Sensitive<string>?` (F-28-01, T21.2a). A
  public client (`token_endpoint_auth_method: none`) is created with no secret,
  so the member is absent for that registration and present exactly as before
  for every confidential one. `Sensitive<T>` is a struct, so the property is now
  `Nullable<Sensitive<string>>` — **source- and binary-breaking** for code that
  reads the secret: `created.ClientSecret.Expose()` becomes
  `created.ClientSecret?.Expose()`, or `created.ClientSecret.Value.Expose()`
  where the client is known to be confidential. Recompile against this version.
  The same change has already shipped in the C++, TypeScript, Swift and Kotlin
  SDKs; it is §27.8 generator output, not a hand-written choice.

- **BREAKING** — `OAuth2ClientResponse` gains two `required` members,
  `ManagedBy` and `AllowedResources` (F-28-01, T21.3/T21.4). Every client AXIAM
  returns now says who manages it (`admin`, `dcr` or `cimd`) and which resource
  indicators it may request. Because both are `required`, **responses from a
  pre-Phase-21 AXIAM server, which carry neither field, no longer
  deserialize** — `OAuth2Clients` reads against such a server fail on decoding.
  Code that constructs an `OAuth2ClientResponse` itself (a test double, for
  instance) must now set both members in its object initializer.

### Breaking

- **`CreateRegistrationTokenResponse.InitialAccessToken` is now `Sensitive<string>`, not `string`
  (CONTRACT.md §27.5, contract 1.50, security fix).** The RFC 7591 §1.2 initial access token
  returned by `ManagementApi.Oauth2Clients.CreateRegistrationTokenAsync(...)` is a plaintext
  one-time credential — shown once, never retrievable — but contract 1.49's
  `management-registry.json` published `sensitive_response_fields: []` for that operation, so the
  generated record carried it as a bare `string` and it appeared verbatim in the record's
  `ToString()` rendering. That is exactly the leak §7 rule 1 and §27.5 exist to prevent. Contract
  1.50 adds the `(CreateRegistrationTokenResponse, initial_access_token)` pair to the registry's
  curated table, which now names **fifteen** operations rather than fourteen.

  | | Before (1.49) | After (1.50) |
  |---|---|---|
  | Property type | `required string InitialAccessToken` | `required Sensitive<string> InitialAccessToken` |
  | `ToString()` | prints the token | prints the redacted placeholder |

  **Migration.** Reading the value now takes the explicit §7 rule 3 reveal:

  ```csharp
  // before
  string token = response.InitialAccessToken;
  // after
  string token = response.InitialAccessToken.Expose();
  ```

  No plain-string accessor is kept alongside it: contract 1.50 forbids one, since the plain
  accessor is precisely the leak. The wire shape is unchanged — `openapi.json` and `proto/` do not
  move — so only source compatibility breaks, and only for a caller that reads this one field.

  Vendored from `ilpanich/axiam` `main` @ `da94e1d04` (merge of #480, the contract-1.50 change; the
  1.49 merged-`main`-only rule holds):

  | Artefact | Git blob |
  |----------|----------|
  | `CONTRACT.md` (contract **1.50**) | `28c163e32d253edca01f3040540e01212c5460f2` |
  | `management-registry.json` | `aab87fd799101457ebd92223643cb2ad10a6bbe7` |
  | `openapi.json` (unchanged) | `b75e30eaa3597d2e1063bb50e7c0e469634ba60b` |

  `proto/` was already byte-identical to that commit and is untouched. `scripts/gen_management.py`
  regenerated the §27 surface in the same commit; the operation count stays **162** across the same
  24 namespaces, and this one property's type is the only generated movement. The README's
  conformance statement now names *contract 1.50*.

## [1.0.0-beta15] - 2026-09-15

### Added

- CSR-signed certificates and passkey first-factor setup (contract 1.45) (#88)

- **Re-vendor CONTRACT.md/openapi.json/management-registry.json/proto/ to
  contract 1.45** (upstream `3d5b279`). Two additive changes land with it,
  both from `mfa-first-login-and-csr-issuance-plan.md`'s F-1 fan-out.

- **`ManagementApi.Certificates.SignCsrAsync`** — issue an end-entity
  certificate for a key AXIAM never sees. `POST /api/v1/certificates/sign-csr`
  takes a caller-built PKCS#10 CSR (a new `SignCertificateCsrRequest`, generated
  from the vendored spec) and returns the existing `Certificate` — **not**
  `GeneratedCertificate` — because there is no private key to return and no
  field to leave empty. The subscriber's key is produced by whoever built the
  CSR — an offline ceremony, an HSM, a device's secure element — and crosses
  the wire in neither direction; `certificates:generate` is the only
  permission it needs, the same precedent `signing-cas/sign-csr` already set.
  Generated by `scripts/gen_management.py`; the §27.9 surface count moves
  159 → 160. A new semantics test asserts, reflectively, that `Certificate`
  carries no private-key property at all, and round-trips a response through
  `SignCsrAsync` to prove the decode needs none.

- **`AxiamClient.WebauthnSetupRegisterStartAsync` /
  `WebauthnSetupRegisterFinishAsync`** (CONTRACT.md §24.1, §25.1–§25.2,
  contract 1.45) — enrol a passkey or a security key, instead of TOTP, as the
  first factor during forced MFA setup at login. The WebAuthn twins of
  `MfaSetupEnrollAsync`/`MfaSetupConfirmAsync`: a tenant that requires MFA no
  longer forces a new user to own a TOTP app to get in.

  Both calls take the login's setup token as their **only** credential and,
  per §24.1, run over a transport dedicated to exactly that: a second,
  permanently cookie-free `HttpClient` this client now owns alongside its
  normal one, so neither an `Authorization` header nor a session cookie ever
  reaches the wire on these two calls even when this client instance already
  has an active session elsewhere. A successful `WebauthnSetupRegisterFinishAsync`
  still adopts the new session it creates — exactly as `MfaSetupConfirmAsync`
  does — by copying the Set-Cookie triple the anonymous transport captured
  into this client's own cookie jar (the new internal `CookieJarBridge`, unit
  tested on its own) and feeding the response through the same
  `X-CSRF-Token` capture every other call already goes through.

  `setup_token` and `state_token` are both `Sensitive<T>`, matching this SDK's
  existing convention for both fields (§25.3, §24.5). A `403` from `finish`
  surfaces the tenant's attestation-policy message verbatim, exactly as
  `WebauthnRegisterFinishAsync`'s `403` already does; a `503` from `start` is
  not retried, exactly as `WebauthnRegisterStartAsync`'s.

### Changed

- Re-vendor CONTRACT.md at 1.46

- Bump the minor-patch group with 5 updates

## [1.0.0-beta14] - 2026-09-13

### Added

- **CONTRACT.md §10.4 — an optional session-revocation feed poller (contract
  1.44).** The new `RevocationFeed`, passed as the `revocationFeed` argument to
  `JwksVerifier`, plus `RevocationFeed.EntryFor` and the three bounds the
  contract names (`MinPollInterval`, `DefaultPollInterval`, `MaxEntries`).

  Local verification proves a token was issued and has not expired, never that
  the session behind it still exists — so a logout or a role removal does not
  reach a token already in a caller's hands until it expires, up to fifteen
  minutes. A deployment that publishes `GET /oauth2/revocations` lets a guard
  close that to **one poll interval**, for one cacheable fetch per interval
  rather than the round trip per request gRPC introspection costs.

  Nothing changes unless you pass one: the parameter is optional and defaults to
  `null`, so every existing call site compiles and behaves exactly as before. It
  never fetches on the request path after the first call — `VerifyAsync` reads a
  cached set. And it never fails closed: an unreachable feed, a non-`200`, an
  unparseable body or an unknown `alg` all behave exactly as no feed at all, and
  specifically **not** as an empty list, which would assert that nothing has
  been revoked. A token with no `sid` is never matched against it, and there is
  no fallback to `jti`. A `RevocationFeed` is safe for concurrent use, so one
  instance can serve several verifiers.

- Two tests pinning CONTRACT.md §16 against the server's new answer for a
  contended write — `503` with `Retry-After: 1` (AXIAM T-262). No behaviour
  changed: §16.3 already retried an eligible read and already honoured
  `Retry-After` as a floor, and a non-idempotent call already made exactly one
  attempt. Both halves are asserted through the public surface with a wire
  count, because a retry policy nobody exercises that way is the failure §16.7
  exists for.

### Changed

- Re-vendor CONTRACT.md: fill this SDK's §10.4.1 and §21.10 rows

- R-6, R-8, R-4: §10.4 revocation feed, §21.3.1 vector C, T-262 retry tests

- **A malformed `mtls_endpoint_aliases` entry now throws instead of falling
  back to the top-level endpoint** (CONTRACT.md §21.3.1 vector C, contract
  1.43).

  Falling back looks like the safe answer and is the dangerous one: the caller
  asked to authenticate with a certificate, the operator published something
  unusable, and sending the certificate to the front-channel host authenticates
  nothing while appearing to work.

  "Malformed" means not an absolute URL, or a scheme weaker than the top-level
  endpoint the alias replaces — comparing like with like, so an `http` alias for
  an `http` endpoint (a development deployment) is still accepted.

  The refusal is an `AuthError`, not a `NetworkError`: nothing failed in
  transport, and §16.3 retries `NetworkError` and only `NetworkError`, so the
  other choice would have retried a permanent misconfiguration three times and
  reported it as a transient one. It is per endpoint, so one malformed alias
  leaves every other endpoint working, and a client configured without
  `ClientCertificatePem` never reads the member at all.

- Re-vendored `CONTRACT.md` (1.44), `openapi.json` and
  `management-registry.json` from `axiam`, and regenerated the §27 management
  surface. The surface gains `SessionResponse`, whose T-254 replay fields were
  published server-side at 1.0.0-beta13.

## [1.0.0-beta13] - 2026-09-12

### Added

- Prefer RFC 8705 §5 mtls_endpoint_aliases on mTLS calls

- **RFC 9449 §10.1 `dpop_jkt` on the PAR surface (SDK contract 1.42).**
  `OidcParParams` gains an optional `DpopJkt`, emitted in the
  `POST /oauth2/par` form only when set. **Caller-supplied**: this SDK
  implements the resource-server half of DPoP (`DpopVerifier`) and ships no
  proof generator, so it holds no key to thumbprint — an application that mints
  its own proofs computes RFC 7638 over the public JWK of the key it will sign
  them with and passes it here.

  `request_uri` was deliberately **not** added alongside it, though contract
  1.42 adds it to the server's `PushedAuthorizationRequest` schema. RFC 9126
  §2.1 makes it the one authorization parameter a client MUST NOT push; upstream
  models it so the server can *refuse* it. A client that can send it is a client
  that can build the chained-request attack that refusal exists to stop. The
  other nine new PAR members (`acr_values`, `claims`, `claims_locales`,
  `display`, `id_token_hint`, `login_hint`, `max_age`, `prompt`, `ui_locales`)
  are contract 1.41 additive optional surface and are out of scope for a
  re-sync.

- **Two `OidcConfiguration` members (SDK contract 1.42):**
  `CodeChallengeMethodsSupported` and
  `TokenEndpointAuthSigningAlgValuesSupported`. Both are modelled
  **nullable with a default of absent** even though `openapi.json` marks them
  required, and CONTRACT.md §21.5 says why: RFC 8414 defines no default for the
  first, *so its absence does not mean `S256`*. This record must still parse a
  document from a non-AXIAM OP, and modelling either as required would reject
  documents the SDK accepts today. Both are new optional record components with
  defaults, so existing positional `new OidcConfiguration(...)` call sites still
  compile.

  `acr_values_supported`, `claims_parameter_supported` and
  `request_parameter_supported` — also newly required upstream — were **not**
  added: this record models a curated subset (it does not model
  `dpop_signing_alg_values_supported` either), and widening it is new surface
  rather than a re-sync.

- **RFC 8705 §5 `mtls_endpoint_aliases` (SDK contract 1.40, CONTRACT.md §21.3
  rule 2).** `OidcConfiguration` gains an optional `MtlsEndpointAliases`
  property (the new `MtlsEndpointAliases` record), and the §12 helpers now
  prefer an alias over the top-level entry of the same name on any call made
  over mutual TLS — that is, from a client carrying `ClientCertificatePem`.
  Six operations reach the token endpoint (`OidcExchangeAsync`,
  `OidcRefreshAsync`, `LoginClientCredentialsAsync`, `DevicePollAsync`,
  `TokenExchangeAsync`, `UmaExchangeTicketAsync`), plus `IntrospectAsync`,
  `RevokeAsync`, `DeviceAuthorizeAsync` and `OidcParAsync`.

  A null property means "this deployment terminates mutual TLS on the issuer's
  own host", never "mTLS is unsupported": a client without it keeps using the
  conventional endpoints instead of failing. Every property of
  `MtlsEndpointAliases` is nullable, so an endpoint a partial object does not
  name falls back rather than failing the whole document. No alias is
  synthesised for `authorization_endpoint`, `end_session_endpoint` or
  `jwks_uri`, which are front-channel or public. `Issuer` does not move, and
  §12.4 rule 3 still compares a token's `iss` against it by exact string —
  including for a token minted at an alias endpoint.

  The new record component is optional with a default, so existing positional
  `new OidcConfiguration(...)` call sites still compile.

### Changed

- ParLogin's redirect comment, for the carried tenant_id

- Re-vendor at SDK contract 1.42 and regenerate §27

- Bump the minor-patch group with 1 update

- Re-vendored `CONTRACT.md`, `openapi.json` and `management-registry.json` from
  `ilpanich/axiam` at **SDK contract 1.42**. This spans **two** revisions
  (1.40 → 1.42): the previously vendored copy was 1.40, not 1.41.

  The registry goes from **155 to 158 operations** across the same 24
  namespaces. All three additions are in the `privacy` namespace and come out
  of `python3 scripts/gen_management.py`:
  `PrivacyApi.ListConsentsAsync`, `PrivacyApi.GrantScopeConsentAsync` and
  `PrivacyApi.WithdrawScopeConsentAsync`, with the new
  `ConsentView` / `GrantScopeConsent` models.

  Also regenerated from the new spec: `ClientAuthMethod` gains
  `ClientSecretBasic`; `CreateOAuth2ClientRequest`, `UpdateOAuth2ClientRequest`
  and `OAuth2ClientResponse` gain `AuthnRequestParams` (the new
  `AuthnRequestParamsMode` open enum) and `BrowserSso`; `SecuritySettings`
  gains a required `Oidc` (the new `OidcPolicy` model); `SetOrgSettings` and
  `TenantSettingsOverride` gain `DefaultLocale` and `SensitiveScopesEnabled`.

  `ClientSecretBasic` arriving in the generated enum does **not** change this
  SDK's own token-endpoint authentication: CONTRACT.md §5 rule 3 and the §21.5
  row are explicit that an advertised method is a statement about the
  deployment, not an instruction to the client. It is a registration value a
  management caller may set, and nothing more.

  `openapi.json`'s `User`/`UpdateUser` gained `address`, `phone_number` and
  `phone_number_verified_at`, and a new `Address` schema — none of which reach
  this SDK: the C# management surface is generated from `UserResponse` /
  `UpdateUserRequest`, which are unchanged.

- Re-vendored `CONTRACT.md`, `openapi.json` and `management-registry.json` from
  `ilpanich/axiam` at SDK contract 1.40. The registry's 155 operations are
  unchanged, so the generated §27 surface is unchanged; `openapi.json` gained
  the `MtlsEndpointAliases` schema and one optional property on
  `OidcDiscoveryDocument`.

  Additive and server-side: no deployment publishes `mtls_endpoint_aliases`
  until an operator sets `AXIAM__AUTH__OAUTH2_MTLS_BASE_URL`, so every existing
  consumer keeps working unchanged against every existing deployment. No public
  API was removed or renamed.

### Fixed

- Replace, don't append, tenant_id on a scoped endpoint; add dpop_jkt

- **A tenant-scoped discovery endpoint no longer gets a second `tenant_id`
  (SDK contract 1.42).** Contract 1.42's server publishes
  `token_endpoint`, `revocation_endpoint`, `introspection_endpoint`,
  `device_authorization_endpoint`, `pushed_authorization_request_endpoint` and
  `authorization_endpoint` already carrying `?tenant_id=<uuid>` whenever the
  discovery request named a tenant, or the deployment sets
  `oauth2_default_tenant_id`. This SDK appended its own copy unconditionally,
  producing `?tenant_id=A&tenant_id=B` — one parameter with two values, settled
  by whichever the server's deserialiser happens to read first.

  It now **replaces**: any `tenant_id` the endpoint already carries is dropped
  and the resolved one set, so exactly one reaches the wire. The resolved value
  wins on a disagreement — it is the tenant the caller, or the current session's
  access token, actually authenticated against. **Every other query parameter
  the endpoint carried survives**; RFC 6749 §3.1/§3.2 require a client to retain
  an endpoint's own query component, and dropping it was never the fix.

- **`OidcParAsync`'s redirect URL keeps a tenant-scoped
  `authorization_endpoint`'s `tenant_id`.** §26.2 rule 2 kept that URL to
  `client_id` + `request_uri` by clearing the endpoint's query wholesale, which
  as of contract 1.42 takes the server's own `tenant_id` with it — and the
  authorization endpoint's anonymous lane answers `401` without it, because a
  browser carrying no AXIAM session cannot otherwise be told which tenant's
  client to look up. `tenant_id` is not one of the nine OIDC
  authentication-request parameters the server's "no inline parameters beside a
  `request_uri`" refusal is computed over, so carrying it is not the merge rule 2
  forbids. Presence still comes from the OP — a bare `authorization_endpoint`
  still yields a two-parameter redirect — and the value sent is the tenant the
  push was made under, which is where the `request_uri` lives.

## [1.0.0-beta12] - 2026-09-06

### Changed

- Make the §27 drift-check gate the release

## [1.0.0-beta11] - 2026-09-04

### Fixed

- Regenerate the §27 surface for the WebAuthn policy fields

- Regenerated the §27 management surface from the vendored
  `management-registry.json` / `openapi.json`. The v1.0.0-beta09 re-vendor
  carried the WebAuthn user-verification policy — `SecuritySettings.webauthn`,
  and `webauthn_user_verification` on the organization and tenant settings
  requests — without regenerating the code emitted from it. This SDK's
  drift-check runs on pull requests only, so beta09 and beta10 both published a
  surface in which the new policy could be neither read nor set.
  `python3 scripts/gen_management.py --check` is green again.

## [1.0.0-beta10] - 2026-09-03

### Changed

- Maintenance release — no notable changes since v1.0.0-beta09.

## [1.0.0-beta09] - 2026-09-02

### Changed

- Maintenance release — no notable changes since v1.0.0-beta08.

## [1.0.0-beta08] - 2026-09-02

### Added

- Contract 1.38 — the four public "Sign in with X" operations (#81)

- **Contract 1.38: the four public "Sign in with X" operations.** `SsoProvidersAsync`,
  `SsoStartOauth2Async`, `SsoCompleteOauth2Async` and `SsoCompleteHandoffAsync`, under the
  exact CONTRACT.md §12.2 C# names, on the same `AxiamClient` as the nine §12 operations
  that came before. All four take the `Async` suffix: every one performs network I/O, so
  the `OidcBegin` exception does not extend to them, and a test asserts the unsuffixed
  names do not exist. New public types `FederationProvider`, `FederationProviderList`,
  `FederationProtocols` and `FederationHandoff`. Upstream: ilpanich/axiam#398.

  Four rules an implementation can satisfy by accident and break by accident, so each is
  stated in the code and carries a test:

  - **An empty provider list is a success** (§12.1 note 9). An unknown organization, a
    known one with nothing configured, and a request naming no workspace at all all answer
    `200 []`. `SsoProvidersAsync` returns each as an ordinary result and never synthesises
    a not-found: the endpoint is shaped so it cannot enumerate organization or tenant
    slugs, and distinguishing the three client-side would rebuild that oracle. It is
    therefore also the one federation operation that does *not* throw client-side when no
    workspace resolves — a client-side refusal would be that same two-valued answer by
    another route.
  - **`protocol` selects the start operation** (§12.1 note 10), never `ProviderKind`. It is
    the wire string with `FederationProtocols` constants to compare against, rather than an
    enum: a value added server-side must not become a deserialization failure for the whole
    list.
  - **PKCE on the OAuth2 variant is server-side** (§12.1 note 11). Nothing here computes a
    verifier or sends a challenge, and a test asserts the absence rather than leaving it to
    be noticed.
  - **A `400` from a start call is a configuration refusal** (§12.1 rule 12a, new at 1.38):
    the deployment rejecting a `RedirectUri` whose origin is neither its own issuer nor
    listed in `AXIAM__AUTH__SSO_SPA_ORIGINS`. It surfaces as `NetworkError` — §2's `400`
    row, the taxonomy's configuration/programming-error member, distinct from the
    `AuthError` a `401` gets — and is not retried.

  A handoff `401` is terminal: `SsoCompleteHandoffAsync` makes exactly one wire call, so it
  cannot become a retry by accident.

- `OidcLoginProvidersTests` — 25 tests. The wire-shape half reads the vendored
  `openapi.json` and asserts method, path, media type, the success schema names, that the
  `SsoProviders` identifiers are declared `in: query`, and that neither OAuth2 start schema
  carries PKCE material; the SDK half asserts what actually reaches the wire matches. The
  rule half covers note 9 (all three empty-list cases, plus that a workspace-less request is
  still *sent* while `SsoStartAsync` on the same client refuses), note 10 (all three
  dispatch branches, with a `Saml` fixture whose `provider_kind` is `google` so a kind-based
  dispatch fails), note 12 (terminal `401`, exactly one request) and rule 12a (a `400` from
  either start operation is `NetworkError` and unretried; a `401` from the same endpoint
  stays `AuthError`). Plus the §12.2 naming assertion above.

### Changed

- Bump actions/checkout from 4.4.0 to 7.0.1

- Bump actions/setup-python from 5.6.0 to 7.0.0

- Re-vendored `CONTRACT.md` (1.29 → 1.38), `openapi.json` and `management-registry.json`
  byte-for-byte from `ilpanich/axiam@1c457f6`. `proto/axiam/v1/` and
  `opaque-test-vectors.json` did not change upstream and were re-verified as already
  identical rather than re-copied. `management-registry.json` moves only its `spec_digest`:
  `operation_count` stays at 155, so no §27 operation was added or removed.

- Regenerated the §27 management surface (`python3 scripts/gen_management.py`), as §27.8
  requires whenever the vendored artifacts move. `openapi.json` gains ten fields on the
  federation-config schemas (`allow_tenant_inheritance`, `allowed_issuer_tenants`, the two
  Apple identifiers, the OAuth2 endpoint trio, `provider_kind`/`provider_slug`,
  `button_icon`, `scopes`/`effective_scopes`, `has_bundled_mark`, `mints_client_secret`,
  `pkce_required`), so the three federation-config models and the two generated tests move
  with it. The operation surface itself is unchanged.

- The README's contract-conformance statement names **contract 1.38** and §12's thirteen
  operations, and its §12 section documents the four new ones, the protocol-dispatch rule,
  the faithful `FederationProvider` shape, and the rule-12a taxonomy mapping.

## [1.0.0-beta07] - 2026-08-30

### Changed

- Re-vendor AXIAM contract 1.36

- **Documented contract 1.36, which this SDK already vendors.** `CONTRACT.md`,
  `openapi.json` and `management-registry.json` were re-vendored from the
  `sdks/` sources in [`ilpanich/axiam`](https://github.com/ilpanich/axiam)
  (ilpanich/axiam#396) as part of the 1.0.0-beta06 release, whose note recorded
  only "no notable changes". That understated it — the contract moved in that
  release — and v1.0.0-beta06 is tagged, so the correction is recorded here
  rather than by editing a released section. No SDK code changed with the
  artifacts; the three entries below are why not.

- **§5.2.2 rule 4 is new, and is an errata rather than a wire change.** The
  server now scopes every *self-service* endpoint to `principal_tenant_id`
  rather than to the acting tenant — `GET`/`PUT /users/{own id}`, that user's
  `mfa-methods`, `POST /users/{own id}/reset-mfa`, `POST /auth/mfa/enroll` and
  `/confirm`, `POST /auth/webauthn/register/start` and `/finish`, `POST
  /users/me/resend-verification`, the §25 account export and erasure for the
  caller's own id, and `GET /oauth2/userinfo`. Each of those answered `404` for
  an organization-level caller that had switched to another tenant and now
  succeeds. No request or response field is added, so nothing here is a wire
  change.

  The rule also forbids the obvious workaround: an SDK MUST NOT clear or rewrite
  the acting-tenant header for those calls, because that header is what makes
  the **administrative** form of the same endpoints reach the tenant the caller
  asked for — stripping it would break reading another tenant's user in order to
  fix reading your own. This SDK was audited for such a workaround and has none:
  `X-Tenant-ID` is set in one place, `Rest/AxiamHttpMessageHandler.cs`, where
  the `Remove` is the normalising half of an unconditional remove-then-set
  rather than an endpoint exemption.

- **Issue #395 is settled: the acting-tenant header is `X-Axiam-Tenant`**, and
  §5.2, §5.2.2 and §5.2.3 now name it. The note under 1.0.0-beta05 below
  recorded the contract and the server disagreeing on it; they no longer do, and
  the name this SDK documents was already the server's. §5 rule 2's
  *unconditional* `X-Tenant-ID` is deliberately **not** renamed, and the
  contract now carries a note saying why it must not be: it names the client's
  *constructor* tenant, so folding it into `X-Axiam-Tenant` would override the
  acting tenant on every request an organization-level principal made after a
  switch. Every existing §5 rule 2 send is left exactly as it was.

- **`openapi.json` gained `/api/v1/auth/me`, `/api/v1/auth/password/change` and
  `/api/v1/admin/bootstrap`.** All three were always served and always normative
  in `CONTRACT.md`; they were missing from the generated document only because
  their handlers were never listed in its `paths(…)`. `management-registry.json`
  keeps `operation_count` at **155** — bootstrap is excluded on the §27.0
  boundary — so §27 code generation is unaffected and the generated surface is
  unchanged.

## [1.0.0-beta06] - 2026-08-30

### Changed

- Maintenance release — no notable changes since v1.0.0-beta05.

## [1.0.0-beta05] - 2026-08-30

### Added

- Contract 1.35 (carrying 1.34) — principal tenant, tenant_scope, service-account RBAC

- **Contract 1.35, which carries contract 1.34 with it.** Nothing had been fanned
  out since 1.33, so this re-vendors `CONTRACT.md`, `openapi.json` and
  `management-registry.json` across both revisions. The registry still holds 155
  operations across 24 namespaces — 1.35 changed only its `spec_digest` — so the
  eight §27 operations below arrived with 1.34 and are new here regardless.

- **§27: service accounts as RBAC principals** (contract 1.34) — eight generated
  operations across `RolesApi`, `GroupsApi` and `ServiceAccountsApi`, with the
  `RoleServiceAccountAssignment` and `AddServiceAccountMemberRequest` models they
  need. `RolesApi.UnassignFromServiceAccountAsync` takes the same optional
  `resourceId` query parameter as the user and group unassign calls: omitting it
  removes the *global* grant specifically, not every grant of that role.

- **§5.2.2: the acting tenant and the principal tenant are different things**
  (contract 1.34). `LoginResult` gains a `Scope` component — a new
  `PrincipalScope` record carrying `ActingTenantId`, `PrincipalTenantId`,
  `PrincipalTenantSlug`, `OrgId` and (from §5.2.3) `ReachableTenantIds`.

  Grouped into one record rather than five more parameters on `LoginResult`
  because they are read together and grow together; a record that gains a
  parameter per contract revision is one whose shape churns every time.

  `PrincipalTenantId` falls back to `ActingTenantId` when the server omits it.
  Absent means *equal*, not unknown: a server older than 1.34 cannot switch the
  acting tenant either, so the fallback is the only value the field could have
  had. Read `OrgId` from the session instead of resolving a slug through
  `GET /api/v1/organizations`, which is `super-admin`-only and returns only the
  caller's own organization.

- **§5.2.3: tenant-scoped role assignments** (contract 1.35). `TenantScope`
  appears on the three assignment request bodies and on the assignment objects the
  read paths return. Omitted means unrestricted, which is what every assignment
  written before the field existed already meant.

  `PrincipalScope.ReachableTenantIds` pairs with it: a narrowed organization-level
  principal still reports `LoginResult.OrganizationLevel = true`, so an
  application gating a tenant switcher on that flag alone offers tenants the
  server refuses at the header.

### Changed

- `ReadLoginScopeAsync` replaces `OrganizationLevelOfAsync`, reading the §5.2 flag
  and the §5.2.2/§5.2.3 scope in a single pass. `ReadJsonAsync` disposes the
  response content stream, so a second reader over the same response would have
  found nothing — a bug the one-field version could not have.

### Fixed

- Disambiguate OpaqueEnrollment in the contract 1.35 test

- Construct the refusal through NetworkError.FromMessage

- **A registration record for your own password was sealed against the wrong
  tenant.** CONTRACT.md §5.2.2 rule 2: the caller's credentials live in the tenant
  the *account* lives in, not whichever tenant the client is currently pointed at,
  and a record sealed against the acting tenant is refused with "the OPAQUE session
  was issued for a different tenant".

  `OpaqueEnrollmentAsync` had one behaviour for a method documented for three
  callers — user creation, change-password and reset completion — and only the
  first of those wants the acting tenant. It keeps that behaviour; the new
  `OpaqueEnrollmentForSelfAsync` seals against the principal tenant captured at
  login (dropping the `tenant_slug` that would otherwise out-vote the id
  server-side) and is what a self-service password change must call. It throws a
  `NetworkError` before any login has completed, because there is nothing to seal
  against then and falling back to the acting tenant is the bug itself.

  The two collapse to the same request for every ordinary principal, so this only
  bit an organization-level account that had switched tenant.

- **`tenant_scope: []` no longer reaches the wire** (§5.2.3 rule 1, refused with
  `400`). `JsonIgnoreCondition.WhenWritingNull` drops a null but not an empty
  collection — and an empty collection is exactly what building the field from a
  filtered sequence produces for "no tenants named". `scripts/gen_management.py`
  now emits a normalising `init` accessor for `TenantScope` that stores an empty
  list as `null`.

  The allowlist is one field wide on purpose: elsewhere an empty list is
  meaningful — a replacement body clearing a list — and `Contract135Tests` pins
  that `UpdateWebhookRequest { Events = [] }` still serializes `"events":[]`.

### Note on `X-Tenant-ID` vs `X-Axiam-Tenant`

CONTRACT.md §5.2.2 and §5.2.3 name the acting-tenant header `X-Tenant-ID`, but the
AXIAM server reads **`X-Axiam-Tenant`** (`ACTIVE_TENANT_HEADER` in
`crates/axiam-api-rest/src/extractors/auth.rs`), as do its own tests, the admin UI,
and the `openapi.json` vendored alongside that contract. The server never reads
`X-Tenant-ID` at all.

Documentation added here names `X-Axiam-Tenant`, because a tenant switch sent under
the other name is not refused — it is ignored, and the request quietly acts on the
principal's own tenant instead. The discrepancy has been reported upstream; this
SDK's existing `X-Tenant-ID` sends are left as they are, being out of scope for a
contract re-vendor.

## [1.0.0-beta04] - 2026-08-28

### Changed

- Attest the published packages, pin setup-python by digest, re-vendor contract 1.33

- **CONTRACT 1.32 — signing in an organization-level principal (§5.2.1).**
  `CONTRACT.md`, `openapi.json` and `management-registry.json` re-vendored from
  the AXIAM server, where the same bug class had made an organization-level
  administrator unable to sign in at all (ilpanich/axiam#388).

  Naming no tenant now resolves the organization's own reserved scope on
  `/auth/login`, `/auth/opaque/login/start`, `/auth/opaque/register/start` and
  `/auth/webauthn/authenticate/discoverable/start`. That reserved tenant's slug
  is `organization`, so this SDK reaches it through the ordinary constructor:

  ```csharp
  new AxiamClient(baseUrl, "organization", new AxiamClientOptions { OrgSlug = "globex" })
  ```

  Prefer that over omitting the tenant: §5 rule 2 still requires one on the
  `X-Tenant-ID` header of every request after the login.

### Fixed

- Reject a blank orgSlug instead of sending it as ""

- **`TenantContext` now rejects a blank `orgSlug`** (CONTRACT.md §5.1, §5.2.1
  rule 2). `tenantId` was already checked with `IsNullOrWhiteSpace`; `orgSlug`
  accepted `""` and put it on the wire. A **null** `orgSlug` stays accepted —
  that is the organization identifier being optional, not blank.

  An SDK MUST NOT send an empty-string slug. Nothing can carry one, so the
  server resolves nothing — and on `/auth/opaque/login/start` it fails on the
  workspace *before* the tenant's OPAQUE mode is read, so the `404` of §23.4
  rule 10 never arrives, this SDK has no fallback to take, and sign-in fails
  even against a tenant with OPAQUE **disabled**.

## [1.0.0-beta02] - 2026-08-28

### Added

- Contract 1.31 — list search, the truthful resend, organization scope

- **CONTRACT 1.31 — the AXIAM server PR #383 surface.** `CONTRACT.md`,
  `openapi.json` and `management-registry.json` re-vendored, and the six things
  they describe implemented.

  - **`Search` on all twenty paginated management operations** (§27.4 rule 4).
    A third property on `PageRequest`, not a third argument on twenty generated
    `ListAsync` methods, reached through a new `PageRequest.Matching(limit, term)`
    factory beside `Of(limit)`:

    ```csharp
    Page<UserResponse> page = await client.Users.ListAsync(PageRequest.Matching(50, "ada"));
    IReadOnlyList<UserResponse> all = await client.Users.ListAllAsync(PageRequest.Matching(200, "ada"));
    ```

    Putting it on the page request is what makes `Page.NextPage` — and so
    `ListAllAsync` — carry the term across the whole walk. A walk that filtered
    its first request and not the rest returns the matches followed by the
    unfiltered tail, which from the caller's side looks like a server bug.

    The server applies it **before** `Offset`/`Limit`, so `Page.Total` counts
    matches rather than rows. A blank or whitespace-only term is treated as
    unset and sends no `search` parameter. The server's length cap is
    deliberately **not** copied here: a client-side truncation the server would
    not have made is a silently different query.

    The `PageRequest` constructor gained an optional third parameter, so every
    existing call site still compiles.

  - **`AxiamClient.ResendOwnVerificationAsync()`** (§25.1, §25.7) —
    `POST /api/v1/users/me/resend-verification`, for a caller signed in to the
    account it is asking about. It takes no address, and reports what happened:
    returns for enqueued, `AuthzError` for already-verified-or-ineligible,
    `NetworkError` for the daily limit.

    `ResendVerificationAsync` still exists and still returns normally whatever
    happens, because it takes an address from an anonymous caller and a truthful
    answer there is an enumeration oracle. Use the new one whenever there is a
    session — a profile page wired to the old one reports success while doing
    nothing, which is the defect the pair exists to separate. This SDK does not
    fall back from one to the other in either direction (§25.7 rule 2).

  - **`LoginResult.OrganizationLevel`** (§5.2) — whether the account holds
    grants that apply in every tenant of its organization. Check it before
    offering a tenant switch: an ordinary tenant principal changing
    `X-Tenant-ID` gets a `403`. `false` against a server older than contract
    1.31. It is a defaulted positional parameter, so existing construction sites
    still compile.

  - **`Tenant.Kind` and `TenantKind`** (§27.11) — ordinary tenant or the
    organization's own scope. `null` on a row written before that scope existed.
    Read-only: it is not on `CreateTenantRequest` or `UpdateTenantRequest`.

  - **`MtlsTrustAnchorResponse.TrustedAnchors`** (§27.11) — how many CAs the
    live listener now trusts, when it was reloaded. `null` is **not** zero: it
    means there was no listener to ask, which is the case
    `RestartRequired == true` already reports.

  - **`Certificate.BoundServiceAccountId`** (§27.11) — the service account a
    certificate authenticates, resolved for a whole page in one query by
    `Certificates.ListAsync` and `null` on `Certificates.GetAsync`. The SDK does
    not issue a second request to fill it in there.

- **The §27 namespace handles now sit directly on the client** — `client.Roles`,
  `client.ServiceAccounts.RotateSecretAsync(id)` — which is the form §27.3's C# row
  specifies. `client.Management` still reaches the same 24 handles behind one accessor;
  §27.2 rule 4 makes that the *additional* form ("SHOULD **additionally** be reachable
  behind one accessor"), so shipping only it had the two the wrong way round: the optional
  form present and the one the naming map specifies absent.

  Each direct property forwards to `Management`, so rule 4's "where an SDK offers both, the
  two MUST return equivalent handles" holds structurally rather than by two code paths
  agreeing to stay in step. `ManagementClientAccessorsTests` asserts it by comparing the
  method and path each form actually puts on the wire — a forwarding property that built
  its own handle with a default scope would return the right type and address the wrong
  organization, which is the failure the rule exists to prevent.

- **CONTRACT.md §27 Management API** — `client.Management`, 146 operations across 24
  namespaces (users, groups, roles, permissions, resources, scopes, service accounts,
  certificates, CA certificates, PGP keys, webhooks, OAuth2 clients, federation,
  notification rules, e-mail config, settings, SCIM tokens, reactors, WebAuthn policy,
  audit, privacy, organizations, tenants, platform).

  The models and namespace handles are **generated** by `scripts/gen_management.py` from
  the vendored `management-registry.json` and `openapi.json`, and the generated output is
  committed. A new CI job runs the generator with `--check` on every pull request, so the
  committed surface and the vendored contract cannot drift apart. §27.8 requires the
  generated layer to sit on the SDK's existing request path, and it does: all 146
  operations funnel through one `ManagementTransport`, inheriting §3 CSRF, the §4 cookie
  jar, the §5 tenant header, §6 TLS, §16 retry and §19 telemetry by construction rather
  than by 146 opportunities to forget one.

  **No builders.** §27.4 rule 5 ("an unset field is *absent*, not null") is satisfied by
  nullable properties with `= null` defaults plus `JsonIgnoreCondition.WhenWritingNull` on
  the request writer, rather than by a generated builder per sparse body. Replacement
  bodies use `required` properties, so omitting one is a compile error.

  **Secrets on the wire.** `Sensitive<T>` carries a redacting `[JsonConverter]`, and the
  one writer that must send a secret in the clear overrides it by registering an exposing
  converter in `JsonSerializerOptions.Converters` — which `System.Text.Json` resolves
  *ahead of* a type-level attribute. That precedence is the opposite of Jackson's, where a
  class-level annotation beats a module-registered serializer; a test pins it rather than
  trusting the documented order.

- **The §27.6 declarative layer** — `client.Management.Manifest`, with `PlanAsync` (reads
  only), `ApplyAsync` (stops at the first failure, does not roll back), derived ordering,
  and back-reference checking at `Build()` that reports every problem at once.

- **`AxiamClient.ResolvedOrgId` / `ResolvedTenantId`** — the organization and tenant UUIDs
  §27.4 rule 3 interpolates into implicit paths. Public because §27 also has routes where
  `{org_id}` / `{tenant_id}` name the entity being administered rather than the calling
  context (`Tenants`, and the signing CAs under `CaCertificates`); those take the
  identifier as an ordinary argument, and without these a caller had no way to pass the
  same one the implicit routes use.

- **`WireNameAttribute` and `WireEnumConverter<TEnum>`** — an enum's wire spelling, and the
  converter that reads it. `System.Text.Json` grew `JsonStringEnumMemberNameAttribute` in
  .NET 9, but this SDK's floor is `net8.0`; using it would raise the floor for every
  consumer to buy nothing a four-line attribute does not already give. An unknown value
  throws rather than silently becoming the zero member — on this surface those values gate
  access, and guessing would turn a new server state into a wrong one.

- Three runnable examples, each compiled by CI like every other example:
  `examples/ManagementBasics`, `examples/ManagementManifest` and
  `examples/DeviceMtlsProvisioning` — the last a full operator/device split, minting a
  Device certificate from the tenant's signing CA and then authenticating with it over
  §6.1 mutual TLS.

### Changed

- Re-vendor openapi.json and management-registry.json from axiam main (#74)

- Re-vendor the contract artifacts: spec digest + §27.10 posture (#72)

- Put the §27 namespace handles directly on the client, per §27.2/§27.3

- Correct the coverage figure recorded beside the floor

- Implement CONTRACT.md §27 Management API

- Re-vendor CONTRACT.md, openapi.json and the §27 registry

- **`WireEnumConverter<T>` decodes an unrecognised value to the enum's
  `Unknown` member instead of throwing** (§27.11 rule 1), and every generated
  enum gained that member. Throwing failed the **whole** response, so one field
  of one record the caller did not ask about would take down an entire page —
  including the records it did ask for.

  The reasoning behind the old throw is preserved, not discarded: `Unknown` is
  deliberately **not** the zero member, so the trap the throw existed to
  avoid — reading `"suspended"` as whatever happens to be declared first — is
  still impossible. Its wire spelling is the empty string, which no server value
  is, so carrying an unrecognised value back into an update is refused by the
  server rather than written as a spelling it never used. An enum with no
  `Unknown` member still throws, so a hand-written one that never opted in is
  unaffected.

  `ManagementCoreTests.AnEnumRoundTripsItsWireSpelling…` was rewritten rather
  than removed: it now asserts the decode, *and* the two properties that keep
  the original guarantee.

- **`AuthzError` and `NetworkError` are no longer `sealed`.** §27.4 rule 7 classifies three
  statuses *inside* the existing §2 taxonomy rather than beside it: `NotFoundError` (404)
  and `ConflictError` (409) extend `AuthzError`; `ValidationError` (400/422) extends
  `NetworkError`. Each keeps the parent §2 already gave its status, and every existing
  `catch` for the base types keeps catching the new ones.

  `NetworkError`'s private constructor becomes `protected`. The redact-before-wrap
  invariant is untouched: that constructor takes a `string` and an `Exception`, never an
  `HttpResponseMessage`, so a subclass has no more access to a live response than any
  other caller — `FromResponse` remains the only path from a response into the type.

- **`RetryPolicy.ExecuteAsync` takes an optional `retryable` predicate**, defaulting to the
  previous behaviour. §27.4 rule 7 puts `ValidationError` under `NetworkError`, which would
  otherwise make a rejected request body retry-eligible; the bytes are wrong, and sending
  them again earns the same refusal three times as slowly.

- **Coverage floor raised from 94% to 96%.** Measured 2026-08-26: 96.62% overall. The §27
  surface is 98.93% of its own 3380 lines and pulled everything else (94.58%) up with it,
  so the floor moves with it rather than staying where a two-point regression would go
  unnoticed.

### Fixed

- **`scripts/gen_management.py` no longer drops a projected list element.** The
  server answers `GET /api/v1/certificates` with `Certificate` plus one resolved
  graph edge, expressed as an `allOf` of the `$ref` and an anonymous object.
  Read as a whole, that composition has no name, so the registry carried a page
  with no element type and the added field reached no record. The generator now
  takes the base name through the `allOf` and folds the projection's added
  fields onto the base record as optional properties. (The registry-side half of
  this is AXIAM PR #386.)

## [1.0.0-alpha44] - 2026-08-25

### Changed

- Re-vendor openapi.json at alpha43 for tenant signing CAs (axiam#379)

- **Re-vendor `openapi.json` at 1.0.0-alpha43** for AXIAM server PR #379, which
  adds **tenant signing CAs**: an intermediate CA created beneath one of the
  organization's CAs and scoped to a single tenant, so a tenant's user, service
  and device certificates chain through a CA that can be revoked, rotated or
  handed to a different operator without redistributing the anchor the rest of
  the estate trusts. `CONTRACT.md` and `proto/` were untouched by that PR and are
  already current.

  This is a specification re-sync with **no SDK surface change**. CA-certificate
  administration is not part of the SDK contract — `CONTRACT.md` §1 maps no
  method onto any `/api/v1/organizations/{org_id}/...` CA route — and this SDK
  models none of the schemas below, so nothing here gains, loses, or changes a
  symbol. The spec is vendored so what this SDK is written against keeps
  describing the server it talks to.

  What moved in the spec:

  - **`POST /api/v1/organizations/{org_id}/tenants/{tenant_id}/signing-cas`**
    (`generate_intermediate`) — create a tenant signing CA under an organization
    CA, with AXIAM generating the key. Returns `GeneratedCaCertificate`; the
    private key comes back exactly once, and not at all under `vault_pki`, where
    it was born inside Vault and no API exports it.
  - **`GET .../signing-cas`** (`list_intermediates`) — a paginated list of one
    tenant's signing CAs.
  - **`POST .../signing-cas/sign-csr`** (`sign_intermediate_csr`) — the BYOK
    counterpart: sign a PKCS#10 CSR produced elsewhere, so the private key never
    reaches AXIAM at all. The response carries no `private_key_pem` because there
    is none to carry.
  - **`CaCertificate` gains two nullable fields** — `tenant_id`, the tenant a CA
    signs for, and `parent_ca_id`, the CA in the organization that signed it.
    Both are absent for an organization-level CA, which is the trust anchor and
    the only kind that existed before this change.
  - **Four new schemas**: `CreateIntermediateCa`, `CreateIntermediateCaRequest`,
    `SignIntermediateCsr` and `SignIntermediateCsrRequest`.

  The spec version moves from **1.0.0-alpha40** to **1.0.0-alpha43**; the
  intervening alpha41 and alpha42 releases changed nothing in it but that string.

## [1.0.0-alpha43] - 2026-08-24

### Added

- Multi-target net8.0;net10.0 before .NET 8 goes out of support (#67)

- **Both packages now multi-target `net8.0;net10.0`.** `Axiam.Sdk` and
  `Axiam.Sdk.AspNetCore` each ship a `lib/` folder per framework, so a .NET 10
  project binds against an assembly actually built and tested for .NET 10
  rather than rolling forward onto the `net8.0` one.

  **.NET 8 reaches end of support on 10 November 2026.** Targeting it alone was
  a cliff with nothing in the build to mark it: a `lib/net8.0` package installs
  into a `net10.0` project and runs there quite happily, so the gap is
  invisible from both sides right up until the security updates stop.

- **`Axiam.Sdk.SupportedFrameworks`** — `Floor`, `Newest` and `All`. NuGet
  enforces the lower bound at restore time and says nothing about the upper
  end; these name both, so a preflight can report which one the running process
  is actually on.

- **`VersionPolicyTests`** — a conformance test for the support policy. It
  asserts every project in the repository (both packages, both test projects
  and all twelve examples) targets exactly the supported set, that CI installs
  an SDK for each, that `docfx.json` extracts from one of them, and that the
  framework the running test assembly was compiled for is declared. The floor
  is checked against a table of .NET end-of-support dates, so `net8.0` lapsing
  fails the build on 11 November 2026 rather than whenever somebody looks.

- **`examples/VersionCompatibility`** — a runnable preflight reporting the
  compiled-against framework, the executing runtime, and whether the two differ
  by roll-forward.

- **A "Supported .NET versions" section in the README.**

### Changed

- Bump the minor-patch group with 1 update

- **Test projects and all examples multi-target too.** `dotnet test` therefore
  runs the entire suite once per target framework, and each example is a
  compile-checked proof of consumability on both ends of the range rather than
  only the older one.

- **`Microsoft.AspNetCore.Mvc.Testing` is now conditioned per target
  framework** — 8.0.30 for `net8.0`, 10.0.11 for `net10.0`. It is the one
  package here that ships a build per ASP.NET Core major and carries the
  matching shared framework with it; every other dependency is TFM-agnostic and
  needs no condition.

- **All three workflows install both the 8.0.x and 10.0.x SDKs.** Each target
  framework needs its own targeting pack; the .NET 10 SDK drives the build and
  the .NET 8 entry supplies that leg's reference assemblies.

- **`docfx.json` extracts API metadata from `net10.0`** rather than `net8.0`.
  With the projects multi-targeted, docfx must name one; the public surface is
  identical across both.

## [1.0.0-alpha41] - 2026-08-24

### Added

- Honour login/start `mode` when KE2 does not open (§23.4 rule 7)

### Changed

- Re-vendor openapi.json for the vault_pki CA custodian (axiam#368)
- Re-vendor CONTRACT.md 1.29 and openapi.json 1.0.0-alpha40

## [1.0.0-alpha40] - 2026-08-23

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha39.

## [1.0.0-alpha39] - 2026-08-23

### Changed

- Re-vendor CONTRACT.md for the §14.1 anchor repair
- Claim §20, which this SDK has shipped since contract 1.10
- Re-vendor openapi.json at 1.0.0-alpha38

## [1.0.0-alpha38] - 2026-08-22

### Changed

- Fix nullable-struct access in the AccountLifecycle example
- Fix nullable-struct access on LoginResult.SetupToken in tests
- Re-vendor CONTRACT.md at 1.28
- Add WebAuthn, account lifecycle and PAR (CONTRACT §24–§26)

## [1.0.0-alpha37] - 2026-08-21

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha34.

## [1.0.0-alpha34] - 2026-08-21

### Added

- Replace SRP-6a with OPAQUE (RFC 9807), CONTRACT §23

- CONTRACT.md §24 — WebAuthn / passkeys relying-party layer (`Axiam.Sdk.Webauthn`):
  the six wire operations, the two distinct authentication ceremonies, and
  §24.6a's JSON bridge. `WebauthnChallenge.RequestJson` is the string an
  ASP.NET Core relying party hands to a browser (or a MAUI/Uno host), and the
  platform's response JSON goes straight back into the matching `*FinishAsync`
  — spliced into the request body as text so the authenticator's signed bytes
  reach the wire unmodified. `WebauthnFailures.Classify` maps a relayed
  platform error name to the five §24.6b rule 5 outcomes.

  §24.6b's linked-API helper is deliberately absent: a server or CLI runtime
  has no authenticator, and rule 2 forbids emulating one in software.

- CONTRACT.md §25 — account lifecycle and MFA enrolment (`Axiam.Sdk.Account`):
  voluntary and forced TOTP enrolment, email verification, and the
  password-reset triple including the `reset/context` call a tenant with §23
  enabled requires before a new password can be built.

- CONTRACT.md §26 — Pushed Authorization Requests, RFC 9126 (`OidcParAsync`,
  `OidcParParams`, `PushedAuthorizationRequest`). Required for a FAPI 2.0
  client, which cannot authorize any other way (§21.1).

- `examples/WebauthnPasskeys`, `examples/AccountLifecycle` and
  `examples/ParLogin`, each built by CI.

- OPAQUE (RFC 9807) login and enrolment (CONTRACT §23): `LoginOpaqueAsync`,
  `OpaqueEnrollmentAsync` and `OpaqueAvailable` on `AxiamClient`, plus the new
  `Axiam.Sdk.Opaque` namespace.

- `examples/OpaqueLogin`.

### Changed

- Link to the AXIAM platform documentation site

- Re-vendor openapi.json at alpha32 (#59)

- **Re-vendor `openapi.json`** for AXIAM server PR #368, which adds a third CA
  key custodian, `vault_pki`, having HashiCorp Vault's PKI secrets engine
  generate the CA key inside Vault and sign on AXIAM's behalf. The spec version
  is unchanged at **1.0.0-alpha40**; `CONTRACT.md` and `proto/` are untouched by
  that PR and are already current.

  This is a specification re-sync with **no SDK surface change**. CA-certificate
  administration is not part of the SDK contract — `CONTRACT.md` §1 maps no
  method onto `/api/v1/organizations/{org_id}/ca-certificates`, and this SDK
  models none of the five schemas below — so nothing here gains, loses, or
  changes a symbol. It is vendored so the spec this SDK is written against keeps
  describing the server it talks to.

  What moved in the spec:

  - `CaCertificate` gains a nullable `chain_pem`: the issuers above
    `public_cert_pem`, concatenated PEM, nearest issuer first and the root last.
    Absent for a CA that is its own root, which is every CA AXIAM generated
    before this. Present for a `vault_pki` CA, where it is the only copy of the
    root certificate anything outside Vault will ever see.
  - `CaCertificate.public_cert_pem` is now documented as the certificate that
    *signs*, which under `vault_pki` custody is the intermediate rather than the
    root beneath which it was created. The field itself is unchanged.
  - `GeneratedCaCertificate.private_key_pem` is **no longer required**. Under
    `vault_pki` custody the key is born inside Vault and no API exports it, so
    there is nothing to return. The field is omitted rather than sent as `null`,
    which keeps a client that has always read it working unchanged against every
    custodian that does produce a key.
  - `GeneratedCertificate` gains a nullable `chain_pem`, present only when the
    signer returned one — the `vault_pki` case, where the root's certificate
    exists nowhere a client could fetch it from.
  - `CreateCaCertificate` and `CreateCaCertificateRequest` gain the optional
    `issue_from_root`, `intermediate_subject` and `intermediate_validity_days`.
    All three are `vault_pki`-only and ignored by every other custodian.
    `issue_from_root` defaults to off: a root that signs only one intermediate
    can have that intermediate revoked and replaced without redistributing the
    trust anchor, and a root that signs leaves directly cannot.

- **BEHAVIOUR** — CONTRACT.md §23.4 rule 7, contract 1.29. The
  `POST /api/v1/auth/opaque/login/start` response now carries an optional `mode`
  field holding the tenant's `opaque_mode`, and it alone decides what a failed
  `KE2` means. `LoginOpaqueAsync` still sends nothing to `login/finish` when the
  envelope does not open, but under `mode: "optional"` it now **retries over
  `POST /api/v1/auth/login`** with the same credentials and returns that call's
  outcome — its success on success, its error on failure — instead of raising
  immediately. Under `mode: "required"`, under an **absent** `mode` (a server
  older than the field) and under any value this SDK does not recognise, the
  failure stays an `AuthError`, the exchange is over, and nothing is retried.

  This is not belt-and-braces: `optional` is the mid-migration state, every
  account starts with no registration record and acquires one only when its
  password is next set, so treating the failed exchange as final locked out
  every user of a tenant that had just enabled OPAQUE. A caller that already
  wrapped `LoginOpaqueAsync` in its own fallback should remove it — under
  `required` a retry is refused with `403 opaque_required` anyway, and it puts a
  plaintext password on the wire for nothing.

  `mode` is **not** downgrade protection and is not documented as such: a
  hostile server that wanted the plaintext could answer `404` and get a fallback
  whatever it puts there. Only a `NetworkError` path (a `404`, an absent
  library, an unusable key-stretching function) is unchanged — those are not
  credential checks and never trigger the fallback.

- Re-vendored `CONTRACT.md` at contract **1.29** and `openapi.json` at
  **1.0.0-alpha40**.

- Re-vendor `CONTRACT.md`. Repairs §14.1's link to the `device_login` heading,
  which dropped a hyphen the em dash leaves behind and so rendered as a link
  that went nowhere; the same heading's other two links were already correct.
  Link target only — no normative change and no contract-version bump.

- **Conformance statement now names §20.** The UMA 2.0 Protection API and ticket
  grant — all seven §20.1 canonical operations — have been on `AxiamClient` since
  contract 1.10 and are documented in the README body; the headline statement had
  never been widened to say so.

- Re-vendor `openapi.json` at **1.0.0-alpha38**. The server registered the four
  GDPR data-subject endpoints (`POST /api/v1/account/export`,
  `GET /api/v1/account/export/{token}`, `POST /api/v1/account/delete`,
  `GET /api/v1/auth/account/delete/cancel`), taking the document to 181
  operations across 121 paths. Purely additive, and no SDK surface changes with
  it: nothing in this repo is generated from the spec, so the cross-repo
  artifact-drift gate was the only thing reporting `STALE`.

- `LoginResult` gained `MfaSetupRequired` and `SetupToken` for §25.2 rule 1's
  third login outcome. Both default, so every existing construction still
  compiles and reads `false`. Callers that branch only on `MfaRequired` should
  still add the new branch — a tenant that turns on required MFA will start
  returning it, and ignoring it reports a successful login that has no session.

- `OidcConfiguration` gained `PushedAuthorizationRequestEndpoint`, defaulted to
  `null` and parsed from discovery.

- Re-vendored `CONTRACT.md` and `openapi.json` at contract 1.28.

- Re-vendor `openapi.json` at **1.0.0-alpha32**, matching the server. The
  content was already byte-identical in every path and schema; only
  `info.version` differed, which is what the cross-repo artifact-drift gate
  reports as `STALE`.

- **BREAKING** — the OPAQUE protocol is NOT implemented in this SDK. CONTRACT
  §23.1 forbids it, so the client half is a P/Invoke binding to
  `libaxiam_opaque_ffi` — the same implementation the AXIAM server links,
  published as a per-platform asset on the axiam release page rather than on
  NuGet. There is nothing to add to your `.csproj`; put the library where the
  runtime probes for native libraries, or set `AXIAM_OPAQUE_LIBRARY`.

- **BREAKING** — `OpaqueAvailable()` can genuinely return `false`, where
  `SrpAvailable()` was hard-coded `true` on .NET. Code that ignored
  `SrpAvailable()` must not ignore this one. It calls into the library rather
  than merely locating it: a .NET P/Invoke does not resolve until first use, so a
  probe that only found the file would report "present" and then throw at login.

- **BREAKING** — enrolment is now asynchronous and performs network I/O, where
  `SrpEnrollment` was a pure computation: OPAQUE's envelope is sealed under the
  server's oblivious PRF, so there is no offline computation that produces a
  valid record. It also drops the `identity`, `group` and KDF parameters — a
  record binds to a credential identifier the server chooses, and the
  key-stretching parameters are the server's. As a consequence, **renaming a
  user no longer invalidates their credential**.

- Failure taxonomy for the OPAQUE path: a tenant with OPAQUE disabled, an absent
  library, and a key-stretching function this build cannot perform are all
  `NetworkError` (a caller can fall back, or an operator can act); everything
  else is `AuthError` and must NOT be retried over `LoginAsync` (§23.4 rule 7).
  Amended by contract 1.29 — see the `mode` entry at the top of this section.

### Removed

- **BREAKING** — SRP-6a. `LoginSrpAsync`, `SrpEnrollment`, `SrpAvailable`, the
  whole `Axiam.Sdk.Srp` namespace, `srp-test-vectors.json` and
  `examples/SrpLogin` are all gone. AXIAM's server-side SRP endpoints are removed
  in the same release, so keeping the client would leave methods that only ever
  return 404.

### Fixed

- Build the KSF before spending the exchange's state handle

- OPAQUE: a refused key-stretching function no longer strands the exchange's
  native state handle. `Finish()` spent the handle before building the KSF, so
  an unrecognised function or an out-of-band cost left it out of its one-shot
  slot and unreachable by `Dispose()` or the finalizer — a leaked Rust
  allocation once per login attempt against a misconfigured tenant. The KSF is
  now built first, so a refusal leaves the exchange intact: it is released
  normally, and a caller who fixes the parameters can retry.

## [1.0.0-alpha31] - 2026-08-20

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha30.

## [1.0.0-alpha30] - 2026-08-20

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha29.

## [1.0.0-alpha29] - 2026-08-20

### Added

- SRP-6a login client (CONTRACT §23) (#56)

## [1.0.0-alpha28] - 2026-08-19

### Changed

- Re-vendor openapi.json at 1.0.0-alpha27 (#55)
- Bump xunit.runner.visualstudio from 3.1.5 to 4.0.0
- Bump the minor-patch group with 5 updates

## [1.0.0-alpha27] - 2026-08-17

### Added

- ReactorConnections — enforce §8b instead of documenting it
- §22.14 declarative reactor handler binding — ReactorHandlers
- **`ReactorConnections` — CONTRACT.md §8b enforced rather than described.**
  `ReactorServeOptions.Channel` takes an already-open channel, and §8b's
  requirements travelled with it as a doc-comment sentence: "its connection MUST
  have been opened over `amqps://` with a trusted CA". A doc-comment MUST is a
  note to whoever reads the doc comment — a caller who built a
  `ConnectionFactory` from an `amqp://` URI got a working reactor, no warning,
  and signed-but-readable token decisions on the wire.

  `ReactorConnections.CreateConnectionFactory(...)` refuses every scheme but
  `amqps://` (rules 1 and 5, with no loopback exception and no pass-through for
  an unparseable URI), accepts the broker's CA for a privately issued
  certificate (rule 2), accepts a client certificate for mutual TLS and refuses
  one that carries no private key (rule 3), pins `AcceptablePolicyErrors` to
  `None`, and sets `Ssl.ServerName` from the URI — a blank `ServerName` is how
  hostname verification quietly becomes nothing.

  It is deliberately the counterpart of the Kotlin and Java helpers: SDKs should
  not disagree about what a reactor may connect to. `ReactorServeOptions` still
  accepts any channel, since enforcing at construction cannot retroactively
  constrain one somebody else opened.

### Changed

- Re-vendor CONTRACT.md 1.23 (§8b rules 7 and 8)
- Re-vendor openapi.json for the SCIM provisioning-token endpoints
- Re-vendor CONTRACT.md 1.22 from the server repo
- Re-vendor `openapi.json` at 1.0.0-alpha27 — the copy was pinned at alpha26 and
  failing the cross-repo artifact-drift gate
- **BREAKING: `AxiamAmqpConsumer.StartAsync` refuses a non-`amqps://` URI.** It
  previously accepted any scheme `ConnectionFactory` would take, including
  plaintext `amqp://` — the same §8b gap, on the §8 consumer path. A signed
  `AuthzRequest` still names its subject, resource and action in cleartext; HMAC
  proves who wrote the message, it does not keep the message off the wire.

  The quickstart example's default URI moves from
  `amqp://guest:guest@localhost:5672` to `amqps://guest:guest@localhost:5671`.

## [1.0.0-alpha25] - 2026-08-16

### Added

- Adopt CONTRACT §11.2 rule 9 reason accessor (SDK-Q10)
- Ship the §22 reactor runtime (R2.5) (#49)
- Extend §10.1 rule 9 for DPoP and implement §21.7.2 (#46)
- SubjectTokenType is required (contract 1.13)
- §15.7 — external-IdP subject tokens at the exchange (X4)
- §20.3 — emit a UMA challenge from the §11 policy handler (#40)
- §20 — UMA 2.0 Protection API and ticket grant
- Report clamped settings via §19 ConfigClampedEvent (contract 1.9)
- Wire §16 retry (it never was), §17 memo, §18 dispose, §19 telemetry (D5)
- Device grant, token exchange, logout helpers; re-vendor (D6)
- **CONTRACT.md §22 — the reactor runtime (`Axiam.Sdk.Reactor`).** A reactor is an
  external process subscribed to named hook events on the AMQP bus, answering
  allow / deny / mutate inside a timeout the server declared.
  `ReactorServer.ReactorServeAsync(options)` consumes the **server-declared** queue,
  verifies each event under §8 v2 (key version, MAC, freshness, nonce, in that
  order) before the handler sees it, and signs the reply with the same tenant
  subkey.

  The canonicalization difference that costs a day if it is not stated: a reactor
  body is signed with `hmac_signature` **present and set to `null`**, where
  `Amqp/Hmac.cs` *removes* the field for §8's own two message types.
  `Reactor/ReactorProtocol.cs` is the only place that rule lives, and
  `ReactorVectorTests` proves it byte-for-byte against the server-generated §22.13
  vectors — canonical bytes, MAC, the omission of `reason`/`patch` when absent and
  of `require_mfa` when false, the `nonce_binding` pair, the `correlation_replay`
  refusal, the stale/future pair, and the topology strings. Both fixtures ship
  side by side under the same master key, tenant and derived subkey, so one loader
  serves both and the §8-vs-§22 difference is a test rather than a paragraph to
  remember.

  §8's replay gate is **reused, not reimplemented**: the runtime runs the same
  `Amqp.ReplayGuard` the audit/authz consumer runs, because two implementations of
  one security control is one too many. No public surface widened to do it — the
  guard's clock seam was already `internal`.

  Four rules are structural rather than documented. The runtime declares no
  exchange, queue or binding (asserted against `Mock<IChannel>.Invocations`, so it
  is a claim about behaviour rather than about source); a handler that throws
  produces **no reply** rather than a synthesized `allow`, so the operator's
  `failure_policy` still decides; a patch is sent **unfiltered**, because dropping a
  forbidden key would leave the author believing it was set; and a reply is
  abandoned rather than published after `timeout_ms` has elapsed.
  `ReactorDecision` is a closed hierarchy in which `Allow` cannot carry a patch and
  `Mutate` cannot be empty, and the listener delegate returns a plain `Task`, so a
  listener cannot publish a reply at all.

  §22.7 is honoured as the MUST NOT it is: `authz.check`, `authz.check_batch` and
  `token.introspect` are absent from `ReactorEvents.Registry` and from every
  constant this SDK exposes, asserted against the reflected list rather than a
  comment, and no interceptor equivalent is offered for them anywhere.

  Interacts with the existing surfaces as they already work: `DisposeAsync` is
  §18-deterministic (cancel, drain, idempotent, and it leaves the caller's channel
  and connection open), §19 emits one `RequestStartEvent`/`RequestEndEvent` pair per
  dispatch with the event name as the path template, the signing key is wrapped in
  `Sensitive<byte[]>` per §22.12 and asserted absent from every log line, and §16
  retry deliberately does **not** apply to a reply — a correlation is single-use, so
  a resend could only add load to a server that has already moved on.

  Adds `examples/Reactor` (a token enricher plus a login screen, compile-gated in
  CI) and a README chapter. No new package dependency: `RabbitMQ.Client` was
  already referenced for §8.

- **CONTRACT.md §10.1 rule 9 extended for DPoP, and §21.7.2 proof verification
  implemented (contract 1.16/1.17).**

  `JwksVerifier.VerifyTokenBinding()` applies the full ten-row rule against a
  certificate thumbprint, a verified DPoP key thumbprint, or **both**. A `cnf`
  naming both methods is a **conjunction** — satisfying only the more convenient
  one is not compliance — and a `cnf` naming nothing this SDK can check (including
  an *empty* one, which is how proto3 delivers an empty `CnfClaim`) is refused
  rather than read as unbound. `VerifyCertificateBinding()` remains for
  certificate-only transports and now **refuses** a DPoP-bound or both-bound token
  rather than ignoring the half it cannot check.

  New `DpopVerifier` implements all ten §21.7.2 checks and returns the proof key's
  RFC 7638 thumbprint, so a value passed to `PresentedProofs` could only have come
  from a proof that verified. `DpopVerifier.InMemoryJtiStore` covers check 8 for a
  single process; the `IJtiStore` argument is required, not optional, because there
  is no safe default that skips replay tracking.

  Ed25519 goes through BouncyCastle for the same reason `JwksVerifier` does — .NET
  still ships no EdDSA — while `ES256` and `PS256` use the platform's own `ECDsa`
  and `RSA`. Two encoding details that silently break interop if missed: JWS ES256
  signatures are raw `r||s` (IEEE P1363), **not** the DER form `VerifyData` assumes
  by default, and PS256 is RSASSA-**PSS**, not PKCS#1 v1.5.

  Not a breaking change: an unbound token is still accepted with no certificate and
  no proof, asserted directly by the first test in the new group.

- **CONTRACT.md §10.1 rule 9 — sender-constrained (certificate-bound) access tokens**
  (contract 1.15, RFC 8705 §3 / RFC 7800). A token carrying `cnf` is **not** a bearer
  token; accepting one without proving the caller holds the named key converts it back
  into one.
  - `JwksVerifier.VerifyCertificateBinding(JsonElement claims, string? presentedThumbprint)`
    — the rule. Returns `bool` and never throws, so every failure path is a rejection.
  - `JwksVerifier.CertificateThumbprintS256(byte[] der)` — RFC 8705 §3.1 `x5t#S256`:
    base64url, **unpadded**, SHA-256 over the DER certificate. Under ASP.NET Core, feed it
    `HttpContext.Connection.ClientCertificate?.RawData`.

  **Not a breaking change, and it does not make certificates mandatory.** An *unbound*
  token is still accepted with or without a certificate.

  `VerifyAsync` deliberately does **not** apply rule 9: it has no transport to ask for a
  peer certificate. The thumbprint must come from the transport, never from a
  caller-settable header. A `cnf` naming an unimplemented method is **rejected**, never
  read as "unconstrained".

- **CONTRACT.md §21** — the FAPI 2.0 posture as an SDK sees it. Only rule 9 is normative
  for this SDK.
- **§15.7 external-IdP subject tokens (X4).** `TokenExchangeAsync` can now exchange a token
  minted by a trusted external IdP — a partner's Entra, Okta or Keycloak — for an AXIAM token
  scoped to what the resolved AXIAM user may actually do. No new operation: the same method, plus
  `TokenExchangeParams.SubjectTokenType` and the new `AxiamClient.JwtTokenType` constant. The
  previously-private `AccessTokenType` becomes public alongside it, so a caller naming either
  value does not have to retype the URN.

  **The type is the caller's to name, never the SDK's to guess.** §15.7 forbids inspecting the
  subject token to pick it, because which kind of token you hold is something only you know and
  a wrong guess is the difference between a request that is refused and one that is silently
  reinterpreted. A JWT-shaped subject token does **not** change what is sent, which is asserted
  by a test. (This shipped as `string? = null` with an `…:access_token` default; contract 1.13
  made it required — see *Changed* above.)

  The property sits second in the `TokenExchangeParams` record, next to the `SubjectToken` it
  describes and matching the other SDKs.

  Also asserted: an `ActorToken` alongside an external subject token surfaces `invalid_request`
  with no retry and no request rewriting; a refused refresh or ID token type is never retried as
  a different type; the one normative description — `the subject token's issuer is not configured
  for token exchange`, meaning *fix the AXIAM trust config* rather than *fix your token* —
  reaches the caller intact; and nothing re-exchanges an exchanged token, which both server paths
  refuse because exchanges do not compose.

  `CONTRACT.md` and `openapi.json` re-synced from `ilpanich/axiam@main` (contract 1.10 → 1.12
  plus §15.7), which also brings contract 1.11's lifted §12.6 deferral, contract 1.12's
  `/oauth2/*` error rows dispatching on the `error` field at any status, and the
  `TokenExchangeTrust` schemas behind the X4 provider configuration.

- **§20.3 challenge emission from the §11 policy handler.** `AddAxiamUmaChallenge(...)`
  registers a `UmaChallenger` (realm, `as_uri`, PAT); with one registered, a denied
  `[Authorize(Policy=…)]` mints a permission ticket for the action that was refused and
  `AxiamAuthorizationMiddlewareResultHandler` returns it as `WWW-Authenticate: UMA` alongside
  the unchanged 403 body.

  It is **opt-in** because emitting a challenge means minting a credential: a handler that did
  it by default would turn every unauthorized request into a Protection API call, which is a
  denial-of-service amplifier pointed at your own authorization server. An allow mints nothing.
  And a **minting failure is not an escalation** — an expired PAT or an unreachable Protection
  API still yields the plain 403, never a 503 and never an allow. Both are asserted by counting
  Protection API calls. The requested scope is the AXIAM *action*, so the ticket asks for
  exactly the authority just refused and the engine's deny rules keep applying to whatever RPT
  comes back.

  Paired with the new `examples/UmaResourceServer` and `examples/UmaClient` (both built in CI),
  which run the emit and consume halves — including the trust decision §20.3 keeps in the
  caller's hands rather than auto-exchanging against whatever host a 403 named.

- **§20 UMA 2.0 — Protection API and ticket grant (contract 1.10).** New methods on
  `AxiamClient`: `UmaRegisterResourceAsync` / `UmaReadResourceAsync` / `UmaUpdateResourceAsync` /
  `UmaDeleteResourceAsync` / `UmaListResourcesAsync`, `UmaRequestTicketAsync`,
  `UmaExchangeTicketAsync`, plus the `ResourceSet` / `RequestedPermission` / `RptPermission` /
  `RequestingPartyToken` records and `UmaChallenge` with its static `Parse` / `Header` helpers.

  Two behaviours are load-bearing rather than incidental, and both are asserted by counting
  requests. **`UmaExchangeTicketAsync` never retries** — the one documented exception to the
  §16 retry policy, because a ticket is consumed before the request is evaluated, so a retry
  cannot succeed and under concurrency is exactly the second redemption that
  ilpanich/axiam#302's measured residual describes. And **`UmaChallenge.Parse` does not
  exchange the ticket it parsed**: the `as_uri` names an authorization server the caller has
  not chosen to trust.

  The PAT is an explicit first argument on every Protection API call rather than being taken
  from the client's session, because that session is usually a *user* session and a ticket
  binds to a `client_id`.

  `access_denied` on the ticket grant arrives as **403** (UMA 2.0 §3.3.6), unlike RFC 8628's,
  which is a 400. It is mapped to `OAuthProtocolError` by a mapper local to this grant rather
  than by widening `MapOAuth2ErrorAsync`'s 400/401 rows — an ordinary REST 403 still maps to
  `AuthzError`.

  `UmaChallenge.Parse` returns `null` for a non-UMA scheme, and `Sensitive<string>` is a
  struct here, so its nullable ticket is read through `.Value`.

- **§19 `ConfigClampedEvent` (contract 1.9).** The SDK now reports every setting it clamped,
  once per setting, at construction — `MaxRetryAttempts`, `RetryBaseDelay`, `RetryMaxDelay`
  (§16.1) and `DecisionMemoTtl` (§17.1 rule 2). Clamping is right; clamping *silently* is not:
  an operator who set a 60-second memo TTL believes they have one, and their staleness
  reasoning is off by a factor of twelve with nothing anywhere to say so. Nothing is emitted
  for a value already within its limit, or for a value that was lowered — an event that fires
  when nothing happened trains its reader to ignore it.
- **§16 bounded read-only retry policy** (`Core/RetryPolicy.cs`): 3 attempts, 200 ms base, 5 s
  cap, **full jitter** over `[0, backoff]`, `Retry-After` honored as a floor.
- **§18 `Dispose()` semantics** — idempotent via `Interlocked`, clears the memo, and
  use-after-dispose throws `ObjectDisposedException` rather than silently reconnecting. It does
  **not** log out and never reaches the network.
- **§19 telemetry hooks** — `AxiamClientOptions.TelemetryHook`, plus the closed
  `TelemetryEvent` hierarchy (`RequestStartEvent`, `RequestEndEvent`, `RetryEvent`,
  `RefreshEvent`). A throwing hook cannot fail the operation that fired it (except
  `OperationCanceledException`, which propagates), and no event payload can carry a token. One
  request pair per *attempt*.
- **§17 decision memo — opt-in, off by default** — `AxiamClientOptions.DecisionMemoTtl`, clamped
  to 5 s, thread-safe. Allows and denies memoized identically, failures never memoized, cleared
  on any credential change. **Reads-your-own-writes is not guaranteed.**
- `AxiamClientOptions.RetryEnabled` (§16.6), default `true`.
- `NetworkError.RetryAfter`, a parsed `TimeSpan` rather than the raw header text, so the
  fail-closed redaction allowlist is untouched. Both RFC 7231 forms parse.

### Changed

- Re-vendor CONTRACT.md 1.19, openapi.json and proto/ from main (R5.8) (#48)
- Contract 1.15 — §10.1 rule 9, sender-constrained access tokens (#45)
- Add the §20.7 required timeout assertion
- Retire the "measured residual" justification (contract 1.14)
- Re-sync to contract 1.14 (#302 closed)
- Bump the minor-patch group with 1 update
- **Re-sync vendored `CONTRACT.md` / `openapi.json` to contract 1.15.**
- **Re-sync vendored `CONTRACT.md` to contract 1.14** — documentation only, no code change.
  §20.2 rule 6 (a permission ticket MUST NOT be retried) cited a "measured residual
  (ilpanich/axiam#302) … roughly 1 in 640" as its second reason. That residual is closed: the
  server now decides the ticket race with a transaction its storage engine arbitrates plus a
  redemption nonce read back after the commit. **The rule is unchanged, and this SDK's
  behaviour is unchanged** — `uma_exchange_ticket` stays excluded from every automatic retry
  path. What changed is the reasoning: the first reason (a spent ticket makes the retry
  useless) always stood alone, and the second now rests on what an SDK can actually know —
  it is talking to a server whose storage engine it cannot attest, and the guarantee is
  conditional on that engine being persistent.
- **BREAKING (contract 1.13): `TokenExchangeParams.SubjectTokenType` is now required**, losing
  its `= null` default and narrowing from `string?` to `string`.

  It shipped optional, defaulting to `AccessTokenType` — which satisfied §15.7's "never inspect
  the subject token" while leaving the rule it serves unenforced: an optional member with a
  default *is* a default the SDK applies whenever the caller says nothing. §15.1 now makes it
  required, so the positional record refuses the construction outright.

  Because a caller can still push `null` or blank through a nullable-oblivious call site, the
  SDK also refuses those **client-side with no wire call**, naming both constants. A `[Theory]`
  covers `null`, `""` and `"   "` — a blank string is the shape a config-driven caller actually
  produces.

  **Migration** — one argument, naming what you were previously getting by silence:

  ```csharp
  ExchangedToken exchanged = await client.TokenExchangeAsync(new TokenExchangeParams(
      Sensitive<string>.Wrap(userToken),
      AxiamClient.AccessTokenType,        // <- add this
      Scopes: new[] { "orders:read" }));
  ```

  This closes a gap rather than opening one: `subject_token_type` has always been required *on
  the wire*, and the SDK was covering for that with a constant which stopped being the only
  legal value when X4 landed.
- Re-vendored `CONTRACT.md` at **1.8.2**. `openapi.json` unchanged — docs-only contract revs.
- `LoginAsync`, `VerifyMfaAsync`, `RefreshAsync` and `LogoutAsync` clear the decision memo
  (§17.1 rule 9) and reject after dispose (§18.1 rule 4).

### Fixed

- R5.7 remediation — F-13, F-15 (F-16 verified) (#47)
- Route the bool surface through D5 + runnable §16–§19 example (F3) (#38)
- **SDK-Q10 (contract 1.19): the gRPC `AccessDecision` mapper never read `reason` and
  always surfaced the deprecated `deny_reason`.** `proto/axiam/v1/authorization.proto`
  already carried the CONTRACT.md §11.2 rule 9 amendment — `reason` (field 4, explicit
  presence, absent on an allow and present on every refusal) as the canonical name, with
  `deny_reason` (field 2) marked `[deprecated = true]` and removed at AXIAM 2.0 — but
  because this SDK generates its gRPC stubs into a gitignored `obj/` directory at build
  time, nothing forced the client mapper to catch up: `AxiamGrpcAuthzClient.ToDecision`
  kept reading only `DenyReason`, unnoticed by any build. `ToDecision` now reads
  `Reason` when `CheckAccessResponse.HasReason` is true, and falls back to the
  deprecated `DenyReason` **only** when `Reason` is absent **and** the decision is a
  refusal (`!Allowed`) — guarding on `HasReason` rather than truthiness so an
  explicitly-empty `Reason` on a refusal is never misread as absent. `AccessDecision`
  already exposed exactly one reason accessor (`Reason`); no public signature changes.
  **Deliberately not taken:** relaxing gRPC `subject_id` to optional — contract 1.19
  makes an empty wire value mean "the token's subject", but changing the SDK-facing
  parameter's nullability is a breaking signature move every sibling SDK has likewise
  deferred.
- **F-15: `X-Tenant-Id` was silently dropped on `/oauth2/*` requests whose absolute URL
  (taken from the discovery document) targets a host other than the client's configured
  base URL.** `AxiamHttpMessageHandler`'s host-isolation guard (3A) previously withheld
  every header — tenant, bearer, and CSRF alike — from any foreign-host request.
  CONTRACT.md §12.1 note 2 calls `X-Tenant-Id` unconditional on `/oauth2/*` regardless of
  host, so a gateway/CDN-fronted deployment that advertises `token_endpoint` on a
  different host than `BaseUrl` would silently lose the header. `Authorization`/
  `X-CSRF-Token` still stay same-origin only (3A) — neither is meaningful to `/oauth2/*`,
  which authenticates via `client_secret_post`, never bearer. Harmless in practice (the
  server's `/oauth2/*` handlers read tenant context only from the `?tenant_id=` query
  parameter, never the header), but no test asserted the header on a `/oauth2/token`
  request until now.
- **F-13: the §12.4 rule 7 (all-or-nothing discard) test only asserted that an exchange
  throws, not that the same response's sentinel access/refresh token is absent from the
  outcome or the exception.** Strengthened to match the five sibling SDKs.
- **The §16 retry configuration was never wired.** `MaxRetryAttempts`, `RetryBaseDelay` and
  `RetryMaxDelay` were defaulted, documented, and asserted in `CoreValueTypesTests` — and read
  by no production code; their own doc comment said "not yet wired into any call path". The SDK
  therefore performed **no read-only retries at all** while presenting three knobs that looked
  like it did, leaving §11.2 rule 5's requirement silently unmet. They are wired now, and the
  conformance tests assert the policy through the public `CheckAccessAsync` surface by counting
  requests on the wire.
- **§16.1: the caller can no longer raise the policy above the contract.** All three settings
  are now clamped *down* to the contract's values. §16.1 permits lowering the attempt cap or
  disabling retry, never raising either — a caller who could raise them turns one client into
  the thundering herd the policy exists to prevent. Lowering still works; the clamp is
  one-directional.

## [1.0.0-alpha24] - 2026-08-04

### Added

- Add AxiamWebhooks.Verify signature verifier (CONTRACT.md §13, T-145)
- Add `AxiamOptions.ExpectedIssuer` / `AxiamOptions.ExpectedAudience` (and the
  corresponding `AxiamClientOptions` properties, plus optional `JwksVerifier`
  constructor parameters) — the CONTRACT.md §10.1 rule 5/rule 6 checks. Both are
  **conditional and default to unset**: with no expectation configured no check is
  performed, and once configured a mismatching — or absent — claim is rejected. No
  issuer or audience is hardcoded anywhere in this SDK; an app guarding a user-facing
  resource server should generally expect `axiam:user`. `aud` accepts both the
  single-string and array forms RFC 7519 permits.
- Add `JwksVerifier.ClockSkewLeeway` — the named, bounded 60-second clock-skew constant
  applied to the `exp`/`nbf` checks (§10.1 rule 7). It is a `static readonly` constant
  and is deliberately not operator-configurable.
- Add the complete §10.1 required negative-test set
  (`tests/Axiam.Sdk.Tests/Contract101LocalVerificationTests.cs`, 26 cases): expired; no
  `exp`; non-numeric `exp`; numeric-*string* `exp`; null `exp`; future `nbf`; malformed
  `nbf`; different tenant; no `tenant_id`; no configured tenant; `alg: none`; a real
  HS256-signed token bearing an EdDSA key id; and issuer/audience mismatch and
  absent-claim cases. Two of them are additionally asserted end to end through the real
  ASP.NET Core pipeline in `AspNetCoreMiddlewareTests`, proving the guard routes through
  the full set rather than a subset of its own.
- Add webhook signature verifier `Axiam.Sdk.Webhooks.AxiamWebhooks.Verify` (CONTRACT.md §13, T-145)

### Changed

- Add the §10.1 rule-8 guardrail regression tests (#33)
- Device (mTLS) tokens now carry aud=axiam:m2m (#32)
- Service accounts can use login_client_credentials (#31)
- Sync CONTRACT.md §10.1 rule 8 — subject of the decision (#30)
- Bump coverallsapp/github-action from 2.3.7 to 2.3.8
- Bump the minor-patch group with 2 updates
- Re-sync the vendored `CONTRACT.md` with the new normative §10.1.

### Fixed

- Assert tenant_id against the configured tenant, not a header
- Enforce the full CONTRACT §10.1 local-verification set

### Security

- **BREAKING (acceptance tightened).** Align local token verification with the new
  normative CONTRACT.md §10.1 "minimum local-verification set". Two of the seven rules
  were not enforced by `JwksVerifier.VerifyAsync`:
  - **`exp` is now REQUIRED.** The old check read
    `if (claims.TryGetProperty("exp", …) && expEl.TryGetInt64(…) && expired)` — so a
    token carrying **no** `exp` at all failed the first conjunct and was admitted, and a
    token whose `exp` was a JSON *string* failed the second and was also admitted. Both
    are permanent credentials. This is the `SEC-080` defect verbatim, and it appeared
    twice: `AxiamAuthMiddleware` carried a "defense-in-depth" `exp` re-check written to
    the same shape, so it re-derived the same blind spot instead of catching it. That
    duplicate check has been removed — the guard now routes through the single
    authoritative implementation rather than two subsets that each look complete alone.
  - **`nbf` is now honoured.** The claim was never read, so a token was accepted before
    its validity window opened.
  - **The `X-Tenant-ID` request header could OVERRIDE the configured tenant.**
    `AxiamAuthMiddleware` read `X-Tenant-ID` first and only fell back to
    `AxiamOptions.DefaultTenantId`, then verified the token against *that*. Because the
    header is attacker-controlled, presenting a token for tenant B alongside
    `X-Tenant-ID: B` compared the token against itself — a vacuous check that admitted
    any tenant's token to an app configured for a different one, and then injected the
    attacker's tenant into `HttpContext.User`. §10.1 rule 4 requires the assertion be
    made against the **configured** tenant. The header now only *narrows*: when present
    it must agree with the verified claim, and it can never select which tenant is
    expected.

  Tokens minted by the AXIAM server are unaffected — they always carry `exp` and never a
  future `nbf`. A guard fed tokens from **another signer sharing the organization-wide
  JWKS** — or an application relying on `X-Tenant-ID` to serve multiple tenants from one
  configured client — may start rejecting what it previously accepted. That is the intent.

### Notes

- This SDK uses **no JWT library** — there is no `System.IdentityModel.Tokens.Jwt`,
  `JwtSecurityTokenHandler`, or `TokenValidationParameters` in its dependency graph
  (.NET ships no Ed25519 primitive, so JOSE processing is hand-rolled over
  BouncyCastle). No library default was relied on, and none was changed; every §10.1
  rule is enforced explicitly in `JwksVerifier`.

## [1.0.0-alpha23] - 2026-08-02

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha21.

## [1.0.0-alpha21] - 2026-07-30

### Added

- Add OIDC/SSO relying-party helpers (CONTRACT.md §12)

### Changed

- Re-sync vendored CONTRACT.md to contract 1.6
- Re-sync vendored CONTRACT.md to contract 1.5
- Bump the minor-patch group with 1 update
- Bump actions/checkout from 7.0.0 to 7.0.1

## [1.0.0-alpha18] - 2026-07-24

### Changed

- Bump Microsoft.AspNetCore.Mvc.Testing and 4 others (#17)
- Bump actions/setup-dotnet from 5.4.0 to 6.0.0 (#16)
- Bump coverlet.collector from 6.0.4 to 10.0.1 (#18)
- Bump xunit.runner.visualstudio from 2.8.2 to 3.1.5 (#19)
- Ratchet coverage floor 92% -> 94% (#21)

## [1.0.0-alpha16] - 2026-07-22

### Changed

- Implement gRPC GetUserInfoAsync (CONTRACT §1.1, contract 1.3)
- Sync userinfo.proto + CONTRACT.md (contract 1.3)

## [1.0.0-alpha15] - 2026-07-21

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha12.

## [1.0.0-alpha12] - 2026-07-19

### Fixed

- Supply organization context for login/refresh (CONTRACT §5.1) (#15)

## [1.0.0-alpha11] - 2026-07-18

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha10.

## [1.0.0-alpha10] - 2026-07-18

### Added

- gRPC `GetUserInfoAsync` (CONTRACT.md §1.1, contract 1.3). New
  `Grpc.AxiamGrpcAuthzClient.GetUserInfoAsync(CancellationToken)` calls the new
  `axiam.v1.UserInfoService/GetUserInfo` RPC on the SDK's existing gRPC channel — the
  low-latency counterpart of the server's REST `GET /oauth2/userinfo`. The request is
  empty; identity is derived server-side from the bearer token. It reuses the exact same
  `authorization`/`x-tenant-id` metadata (§5) and single-flight `UNAUTHENTICATED`
  refresh-and-retry guard (§9) as `CheckAccessAsync`, raises `AuthError` client-side
  without a wire call when there is no active session (§1.1.3), and returns a typed
  `Grpc.UserInfo { Sub, TenantId, OrgId, Email?, PreferredUsername? }` — `Email` populated
  only with the `email` scope and `PreferredUsername` only with the `profile` scope
  (absent optionals surface as `null`). Vendored `proto/axiam/v1/userinfo.proto` +
  re-synced `CONTRACT.md` (contract 1.3).
- Client-certificate / mutual-TLS (mTLS) support (CONTRACT.md §6.1). New
  `AxiamClientOptions.ClientCertificatePem` / `ClientKeyPem` (PEM certificate chain +
  PEM PKCS#8/PKCS#1 private key) configure an optional X.509 client identity that is
  applied to **both** the REST and gRPC transports of the same `AxiamClient`. The
  matching `Axiam.Sdk.AspNetCore.AxiamOptions.ClientCertificatePem` / `ClientKeyPem`
  flow through to the shared client. mTLS is opt-in; supplying exactly one of the
  cert/key pair throws `ArgumentException` at construction. Strict server verification
  is unchanged — the client-cert path is separate from §6's server-trust handling and
  adds no TLS-bypass surface. The private key is treated as secret material (§7).
- `Axiam.Sdk.AspNetCore`: `AxiamAccessAttribute` (`[AxiamAccess(action, resource)]`) —
  the CONTRACT.md §11 declarative authorization helper. Sugar over the existing
  `[Authorize(Policy = "resource:action")]` mechanism, with `Scope` and
  `ResourceRouteParam` properties. The legacy `"resource:action"` policy-string form
  remains fully supported side by side.
- `AxiamPolicyHandler`/`AxiamAuthorizationMiddlewareResultHandler`: a missing or
  non-UUID resource route value now returns `400 invalid_request` instead of silently
  falling back to `Guid.Empty`; a transport failure while calling the authz endpoint
  now returns `503 authz_unavailable` (fail-closed) instead of surfacing an unhandled
  exception. A server-issued `403`/`409` on the check call maps to `403
  authorization_denied`, and a server `401` (the app's own service session failing to
  authenticate) fails closed to `503 authz_unavailable` — neither escapes as an
  unhandled `500`.
- SDK now conforms to CONTRACT.md §1–§11 (previously §1–§10).
- OIDC / SSO relying-party helpers (CONTRACT.md §12, contract 1.4) — "Login with
  AXIAM" (authorization-code + PKCE), service-account `client_credentials` login,
  token introspection/revocation, and upstream-IdP federation SSO. The nine
  canonical operations ship directly on `AxiamClient` (no separate client type):
  `OidcDiscoverAsync`, `OidcBegin` (no `Async` suffix — pure local computation,
  no network I/O), `OidcExchangeAsync`, `OidcRefreshAsync`,
  `LoginClientCredentialsAsync`, `IntrospectAsync`, `RevokeAsync`,
  `SsoStartAsync`, `SsoCompleteAsync`. New `Auth/Oidc/` types:
  `OidcConfiguration`, `AuthorizationRequest`, `OidcTokenSet`, `IdTokenClaims`,
  `IntrospectionResult`, `SsoStartResult`/`SsoCompleteResult`, and the optional
  `IOidcStateStore`/`MemoryOidcStateStore` (10-minute TTL, single-use
  `ConsumeAsync`). `Axiam.Sdk.AspNetCore` adds `MapAxiamOidcLogin` — minimal-API
  login-redirect + callback endpoints wired into the existing DI pipeline (a
  `MemoryOidcStateStore` is registered by `AddAxiam`/`AddAxiamAspNetCore` unless
  the app registers its own `IOidcStateStore` first). ID-token validation
  (§12.4) reuses the existing JWKS verifier (`JwksVerifier`, extended not
  forked) and enforces `alg=EdDSA`, signature, `iss`, `aud`/`azp`,
  `exp`/`iat`/`nbf` (±60s skew), and `nonce`, raising `AuthError` with a stable
  `Reason` (`invalid_alg`, `unknown_kid`, `invalid_signature`,
  `invalid_issuer`, `invalid_audience`, `token_expired`, `nonce_mismatch`) and
  discarding the whole token set on any failure. New `OAuthProtocolError` — a
  sub-type of `AuthError` (existing `catch (AuthError)` code keeps working
  unchanged) — surfaces an RFC 6749 `OAuth2ErrorResponse` with `Error`/
  `ErrorDescription`. `Sensitive<T>` gained a public `Expose()` accessor and a
  public `Wrap()` factory: CONTRACT.md §7 said "the raw token string MUST NOT
  be exposed via any public getter API," written when every token lived only
  in the httpOnly cookie jar; §12 delivers `access_token`/`refresh_token`/
  `id_token` directly in the `/oauth2/token` response body, so the caller MUST
  be able to read them back out — `ToString()`/JSON serialization still always
  redact. `LoginClientCredentialsParams.AdoptAsCredential` (the §12.1 "adopt as
  the client's own bearer credential" MAY) is intentionally NOT implemented in
  this port — it throws `NotSupportedException` if set. `AxiamHttpMessageHandler`
  additionally exempts `/oauth2/token`, `/oauth2/introspect`, and
  `/oauth2/revoke` from the reactive §9 refresh-and-retry (a client-credential
  `401` is not a session expiry). No new runtime dependency — PKCE/CSPRNG use
  only `System.Security.Cryptography`. New `examples/AspNetCoreSample`
  `MapAxiamOidcLogin` wiring and `examples/Quickstart`
  `LoginClientCredentialsAsync`/`IntrospectAsync`/`RevokeAsync` walkthrough.
- SDK now conforms to CONTRACT.md §1–§12 (previously §1–§11).

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha9.

## [1.0.0-alpha] - 2026-07-15

First alpha release of the official .NET client SDK for AXIAM. This is an early,
pre-production preview published to NuGet for evaluation and feedback — the
public API may still change before the beta and stable releases.

### Added

- `Axiam.Sdk` — REST client covering the AXIAM API surface (authentication,
  authorization checks, tenant/user/role/resource management) plus a gRPC
  client for low-latency authorization checks.
- `Axiam.Sdk.AspNetCore` — ASP.NET Core integration for guarding application
  endpoints.
- Strict TLS by default with no certificate-verification bypass surface.
- Deterministic NuGet packages (`.nupkg` + `.snupkg` symbols).
- Quickstart and ASP.NET Core example applications.

[1.0.0-alpha]: https://github.com/ilpanich/axiam-csharp-sdk/releases/tag/v1.0.0-alpha
