# Axiam.Sdk (C#) — Examples

Fourteen runnable example projects demonstrating the AXIAM C# SDK's public surface
(`Axiam.Sdk` + `Axiam.Sdk.AspNetCore`). Both build under `<Nullable>enable</Nullable>`
and reference the SDK's projects directly (not the published NuGet packages), so
they always exercise the current source tree.

Every example targets both supported frameworks (`net10.0;net11.0`, see the
[support policy](../README.md#supported-net-versions)), so `dotnet run` needs to
be told which one to run: append `-f net10.0` or `-f net11.0` to the
`dotnet run --project …` commands below. `dotnet build` builds both.

## AspNetCoreSample/

A runnable ASP.NET Core 8+ web app demonstrating `Axiam.Sdk.AspNetCore`'s
middleware + `ClaimsPrincipal` injection (D-06, CONTRACT.md §10), the legacy
policy-based authorization surface (D-08), and the declarative
`[AxiamAccess(...)]` attribute (CONTRACT.md §11) — the SC#3 success-criterion
proof point.

**Build:**

```bash
dotnet build examples/AspNetCoreSample -c Release
```

**Run against a live AXIAM server (manual-only — see 21-VALIDATION.md):**

```bash
export Axiam__BaseUrl=https://your-axiam-instance
export Axiam__TenantId=<tenant-uuid>          # the UUID, not the slug
export Axiam__Audience=axiam:user            # required by the middleware; this is the default here
export AXIAM_SA_CERT=sa-cert.pem             # a service account holding authz:check_as ...
export AXIAM_SA_KEY=sa-key.pem               # ... and its certificate key (see DeviceMtlsProvisioning)
dotnet run --project examples/AspNetCoreSample
```

The sample does not start listening if the service account cannot sign in.

What to observe:

| Request | Expected result |
|---|---|
| `GET /api/me` (no `Authorization` header, no `axiam_access` cookie) | `401` — no credential presented, the framework's own `[Authorize]` rejects it |
| `GET /api/me` with `Authorization: Bearer <invalid-or-expired-token>` | `401` — `AxiamAuthMiddleware` fails closed on signature/tenant/expiry mismatch |
| `GET /api/me` with `Authorization: Bearer <valid-token>` | `200` with the injected `ClaimsPrincipal`'s `user_id`/`tenant_id`/`roles` echoed back |
| `GET /api/documents/{id}` with a valid token whose caller is DENIED `documents:read` | `403` (`AuthzError`) — routed through a fresh `CheckAccessAsync` call, D-08 |
| `GET /api/documents/{id}` with a valid token whose caller is ALLOWED `documents:read` | `200` |
| `GET /api/reports/{id}` — declarative `[AxiamAccess("read", "documents")]` (CONTRACT.md §11) — same allow/deny/401 outcomes as `/api/documents/{id}` above | `200` / `403` / `401` |
| `GET /api/reports/{id}` with a non-UUID `id` route value | `400` (`invalid_request`) — never a silent allow, never a `Guid.Empty` fallback |
| `GET /api/reports/{id}` while the AXIAM authz endpoint is unreachable | `503` (`authz_unavailable`) — fail-closed, never allow on transport failure |

## Quickstart/

A console app demonstrating all four SDK capabilities via ONLY the public
`Axiam.Sdk` entry points — no internal or generated-code references:

1. Two-phase login (`LoginAsync` → `VerifyMfaAsync` when an MFA challenge is returned)
2. REST authorization (`client.Authz.CanAsync`)
3. gRPC authorization (`AxiamGrpcAuthzClient.CheckAccessAsync`)
4. AMQP event consumption (`AxiamAmqpConsumer.StartAsync`, verify-before-handler)

**Build:**

```bash
dotnet build examples/Quickstart -c Release
```

**Run against a live AXIAM server + broker (manual-only):**

```bash
export AXIAM_BASE_URL=https://your-axiam-instance
export AXIAM_TENANT_ID=your-tenant-slug
export AXIAM_ORG_SLUG=your-org-slug        # org context for login/refresh (CONTRACT.md §5.1)
export AXIAM_EMAIL=you@example.com
export AXIAM_PASSWORD='your-password'
export AXIAM_TOTP_CODE=123456          # only needed if MFA is enabled
export AXIAM_AMQP_URI=amqps://guest:guest@localhost:5671   # §8b: amqps:// only
export AXIAM_AMQP_SIGNING_KEY_HEX=<hex-encoded per-tenant AMQP signing secret>
dotnet run --project examples/Quickstart
```

Each phase is wrapped in a try/catch so the example still builds and documents
the API shape even when run without a reachable server — the login/authz phases
print a "skipped" message rather than crashing when no server is reachable, and
the AMQP phase does the same when no broker is reachable.

## OpaqueLogin/

A console app demonstrating the OPAQUE (RFC 9807) login path (CONTRACT.md §23) via
the public `Axiam.Sdk` surface:

1. `OpaqueAvailable()` — asked **first**, and genuinely able to answer `false`: the
   protocol comes from `libaxiam_opaque_ffi`, a per-platform release asset rather
   than a NuGet package
2. `LoginOpaqueAsync` — the password never crosses the wire, and the result is the
   SAME `LoginResult` as `LoginAsync`, MFA branch included
3. The fallback: a tenant with `opaque_mode: disabled` answers `404`, which surfaces
   as `NetworkError` and **not** as a credential failure. Any *other* `NetworkError`
   propagates — a key-stretching function this build cannot perform is a
   configuration problem, and falling back would hide it while sending the plaintext
   anyway
4. `AuthError` — the envelope did not open. That is the whole of the credential
   check, and it must **not** be retried over `LoginAsync`
5. `opaque_mode: required` — a `403` from `/auth/login`, which is an `AuthzError`,
   because the credentials were never examined
6. `OpaqueEnrollmentAsync` — the record the server cannot build for itself. Note it
   takes no identity, group or KDF: a record binds to a credential identifier the
   server chooses, and the key-stretching parameters come from `register/start`

**Build:**

```bash
dotnet build examples/OpaqueLogin -c Release
```

**Run against a live AXIAM server with OPAQUE enabled (manual-only):**

```bash
export AXIAM_BASE_URL=https://your-axiam-instance
export AXIAM_TENANT_ID=your-tenant-slug
export AXIAM_ORG_SLUG=your-org-slug
export AXIAM_USERNAME=alice
export AXIAM_PASSWORD='your-password'
export AXIAM_TOTP_CODE=123456              # only needed if MFA is enabled
export AXIAM_NEW_PASSWORD='next-password'  # optional: exercises OpaqueEnrollmentAsync
# the shared library, unless it is already where the runtime probes:
export AXIAM_OPAQUE_LIBRARY=/opt/axiam/libaxiam_opaque_ffi.so
dotnet run --project examples/OpaqueLogin
```

## CI

Both examples are built by `.github/workflows/sdk-ci-csharp.yml` on every
pull request, ensuring they stay compilable against the current
SDK source tree. Neither example is executed in CI — running them end-to-end
requires a live AXIAM server (and, for the Quickstart AMQP phase, a live
RabbitMQ broker), which is manual-only per `21-VALIDATION.md`.

## TelemetryHook/

A console app demonstrating the D5 surface — CONTRACT.md §16 (bounded read-only
retry), §17 (decision memo), §18 (`Dispose`) and §19 (telemetry hooks) — with a
sink that aggregates in-process, so it runs with no metrics dependency.

**Build:**

```bash
dotnet build examples/TelemetryHook -c Release
```

**Run** (works without a reachable server — that is the point):

```bash
export AXIAM_BASE_URL=https://your-axiam-instance
export AXIAM_TENANT_ID=your-tenant-slug
dotnet run --project examples/TelemetryHook
```

Pointed at nothing, it prints:

```
WARN: MaxRetryAttempts=25 was clamped to 3 (§16.1)
WARN: DecisionMemoTtl=00:01:00 was clamped to 00:00:05 (§17.1 rule 2)
check failed: checkAccess failed: HttpRequestException — Connection refused
--- telemetry ---
  CheckAccess/Failure: count=3 mean=35ms
  retries CheckAccess: 2
  refreshes: 0
```

Both settings are deliberately configured out of range so the §19.2 rule 6
`ConfigClampedEvent` is something you *see* rather than something the comments
promise. This SDK is where that matters most: `MaxRetryAttempts` was publicly
settable **upward** before D5, which is exactly what §16.1 forbids — a caller
who can raise the cap turns one client into the herd a backoff exists to
prevent. The clamp closed it; the event is what stops the clamp being silent.

The three failed attempts with two retries between them are the §16 budget, and
counting them is only possible because §19.2 rule 5 emits one request pair per
**attempt** rather than per logical call.

The trailing comment in `Program.cs` maps each event onto its
OpenTelemetry / prometheus-net equivalent.

## UmaResourceServer/ and UmaClient/

The two halves of UMA 2.0 (CONTRACT.md §20): a resource server that answers a
denial with `WWW-Authenticate: UMA` carrying a fresh permission ticket, and a
client that consumes that header.

**Build:**

```bash
dotnet build examples/UmaResourceServer -c Release
dotnet build examples/UmaClient -c Release
```

**Run (the server first — it prints the resource id the client needs):**

```bash
export Axiam__BaseUrl=https://your-axiam-instance
export Axiam__OidcClientId=invoices-resource-server
export Axiam__OidcClientSecret=…
export Axiam__TenantId=<tenant-uuid>
export AXIAM_SA_CERT=sa-cert.pem AXIAM_SA_KEY=sa-key.pem   # service account with authz:check_as
dotnet run --project examples/UmaResourceServer

AXIAM_TENANT_ID=<tenant-uuid> AXIAM_INVOICE_ID=<the id it printed> dotnet run --project examples/UmaClient
```

The server listens on `http://127.0.0.1:5081`, accepts the RPT its challenge leads to
(`AcceptPermissionTokens`, off by default) and shows on `/me` how a handler behind a bare
`[Authorize]` looks at what such a token lists.

The server shows the three setup steps in order: mint a PAT (a
client-credentials token carrying `uma_protection` — §20.2 rule 1 requires a
*client* token, since a ticket binds to the `client_id` that minted it), register
the resource (the returned id **is** the AXIAM resource id), and register a
`UmaChallenger` so a denied `[Authorize(Policy=…)]` carries a ticket.

The client shows the four request steps — refusal, parse, **trust decision**,
exchange — and makes the third one explicitly: it compares the nominated `as_uri`
against the issuer it already trusts and refuses to redeem when they differ.
`UmaChallenge.Parse` deliberately does not exchange, because the `as_uri` was
chosen by the server that just refused you.

Neither example echoes the ticket, the challenge, or any client-derived value: a
ticket is a live credential for its 60 seconds, and printing remote-chosen
strings into a terminal or log is its own hazard.

## Reactor/

A runnable §22 **reactor** — an AMQP extension actor. It subscribes to the hook events its
registration named, enriches `token.pre_issue` with `ext.` claims, and screens `login.post_auth`
(deny an embargoed region, demand step-up MFA for an admin sign-in). `ReactorServeAsync` verifies
every event under §8 v2 before the handler sees it and signs the reply with the same tenant subkey.

**Build:**

```bash
dotnet build examples/Reactor -c Release
```

**Run against a live broker (manual-only):**

The queue this consumes is declared by the **server**, from a `POST /api/v1/reactors`
registration — the reactor never declares or binds anything (§22.1), so register it first.

```bash
export AXIAM_AMQP_URI=amqps://broker.internal:5671   # §8b: amqps only, no plaintext fallback
export AXIAM_TENANT_ID=<tenant-uuid>
export AXIAM_REACTOR_ID=<reactor-uuid>               # this reactor's own registration id
export AXIAM_AMQP_SUBKEY_HEX=<derived-subkey-hex>    # a credential (§22.12) — never commit it
dotnet run --project examples/Reactor
```

What to observe: the handler is only ever reached by an event whose MAC verified, whose
`issued_at` was fresh in both directions, and whose nonce had not been seen. Kill the process
with Ctrl+C to watch the §18 drain.

## WebauthnPasskeys/

CONTRACT.md §24 — the WebAuthn relying-party layer, both ceremonies, the §24.6a JSON
bridge that carries the challenge out to a browser (or a MAUI/Uno host) and the response
back, and the §24.6b rule 5 failure classification. No §24.6b linked-API helper: .NET has
no authenticator, and rule 2 forbids emulating one.

**Build:**

```bash
dotnet build examples/WebauthnPasskeys -c Release
```

## AccountLifecycle/

CONTRACT.md §25 — the third `LoginAsync` outcome (`MfaSetupRequired`), voluntary and forced
TOTP enrolment, email verification, and the password-reset triple including the
`reset/context` call a tenant with §23 enabled requires.

**Build:**

```bash
dotnet build examples/AccountLifecycle -c Release
```

## ParLogin/

CONTRACT.md §26 — Pushed Authorization Requests (RFC 9126): the 201 answer, the two-parameter
redirect URL, and the exchange that follows. Required for a FAPI 2.0 client, which cannot
authorize any other way (§21.1).

**Build:**

```bash
dotnet build examples/ParLogin -c Release
```
