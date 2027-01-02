using System.Text.Json;
using Axiam.Sdk.Auth;
using Axiam.Sdk.Core;
using Axiam.V1;
using Grpc.Core;
using Grpc.Core.Interceptors;
using Grpc.Net.Client;

namespace Axiam.Sdk.Grpc;

/// <summary>
/// gRPC authorization transport (CONTRACT.md &#167;1/&#167;2/&#167;5/&#167;9, D-10).
/// Wraps ONE long-lived <see cref="GrpcChannel"/> (via <see cref="AxiamGrpcChannel"/> —
/// strict TLS, &#167;6) intercepted by an <see cref="AuthInterceptor"/> that shares
/// the EXACT SAME <see cref="RefreshGuard"/>/session <see cref="AxiamClient"/>'s REST
/// transport uses — never a second guard instance.
/// </summary>
/// <remarks>
/// <para>
/// The wire <c>tenant_id</c>/<c>subject_id</c> fields are resolved from the CURRENT
/// access token's claims — preferring a signature-VERIFIED resolution via
/// <see cref="JwksVerifier"/> (D-02) when available, falling back to an unverified
/// decode purely as an operational hint (mirrors <c>AxiamClient.DoHttpRefreshAsync</c>'s
/// own established pattern) when no verifier is supplied or local verification fails —
/// NEVER from the raw configured tenant identifier string. The real server
/// (<c>crates/axiam-api-grpc/src/services/authorization.rs</c>) independently
/// cross-validates both wire fields against its own verified JWT claims and rejects
/// <c>PERMISSION_DENIED</c> on any mismatch, so a wrong hint here can only ever produce a
/// denial — never an over-grant.
/// </para>
/// </remarks>
public sealed class AxiamGrpcAuthzClient : IDisposable
{
    private static readonly TimeSpan CheckAccessDeadline = TimeSpan.FromSeconds(3);
    private static readonly TimeSpan BatchCheckDeadline = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan UserInfoDeadline = TimeSpan.FromSeconds(3);

    private readonly GrpcChannel? _ownedChannel;
    private readonly AuthorizationService.AuthorizationServiceClient _stub;
    private readonly UserInfoService.UserInfoServiceClient _userInfoStub;
    private readonly JwksVerifier? _jwksVerifier;
    private readonly Func<string?> _tokenAccessor;
    private readonly Func<CancellationToken, Task> _renewToken = static _ => Task.CompletedTask;
    private readonly string _tenantId;
    private readonly RefreshGuard? _refreshGuard;

    /// <summary>
    /// Constructs the gRPC authz transport from <paramref name="client"/>'s exposed
    /// internal seam (<c>RefreshGuard</c>, <c>JwksVerifier</c>, <c>CurrentAccessToken</c>,
    /// <c>BaseUrl</c>, <c>CustomCaPem</c>, <c>ClientCertificatePem</c>/<c>ClientKeyPem</c>)
    /// — this constructor never modifies
    /// <see cref="AxiamClient"/> itself.
    /// </summary>
    /// <param name="client">The already-constructed REST <see cref="AxiamClient"/> whose
    /// session (RefreshGuard/tenant/token) this gRPC transport shares.</param>
    /// <param name="grpcTarget">
    /// The gRPC endpoint. Defaults to <paramref name="client"/>'s own REST
    /// <c>BaseUrl</c> when omitted — pass an explicit value when AXIAM's
    /// <c>AuthorizationService</c> is exposed on a distinct host/port from the REST API.
    /// </param>
    public AxiamGrpcAuthzClient(AxiamClient client, Uri? grpcTarget = null)
    {
        ArgumentNullException.ThrowIfNull(client);

        _tokenAccessor = () => client.CurrentAccessToken;
        _renewToken = client.RenewExpiredAccessTokenAsync;
        _tenantId = client.TenantId;
        _jwksVerifier = client.JwksVerifier;
        _refreshGuard = client.RefreshGuard;

        // A Func<bool>, not a bool snapshot: N4.4 can release `client`'s device credential
        // (a later LoginAsync() succeeding) well after this gRPC client is built, and this
        // interceptor is long-lived — it must read the CURRENT state on every
        // UNAUTHENTICATED, not whatever was true the moment it was constructed.
        var interceptor = new AuthInterceptor(_tokenAccessor, _tenantId, client.RefreshGuard, refreshExempt: () => client.HasStaticBearerToken);
        // §6.1: forward the same mTLS client identity the REST transport uses so both
        // transports of this one AxiamClient present the same client certificate.
        _ownedChannel = AxiamGrpcChannel.Create(grpcTarget ?? client.BaseUrl, client.CustomCaPem, client.ClientCertificatePem, client.ClientKeyPem);
        // Both service stubs share the ONE intercepted invoker over the ONE long-lived
        // channel (D-10) — so GetUserInfo reuses the exact same auth + x-tenant-id metadata
        // and single-flight refresh machinery as CheckAccess/BatchCheckAccess (§1.1).
        CallInvoker interceptedInvoker = _ownedChannel.Intercept(interceptor);
        _stub = new AuthorizationService.AuthorizationServiceClient(interceptedInvoker);
        _userInfoStub = new UserInfoService.UserInfoServiceClient(interceptedInvoker);
    }

    /// <summary>
    /// Test-only seam: builds over an already-intercepted <see cref="CallInvoker"/> (e.g.
    /// an in-process/loopback test channel with its own <see cref="AuthInterceptor"/>
    /// already attached by the caller), bypassing the public constructor's strict-TLS
    /// <see cref="GrpcChannel"/> construction. Mirrors the Java sibling's package-private
    /// <c>GrpcAuthzClient(ManagedChannel, ...)</c> test constructor. Internal — only
    /// <c>GrpcAuthzClientTests</c> (same assembly) uses this.
    /// </summary>
    internal AxiamGrpcAuthzClient(CallInvoker invoker, JwksVerifier? jwksVerifier, Func<string?> tokenAccessor, string tenantId, RefreshGuard? refreshGuard = null)
    {
        ArgumentNullException.ThrowIfNull(invoker);
        ArgumentException.ThrowIfNullOrWhiteSpace(tenantId);

        _ownedChannel = null; // the caller owns the channel/server this invoker is bound to
        _stub = new AuthorizationService.AuthorizationServiceClient(invoker);
        _userInfoStub = new UserInfoService.UserInfoServiceClient(invoker);
        _jwksVerifier = jwksVerifier;
        _tokenAccessor = tokenAccessor ?? throw new ArgumentNullException(nameof(tokenAccessor));
        _tenantId = tenantId;
        _refreshGuard = refreshGuard;
    }

    /// <summary>A single authorization check request item for <see cref="BatchCheckAsync"/>.</summary>
    /// <param name="Action">The action to check (e.g. <c>"users:get"</c>).</param>
    /// <param name="ResourceId">The resource identifier the action targets.</param>
    /// <param name="Scope">Optional scope for sub-resource granularity.</param>
    /// <param name="SubjectId">
    /// Optional "check-as" subject override. Requires the caller to hold
    /// <c>authz:check_as</c> server-side; omit to check on behalf of the authenticated
    /// caller (resolved from the access token's own <c>sub</c> claim).
    /// </param>
    public sealed record AccessCheck(string Action, string ResourceId, string? Scope = null, string? SubjectId = null);

    /// <summary>
    /// <c>CheckAccess</c> (CONTRACT.md &#167;1). On <c>UNAUTHENTICATED</c>, the shared
    /// <c>AuthInterceptor</c> already drove exactly one shared-guard refresh and retried
    /// once (&#167;9.3) before this method ever observes a terminal failure. A terminal
    /// gRPC status maps through <see cref="ErrorMapper.FromGrpcStatus"/> — the same
    /// taxonomy the REST transport uses.
    /// </summary>
    public async Task<bool> CheckAccessAsync(
        string action, string resourceId, string? scope = null, string? subjectId = null, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(action);
        ArgumentException.ThrowIfNullOrWhiteSpace(resourceId);

        CheckAccessResponse response = await SendCheckAsync(action, resourceId, scope, subjectId, cancellationToken).ConfigureAwait(false);
        return response.Allowed;
    }

    /// <summary>
    /// <c>BatchCheckAccess</c> (CONTRACT.md &#167;1); results are returned in the same
    /// order as <paramref name="checks"/>. Shares the same UNAUTHENTICATED
    /// single-flight-retry behavior as <see cref="CheckAccessAsync"/> (driven by the
    /// shared <c>AuthInterceptor</c>).
    /// </summary>
    public async Task<IReadOnlyList<bool>> BatchCheckAsync(IEnumerable<AccessCheck> checks, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(checks);

        BatchCheckAccessResponse response = await SendBatchCheckAsync(checks, cancellationToken).ConfigureAwait(false);
        return response.Results.Select(r => r.Allowed).ToList();
    }

    /// <summary>
    /// <c>CheckAccess</c> returning the <b>full</b> decision, including the CONTRACT.md
    /// &#167;11 rule 9 <c>reason_code</c>.
    /// </summary>
    /// <remarks>
    /// Exists because <see cref="CheckAccessAsync"/> returns a bare <see cref="bool"/> that predates
    /// that field and cannot carry it without a breaking signature change. Same deadline and
    /// UNAUTHENTICATED single-flight-retry behaviour as that method.
    /// </remarks>
    /// <param name="action">The action to check.</param>
    /// <param name="resourceId">The resource to check it against.</param>
    /// <param name="scope">Optional sub-resource scope.</param>
    /// <param name="subjectId">Optional "check-as" subject override.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    /// <returns>The full decision.</returns>
    public async Task<AccessDecision> CheckAccessDecisionAsync(
        string action, string resourceId, string? scope = null, string? subjectId = null, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(action);
        ArgumentException.ThrowIfNullOrWhiteSpace(resourceId);

        CheckAccessResponse response = await SendCheckAsync(action, resourceId, scope, subjectId, cancellationToken).ConfigureAwait(false);
        return ToDecision(response);
    }

    /// <summary>
    /// <c>BatchCheckAccess</c> returning the <b>full</b> decisions, including each
    /// <c>reason_code</c> (CONTRACT.md &#167;11 rule 9). Results preserve input order.
    /// </summary>
    /// <param name="checks">The checks to evaluate.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    /// <returns>One decision per input check, in order.</returns>
    public async Task<IReadOnlyList<AccessDecision>> BatchCheckDecisionsAsync(
        IEnumerable<AccessCheck> checks, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(checks);

        BatchCheckAccessResponse response = await SendBatchCheckAsync(checks, cancellationToken).ConfigureAwait(false);
        return response.Results.Select(ToDecision).ToList();
    }

    /// <summary>
    /// Maps a wire <c>CheckAccessResponse</c> to the shared decision record.
    /// </summary>
    /// <remarks>
    /// SDK-Q10 / CONTRACT.md &#167;11.2 rule 9 (contract 1.19): read <c>reason</c> (proto field 4),
    /// falling back to the deprecated <c>deny_reason</c> (field 2) <b>only</b> when <c>reason</c>
    /// is absent <i>on a refusal</i> — that combination means the server predates SDK-Q10 and
    /// nothing else. Exactly <b>one</b> reason accessor (<see cref="AccessDecision.Reason"/>)
    /// reaches the caller; <c>DenyReason</c> is never surfaced on the public type.
    /// <para>
    /// <c>reason</c> has explicit presence (<c>optional string reason = 4</c>), so
    /// <see cref="CheckAccessResponse.HasReason"/> is what distinguishes "the server sent an
    /// empty reason" from "the server did not send one" — a plain truthiness/empty check on
    /// <see cref="CheckAccessResponse.Reason"/> would misread an explicitly-empty <c>reason</c>
    /// as absent and wrongly fall back to the deprecated field.
    /// </para>
    /// <para>
    /// The fallback is further guarded on <c>!response.Allowed</c>: <c>reason</c> is only ever
    /// absent on an allow by design (there is nothing to say), so an allow must never surface
    /// <c>deny_reason</c> even if some server sent it there by mistake — the fallback exists
    /// solely to recover a refusal's reason from a pre-SDK-Q10 server.
    /// </para>
    /// <para>
    /// proto3 renders an unset <c>string</c> as <c>""</c>, so an older server that never set
    /// field 3 is indistinguishable from one that set it empty — both mean "no reason code", and
    /// both map to <see langword="null"/> rather than to <c>""</c>, which would be a value callers
    /// could accidentally branch on. The same "empty becomes null" rule applies to the resolved
    /// <c>reason</c>.
    /// </para>
    /// </remarks>
    private static AccessDecision ToDecision(CheckAccessResponse response)
    {
        string? reason;
        if (response.HasReason)
        {
            reason = response.Reason.Length == 0 ? null : response.Reason;
        }
        else if (!response.Allowed)
        {
#pragma warning disable CS0612 // DenyReason is [deprecated = true] on the wire (SDK-Q10) — this
                               // is precisely the sanctioned fallback read, retained until AXIAM 2.0.
            reason = response.DenyReason.Length == 0 ? null : response.DenyReason;
#pragma warning restore CS0612
        }
        else
        {
            reason = null;
        }

        return new(
            response.Allowed,
            reason,
            string.IsNullOrEmpty(response.ReasonCode) ? null : response.ReasonCode);
    }

    /// <summary>
    /// <c>GetUserInfo</c> (CONTRACT.md &#167;1/&#167;1.1) — the gRPC-only, low-latency
    /// counterpart of the server's REST <c>GET /oauth2/userinfo</c>. Invokes
    /// <c>axiam.v1.UserInfoService/GetUserInfo</c> on the SAME intercepted channel
    /// <see cref="CheckAccessAsync"/> uses, so it carries the identical
    /// <c>authorization</c>/<c>x-tenant-id</c> metadata (&#167;5) and, on
    /// <c>UNAUTHENTICATED</c>, the shared <c>AuthInterceptor</c> drives exactly one
    /// shared-guard refresh + one retry (&#167;9.3) before this method observes a terminal
    /// failure. The request is empty — identity is derived server-side from the bearer
    /// token. A terminal gRPC status maps through <see cref="ErrorMapper.FromGrpcStatus"/>
    /// (&#167;2), the same taxonomy the REST transport uses.
    /// </summary>
    /// <param name="cancellationToken">Cancels the in-flight RPC.</param>
    /// <returns>
    /// A typed <see cref="UserInfo"/>: <see cref="UserInfo.Sub"/>/
    /// <see cref="UserInfo.TenantId"/>/<see cref="UserInfo.OrgId"/> are always present;
    /// <see cref="UserInfo.Email"/> is populated only with the <c>email</c> scope and
    /// <see cref="UserInfo.PreferredUsername"/> only with the <c>profile</c> scope
    /// (absent optionals surface as <c>null</c>).
    /// </returns>
    /// <exception cref="AuthError">
    /// Pre-flight, without any wire call, when there is no active session (&#167;1.1.3);
    /// also for a terminal gRPC <c>UNAUTHENTICATED</c> mapped via
    /// <see cref="ErrorMapper.FromGrpcStatus"/>.
    /// </exception>
    public async Task<UserInfo> GetUserInfoAsync(CancellationToken cancellationToken = default)
    {
        // §1.1.3 precondition: a prior successful login (or injected token) is REQUIRED —
        // with no token this MUST raise the AuthenticationError taxonomy type client-side,
        // WITHOUT a wire call (mirrors ResolveWireIdentityAsync's no-session guard).
        await _renewToken(cancellationToken).ConfigureAwait(false);
        if (_tokenAccessor() is null)
        {
            throw new AuthError("no active session — call LoginAsync() before GetUserInfoAsync()");
        }

        try
        {
            using AsyncUnaryCall<GetUserInfoResponse> call = _userInfoStub.GetUserInfoAsync(
                new GetUserInfoRequest(), deadline: DateTime.UtcNow.Add(UserInfoDeadline), cancellationToken: cancellationToken);
            GetUserInfoResponse response = await call.ResponseAsync.ConfigureAwait(false);
            return new UserInfo(
                response.Sub,
                response.TenantId,
                response.OrgId,
                // proto3 `optional` fields expose a HasXxx presence flag — an absent optional
                // (no scope granted) surfaces as null rather than the empty-string default.
                response.HasEmail ? response.Email : null,
                response.HasPreferredUsername ? response.PreferredUsername : null)
            {
                EmailVerified = response.HasEmailVerified ? response.EmailVerified : null,
            };
        }
        catch (RpcException ex)
        {
            throw ErrorMapper.FromGrpcStatus(ex.StatusCode, DescriptionOf(ex));
        }
    }

    /// <summary>The channel is shut down with the client — a no-op when this instance was
    /// built over a caller-owned <see cref="CallInvoker"/> (the internal test seam).</summary>
    public void Dispose() => _ownedChannel?.Dispose();

    // ------------------------------------------------------------------
    // Wire mapping (proto/axiam/v1/authorization.proto)
    // ------------------------------------------------------------------

    private async Task<CheckAccessRequest> BuildWireRequestAsync(
        string action, string resourceId, string? scope, string? subjectIdOverride, CancellationToken cancellationToken)
    {
        (string tenantId, string subjectId) = await ResolveWireIdentityAsync(subjectIdOverride, cancellationToken).ConfigureAwait(false);

        var wire = new CheckAccessRequest
        {
            TenantId = tenantId,
            SubjectId = subjectId,
            Action = action,
            ResourceId = resourceId,
        };
        if (scope is not null)
        {
            wire.Scope = scope;
        }
        return wire;
    }

    /// <summary>
    /// Resolves <c>(tenant_id, subject_id)</c> from the current access token's claims —
    /// preferring the signature-VERIFIED path
    /// when a verifier is available, falling back to an unverified decode as an
    /// operational hint otherwise. NEVER falls back to the raw configured tenant
    /// identifier string.
    /// </summary>
    private async Task<(string TenantId, string SubjectId)> ResolveWireIdentityAsync(string? subjectIdOverride, CancellationToken cancellationToken)
    {
        await _renewToken(cancellationToken).ConfigureAwait(false);
        string? access = _tokenAccessor();
        if (access is null)
        {
            throw new AuthError("no active session — call LoginAsync() before CheckAccessAsync()/BatchCheckAsync()");
        }

        JsonElement? claims = _jwksVerifier is not null
            ? await _jwksVerifier.VerifyOwnTokenAsync(access, _tenantId, cancellationToken).ConfigureAwait(false)
            : null;

        // Fall back to an unverified decode purely as an operational hint for the wire
        // fields — mirrors AxiamClient.DoHttpRefreshAsync's own established pattern. This
        // is NEVER an authorization decision: the server independently cross-validates
        // both wire fields against its own verified JWT claims and rejects
        // PERMISSION_DENIED on any mismatch, so a wrong hint here can only ever produce a
        // denial, never an over-grant.
        claims ??= JwtClaims.DecodeUnverified(access);

        if (claims is not { } resolvedClaims)
        {
            throw new AuthError("access token could not be verified or decoded — call RefreshAsync() first");
        }

        string tenantId = RequireClaim(resolvedClaims, "tenant_id");
        string subjectId = subjectIdOverride ?? RequireClaim(resolvedClaims, "sub");
        return (tenantId, subjectId);
    }

    private static string RequireClaim(JsonElement claims, string claimName)
    {
        if (!claims.TryGetProperty(claimName, out JsonElement value) || value.ValueKind != JsonValueKind.String)
        {
            throw new AuthError($"access token is missing the '{claimName}' claim required for gRPC authz checks");
        }
        return value.GetString()!;
    }

    /// <summary>
    /// Sends one <c>CheckAccess</c> call and maps a terminal gRPC failure through
    /// <see cref="ErrorMapper.FromGrpcStatus"/>. Shared by the bool and full-decision entry points.
    /// </summary>
    private async Task<CheckAccessResponse> SendCheckAsync(
        string action, string resourceId, string? scope, string? subjectId, CancellationToken cancellationToken)
    {
        HoldSession(); // the message names ids of this session: it goes out under no other (§27.4 rule 3)
        CheckAccessRequest wire = await BuildWireRequestAsync(action, resourceId, scope, subjectId, cancellationToken).ConfigureAwait(false);
        try
        {
            // AsyncUnaryCall<T> itself is not directly awaitable via ConfigureAwait — its
            // .ResponseAsync (a plain Task<T>) is the awaitable surface; `using` disposes
            // the call's underlying HTTP/2 stream resources once the response is consumed.
            using AsyncUnaryCall<CheckAccessResponse> call = _stub.CheckAccessAsync(
                wire, deadline: DateTime.UtcNow.Add(CheckAccessDeadline), cancellationToken: cancellationToken);
            return await call.ResponseAsync.ConfigureAwait(false);
        }
        catch (RpcException ex)
        {
            throw ErrorMapper.FromGrpcStatus(ex.StatusCode, DescriptionOf(ex));
        }
    }

    /// <summary>
    /// Sends one <c>BatchCheckAccess</c> call (results keep input order) and maps a terminal
    /// gRPC failure through <see cref="ErrorMapper.FromGrpcStatus"/>. Shared by the bool and
    /// full-decision entry points.
    /// </summary>
    // §11.2 rule 15: the server evaluates at most 100 items, so a longer list is split, sent in order.
    // One request that fails fails the whole call.
    private async Task<BatchCheckAccessResponse> SendBatchCheckAsync(IEnumerable<AccessCheck> checks, CancellationToken cancellationToken)
    {
        HoldSession(); // the message names ids of this session: it goes out under no other (§27.4 rule 3)
        var wireChecks = new List<CheckAccessRequest>();
        foreach (AccessCheck check in checks)
        {
            CheckAccessRequest wire = await BuildWireRequestAsync(check.Action, check.ResourceId, check.Scope, check.SubjectId, cancellationToken)
                .ConfigureAwait(false);
            wireChecks.Add(wire);
        }

        var all = new BatchCheckAccessResponse();
        int sent = 0;
        do
        {
            var wireRequest = new BatchCheckAccessRequest();
            wireRequest.Requests.AddRange(wireChecks.GetRange(sent, Math.Min(MaxBatchItems, wireChecks.Count - sent)));
            sent += wireRequest.Requests.Count;

            try
            {
                using AsyncUnaryCall<BatchCheckAccessResponse> call = _stub.BatchCheckAccessAsync(
                    wireRequest, deadline: DateTime.UtcNow.Add(BatchCheckDeadline), cancellationToken: cancellationToken);
                BatchCheckAccessResponse response = await call.ResponseAsync.ConfigureAwait(false);
                if (response.Results.Count != wireRequest.Requests.Count)
                {
                    throw NetworkError.FromMessage("BatchCheckAccess answered another number of results than it was asked for");
                }

                all.Results.AddRange(response.Results);
            }
            catch (RpcException ex)
            {
                throw ErrorMapper.FromGrpcStatus(ex.StatusCode, DescriptionOf(ex));
            }
        }
        while (sent < wireChecks.Count);

        return all;
    }

    /// <summary>Ties the rest of the calling async method to the session held now; the interceptor checks it.</summary>
    private void HoldSession()
    {
        if (_refreshGuard is { } guard)
        {
            SessionPin.Hold(guard, guard.Generation);
        }
    }

    private const int MaxBatchItems = 100;

    private static string DescriptionOf(RpcException ex) => ex.Status.Detail is { Length: > 0 } detail ? detail : ex.StatusCode.ToString();
}
