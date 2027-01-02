using Axiam.Sdk.Auth;
using Axiam.Sdk.Core;
using Grpc.Core;
using Grpc.Core.Interceptors;

namespace Axiam.Sdk.Grpc;

/// <summary>
/// Sync-safe <c>authorization</c>/<c>x-tenant-id</c> metadata injection on every outgoing
/// gRPC call (CONTRACT.md &#167;5), plus an <c>UNAUTHENTICATED</c> single-flight
/// refresh-and-retry (&#167;9, D-10) that drives the EXACT SAME shared
/// <see cref="RefreshGuard"/> the REST transport uses — never a second guard instance.
/// </summary>
/// <remarks>
/// <para>
/// CONTRACT.md &#167;5.2 rule 1 (contract 1.51): the &#167;5.2 acting-tenant mechanism
/// (<see cref="AxiamClient.ActingTenant"/>) is REST-only. This interceptor sends no
/// acting-tenant metadata of any kind — a gRPC call always acts on whatever tenant the
/// bearer token itself names, decided by the server's own interceptor from
/// <c>authorization</c> alone, never from a metadata key this SDK would have to invent.
/// </para>
/// <para>
/// The token accessor is a caller-supplied, non-blocking <see cref="Func{TResult}"/>
/// (mirrors the Java <c>AuthClientInterceptor</c>'s <c>Supplier&lt;String&gt;</c> and Go
/// <c>interceptor.go</c>'s <c>TokenFunc</c>) — this class NEVER calls
/// <see cref="RefreshGuard.RefreshIfNeededAsync"/> synchronously on the hot
/// <see cref="AsyncUnaryCall{TResponse}"/> interception path; the accessor is
/// read once per call to build outgoing metadata, and the guard is only ever awaited
/// (fully asynchronously) after an <c>UNAUTHENTICATED</c> response has already been
/// observed.
/// </para>
/// <para>
/// Sync-safety: every code path in this class is <c>async</c>/<c>await</c> all the way
/// down — there is no <c>.Result</c>/<c>.Wait()</c>/<c>.GetAwaiter().GetResult()</c>
/// anywhere, so this interceptor can never sync-over-async deadlock a caller's
/// synchronization context (there is none here to deadlock on, by construction).
/// </para>
/// </remarks>
public sealed class AuthInterceptor : Interceptor
{
    private const string AuthorizationHeader = "authorization";
    private const string TenantHeader = "x-tenant-id";

    private readonly Func<string?> _tokenAccessor;
    private readonly string _tenantId;
    private readonly RefreshGuard _refreshGuard;
    private readonly Func<bool> _refreshExempt;

    /// <param name="tokenAccessor">
    /// A non-blocking accessor for the currently cached access token. When it returns <c>null</c> or an empty
    /// string the call fails with <see cref="AuthError"/> and is not sent, also with a client certificate: the
    /// server refuses every gRPC call without a bearer token. MUST NOT acquire <see cref="RefreshGuard"/>'s lock or
    /// perform I/O — this runs on the hot RPC path (mirrors the REST
    /// <c>AxiamHttpMessageHandler</c> and the Java/Go sibling interceptors' token-accessor
    /// discipline).
    /// </param>
    /// <param name="tenantId">
    /// The client's configured tenant identifier (CONTRACT.md &#167;5), injected as
    /// <c>x-tenant-id</c> metadata on every call — mirrors the REST
    /// <c>X-Tenant-Id</c> header's use of the raw configured value.
    /// </param>
    /// <param name="refreshGuard">
    /// The SAME <see cref="RefreshGuard"/> instance the client's REST transport uses
    /// (D-10's "one guard across REST + gRPC on one client") — never a second instance.
    /// </param>
    /// <param name="refreshExempt">
    /// CONTRACT.md &#167;6.1 rule 6 / N4.5 (C-12, contract 1.52 draft) — a non-blocking
    /// accessor, read on EVERY <c>UNAUTHENTICATED</c> (never cached), that returns
    /// <c>true</c> while the owning <see cref="AxiamClient"/> is device-credentialed
    /// (<see cref="AxiamClient.HasStaticBearerToken"/>), where no refresh token exists to
    /// spend. When it reads <c>true</c>, that <c>UNAUTHENTICATED</c> is never routed
    /// through <paramref name="refreshGuard"/> at all: it propagates to the caller as-is,
    /// carrying the SERVER's own status/message rather than the refresh guard's ("it
    /// surfaces the server's message, never the refresh guard's"). Mirrors the REST
    /// <see cref="Rest.AxiamHttpMessageHandler"/>'s own <c>staticBearerToken is not null</c>
    /// exemption. A <c>Func&lt;bool&gt;</c>, not a <c>bool</c> read once at construction:
    /// N4.4 can release a handle's device credential well after its gRPC client was
    /// built, and that SAME long-lived interceptor instance must track it live rather
    /// than freezing whatever was true the moment it was built. <c>null</c> (the default)
    /// reads as always <c>false</c> — every caller before this parameter existed is
    /// unaffected.
    /// </param>
    public AuthInterceptor(Func<string?> tokenAccessor, string tenantId, RefreshGuard refreshGuard, Func<bool>? refreshExempt = null)
    {
        _tokenAccessor = tokenAccessor ?? throw new ArgumentNullException(nameof(tokenAccessor));
        ArgumentException.ThrowIfNullOrWhiteSpace(tenantId);
        _tenantId = tenantId;
        _refreshGuard = refreshGuard ?? throw new ArgumentNullException(nameof(refreshGuard));
        _refreshExempt = refreshExempt ?? (static () => false);
    }

    /// <summary>
    /// Source-compatible overload for a caller that still passes a plain <c>bool</c> (read
    /// once, at construction) rather than the live <see cref="Func{TResult}"/> the other
    /// constructor takes. Wraps the value in a constant delegate and defers to it — new
    /// code should prefer the <c>Func&lt;bool&gt;</c> overload so the exemption can track a
    /// credential that changes after this interceptor is built (N4.4).
    /// </summary>
    public AuthInterceptor(Func<string?> tokenAccessor, string tenantId, RefreshGuard refreshGuard, bool refreshExempt)
        : this(tokenAccessor, tenantId, refreshGuard, () => refreshExempt)
    {
    }

    /// <summary>
    /// Injects auth/tenant metadata on every outgoing unary call (<c>CheckAccess</c>/
    /// <c>BatchCheckAccess</c> are both unary RPCs); on <c>UNAUTHENTICATED</c>, drives
    /// exactly one shared-guard refresh then retries the call exactly once (&#167;9.3 —
    /// never a loop). A second failure (including a second <c>UNAUTHENTICATED</c>, or a
    /// failure of the refresh itself) propagates to the caller as-is.
    /// </summary>
    public override AsyncUnaryCall<TResponse> AsyncUnaryCall<TRequest, TResponse>(
        TRequest request,
        ClientInterceptorContext<TRequest, TResponse> context,
        AsyncUnaryCallContinuation<TRequest, TResponse> continuation)
    {
        // §9 rule 8: the call belongs to the session it is sent under. Read before the first send.
        int generation = _refreshGuard.Generation;
        ClientInterceptorContext<TRequest, TResponse> authedContext = InjectAuthMetadata(context);
        SessionPin.Check(_refreshGuard, generation); // after the token is read: it is of the session the ids came from
        AsyncUnaryCall<TResponse> call = continuation(request, authedContext);

        return new AsyncUnaryCall<TResponse>(
            HandleResponseAsync(call, request, context, continuation, generation, SentToken(authedContext.Options.Headers)),
            call.ResponseHeadersAsync,
            call.GetStatus,
            call.GetTrailers,
            call.Dispose);
    }

    private async Task<TResponse> HandleResponseAsync<TRequest, TResponse>(
        AsyncUnaryCall<TResponse> call,
        TRequest request,
        ClientInterceptorContext<TRequest, TResponse> originalContext,
        AsyncUnaryCallContinuation<TRequest, TResponse> continuation,
        int generation,
        string? sent)
        where TRequest : class
        where TResponse : class
    {
        try
        {
            return await call.ResponseAsync.ConfigureAwait(false);
        }
        catch (RpcException ex) when (ex.StatusCode == StatusCode.Unauthenticated && !_refreshExempt()
            && _refreshGuard.IsCurrent(generation))
        {
            // Exactly ONE refresh through the SHARED RefreshGuard (D-10) — never a second
            // guard instance. If the refresh itself throws, that exception propagates
            // as-is to this call's caller; no RPC retry is attempted in that case. `call`
            // (the failed original attempt) is disposed by the OUTER AsyncUnaryCall
            // wrapper this method feeds into (its dispose delegate is wired to this same
            // `call.Dispose`, see the AsyncUnaryCall<TRequest,TResponse> override above) —
            // not here, avoiding a double-dispose of the same underlying call.
            await _refreshGuard.RefreshForRequestAsync(generation, sent, originalContext.Options.CancellationToken).ConfigureAwait(false);

            ClientInterceptorContext<TRequest, TResponse> retryContext = InjectAuthMetadata(originalContext);
            if (!_refreshGuard.IsCurrent(generation))
            {
                // Signed in as somebody else in the meantime: the caller keeps the first refusal.
                throw;
            }

            using AsyncUnaryCall<TResponse> retryCall = continuation(request, retryContext);
            // Retried EXACTLY once — whatever this call returns or throws (including a
            // second UNAUTHENTICATED) is the final outcome. No loop.
            return await retryCall.ResponseAsync.ConfigureAwait(false);
        }
    }

    private static string? SentToken(Metadata? headers) =>
        headers?.GetValue(AuthorizationHeader) is { } value && value.StartsWith("Bearer ", StringComparison.Ordinal)
            ? value["Bearer ".Length..]
            : null;

    private ClientInterceptorContext<TRequest, TResponse> InjectAuthMetadata<TRequest, TResponse>(
        ClientInterceptorContext<TRequest, TResponse> context)
        where TRequest : class
        where TResponse : class
    {
        // Build a FRESH Metadata rather than mutating context.Options.Headers in place:
        // when a caller supplied their own Headers/Metadata (e.g. a reused "default
        // options" object), mutating it directly would silently corrupt the caller's
        // instance and race two concurrent interceptor invocations sharing that list
        // (Metadata is a List<Entry> wrapper, not safe for concurrent mutation). Copy
        // every pre-existing NON-auth/NON-tenant entry into the fresh instance so
        // caller-supplied custom metadata is preserved.
        var headers = new Metadata();
        if (context.Options.Headers is { } existing)
        {
            foreach (Metadata.Entry entry in existing)
            {
                if (!string.Equals(entry.Key, AuthorizationHeader, StringComparison.OrdinalIgnoreCase) &&
                    !string.Equals(entry.Key, TenantHeader, StringComparison.OrdinalIgnoreCase))
                {
                    headers.Add(entry);
                }
            }
        }

        // Non-blocking read — NEVER refresh synchronously on this hot path (mirrors the
        // REST AxiamHttpMessageHandler and the Java/Go sibling interceptors' token-accessor
        // discipline).
        if (_tokenAccessor() is not { Length: > 0 } token)
        {
            throw new AuthError("no access token for this gRPC call — sign in first; it was refused locally and not sent");
        }

        headers.Add(AuthorizationHeader, $"Bearer {token}");
        headers.Add(TenantHeader, _tenantId);

        CallOptions newOptions = context.Options.WithHeaders(headers);
        return new ClientInterceptorContext<TRequest, TResponse>(context.Method, context.Host, newOptions);
    }
}
