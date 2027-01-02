using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using Axiam.Sdk.Core;
using Axiam.Sdk.Options;
using Axiam.Sdk.Rest;

namespace Axiam.Sdk.Management;

/// <summary>
/// The one request path every CONTRACT.md &#167;27 management operation goes through.
/// </summary>
/// <remarks>
/// &#167;27.8 is explicit that the generated layer MUST sit on the SDK's existing
/// request path and MUST NOT build its own. That is what this class is: 190 generated
/// operations all funnel into <see cref="SendAsync"/>, so they inherit &#167;3 (CSRF),
/// &#167;4 (the cookie jar), &#167;5 (the tenant header), &#167;6 (TLS), &#167;16 (retry)
/// and &#167;19 (telemetry) by construction rather than by 190 opportunities to forget
/// one — the first four because every request goes through the same decorated
/// <see cref="HttpClient"/> the rest of the SDK uses.
/// </remarks>
internal sealed class ManagementTransport
{
    private const int MaxErrorPeekChars = 8192;
    private const int MaxErrorTextChars = 200;

    private readonly HttpClient _http;
    private readonly AxiamClientOptions _options;
    private readonly TelemetryDispatcher _telemetry;
    private readonly Func<bool> _holdsCredential;
    private readonly Func<Guid?> _resolvedOrgId;
    private readonly Func<Guid?> _resolvedTenantId;
    private readonly Action _throwIfDisposed;
    private readonly Func<double> _jitter;
    private readonly Action<Guid> _dropTokenOf;

    /// <summary>The client's gate for manifest runs.</summary>
    internal SemaphoreSlim ManifestGate { get; }

    internal ManagementTransport(
        HttpClient http,
        AxiamClientOptions options,
        TelemetryDispatcher telemetry,
        Func<bool> holdsCredential,
        Func<Guid?> resolvedOrgId,
        Func<Guid?> resolvedTenantId,
        Action throwIfDisposed,
        Func<double> jitter,
        Action<Guid> dropTokenOf,
        SemaphoreSlim manifestGate)
    {
        _http = http;
        _options = options;
        _telemetry = telemetry;
        _holdsCredential = holdsCredential;
        _resolvedOrgId = resolvedOrgId;
        _resolvedTenantId = resolvedTenantId;
        _throwIfDisposed = throwIfDisposed;
        _jitter = jitter;
        _dropTokenOf = dropTokenOf;
        ManifestGate = manifestGate;
    }

    /// <summary>The client's per-request deadline.</summary>
    internal TimeSpan RequestTimeout => _options.RequestTimeout;

    /// <summary>The organization UUID §27.4 rule 3 interpolates, or <c>null</c>. Reading one of the session's
    /// holds the calling operation to that session.</summary>
    internal Guid? ResolvedOrgId => _resolvedOrgId();

    /// <summary>The tenant UUID §27.4 rule 3 interpolates, or <c>null</c>. Reading it holds the calling
    /// operation to the session it came from.</summary>
    internal Guid? ResolvedTenantId => _resolvedTenantId();

    /// <summary>Drops the token the client keeps when it belongs to <paramref name="account"/>.</summary>
    internal void DropTokenOf(Guid account) => _dropTokenOf(account);

    /// <summary>
    /// Issues one management request and returns its parsed body.
    /// </summary>
    /// <param name="operation">The canonical <c>namespace.operation</c> name.</param>
    /// <param name="method">The HTTP method the registry declares.</param>
    /// <param name="pathTemplate">The UNSUBSTITUTED path, used as the §19.1 label.</param>
    /// <param name="path">The substituted path actually requested.</param>
    /// <param name="query">Query parameters; a <c>null</c> value is omitted.</param>
    /// <param name="body">The already-encoded JSON request body, or <c>null</c>.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    /// <param name="retryable">
    /// <c>false</c> sends a GET exactly once instead of under the &#167;16.2 retry policy.
    /// </param>
    /// <param name="authenticated">
    /// <c>false</c> for an operation that needs no session (&#167;27.4 rule 1): it is sent without one, and a
    /// <c>401</c> to it then starts no refresh.
    /// </param>
    /// <returns>The parsed response body, or <c>null</c> for a 204 or empty body.</returns>
    internal async Task<JsonElement?> SendAsync(
        string operation,
        HttpMethod method,
        string pathTemplate,
        string path,
        IReadOnlyDictionary<string, string?>? query,
        string? body,
        CancellationToken cancellationToken,
        bool retryable = true,
        bool authenticated = true)
    {
        _throwIfDisposed();
        if (authenticated)
        {
            RequireSession(operation);
        }

        // §27.4 rule 8: every GET here is read-only and therefore retry-eligible under
        // §16.2; every POST, PUT, PATCH and DELETE is not — including the ones that look
        // idempotent. certificates.generate twice mints two certificates.
        //
        // `retryable: false` is the §38.1 rule 12 case: a link operation is never retried on a
        // 400, 401, 403, 409 or 429, a GET included, so the one that reads is sent once too.
        if (method != HttpMethod.Get || !retryable)
        {
            return await AttemptAsync(operation, method, pathTemplate, path, query, body, 1, cancellationToken, sentOnce: !retryable, authenticated)
                .ConfigureAwait(false);
        }

        return await RetryPolicy.ExecuteAsync(
            operation,
            _options,
            _telemetry,
            _jitter,
            attempt => AttemptAsync(operation, method, pathTemplate, path, query, body, attempt, cancellationToken, sentOnce: !retryable, authenticated),
            cancellationToken,
            // A rejected body is not a transient fault: the same bytes earn the same
            // refusal, three times as slowly.
            retryable: e => e is not ValidationError).ConfigureAwait(false);
    }

    /// <summary>
    /// <see cref="SendAsync"/> for an operation whose body is data for the caller (contract 1.76, &#167;27.8 "Raw
    /// bodies"): returned as received, never parsed. It appears in no error, log line or telemetry.
    /// </summary>
    internal async Task<byte[]> SendForBytesAsync(
        string operation,
        HttpMethod method,
        string pathTemplate,
        string path,
        IReadOnlyDictionary<string, string?>? query,
        string? body,
        CancellationToken cancellationToken,
        bool retryable = true,
        bool authenticated = true)
    {
        _throwIfDisposed();
        if (authenticated)
        {
            RequireSession(operation);
        }

        Task<byte[]> Once(int attempt) => ExchangeAsync(
            operation, method, pathTemplate, path, query, body, attempt,
            static (_, response, token) => response.Content.ReadAsByteArrayAsync(token),
            cancellationToken,
            sentOnce: !retryable,
            authenticated: authenticated);

        if (method != HttpMethod.Get || !retryable)
        {
            return await Once(1).ConfigureAwait(false);
        }

        return await RetryPolicy.ExecuteAsync(
            operation, _options, _telemetry, _jitter, Once, cancellationToken,
            retryable: e => e is not ValidationError).ConfigureAwait(false);
    }

    /// <summary>
    /// §27.4 rule 1: no session means no wire call, for every operation that needs one.
    /// </summary>
    /// <remarks>
    /// Refused here, once, rather than in 190 generated operations — and refused BEFORE
    /// the socket, so an unauthenticated caller gets a message naming the missing
    /// session instead of a 401 they have to interpret.
    /// </remarks>
    private void RequireSession(string operation)
    {
        if (!_holdsCredential())
        {
            throw new AuthError(
                $"{operation}: no active session. The management API acts as the logged-in " +
                "administrator, so call LoginAsync() (or complete an OAuth2 flow) first — " +
                "this call was refused locally and never reached the network.");
        }
    }

    private Task<JsonElement?> AttemptAsync(
        string operation,
        HttpMethod method,
        string pathTemplate,
        string path,
        IReadOnlyDictionary<string, string?>? query,
        string? body,
        int attempt,
        CancellationToken cancellationToken,
        bool sentOnce,
        bool authenticated) =>
        ExchangeAsync(
            operation, method, pathTemplate, path, query, body, attempt, ReadBodyAsync, cancellationToken, sentOnce,
            authenticated);

    /// <summary>One attempt: the request, the refusal mapping, and <paramref name="read"/> for a success.</summary>
    private async Task<T> ExchangeAsync<T>(
        string operation,
        HttpMethod method,
        string pathTemplate,
        string path,
        IReadOnlyDictionary<string, string?>? query,
        string? body,
        int attempt,
        Func<string, HttpResponseMessage, CancellationToken, Task<T>> read,
        CancellationToken cancellationToken,
        bool sentOnce = false,
        bool authenticated = true)
    {
        var url = new StringBuilder(path);
        if (query is not null)
        {
            // Sorted so a request is reproducible from its telemetry, and so two
            // otherwise-identical requests cannot differ by dictionary ordering.
            var pairs = query
                .Where(kv => kv.Value is not null)
                .OrderBy(kv => kv.Key, StringComparer.Ordinal)
                .Select(kv => $"{Uri.EscapeDataString(kv.Key)}={Uri.EscapeDataString(kv.Value!)}")
                .ToList();
            if (pairs.Count > 0)
            {
                url.Append('?').Append(string.Join("&", pairs));
            }
        }

        using var request = new HttpRequestMessage(method, url.ToString());
        if (body is not null)
        {
            request.Content = new StringContent(body, Encoding.UTF8, "application/json");
        }
        else if (sentOnce)
        {
            // SocketsHttpHandler repeats a request without content when a reused connection turns out closed.
            // An empty content, once it is being sent, is not repeated: what must go out once does (§16).
            request.Content = new ByteArrayContent([]);
        }

        if (!authenticated)
        {
            request.Options.Set(AxiamHttpMessageHandler.NeedsNoSessionKey, true);
        }

        // §19.1: the label is the TEMPLATE, never the substituted path — a label
        // carrying a tenant's user identifiers is a cardinality explosion and a
        // disclosure at once.
        TelemetryDispatcher.Span span = _telemetry.StartRequest(operation, method.Method, pathTemplate, attempt);

        HttpResponseMessage response;
        try
        {
            response = await _http.SendAsync(request, cancellationToken).ConfigureAwait(false);
        }
        catch (HttpRequestException ex)
        {
            span.End(null, TelemetryOutcome.Failure);
            throw NetworkError.FromException(ex, $"{operation}: request failed");
        }
        catch (OperationCanceledException ex) when (!cancellationToken.IsCancellationRequested)
        {
            // Not the caller's cancellation: the client's RequestTimeout ran out (§2: a NetworkError).
            span.End(null, TelemetryOutcome.Failure);
            throw NetworkError.FromException(ex, $"{operation}: request timed out");
        }

        using (response)
        {
            if (!response.IsSuccessStatusCode)
            {
                span.End((int)response.StatusCode, TelemetryOutcome.Failure);
                throw await ClassifyAsync(operation, response, cancellationToken).ConfigureAwait(false);
            }

            span.End((int)response.StatusCode, TelemetryOutcome.Success);
            return await read(operation, response, cancellationToken).ConfigureAwait(false);
        }
    }

    private static async Task<JsonElement?> ReadBodyAsync(
        string operation, HttpResponseMessage response, CancellationToken cancellationToken)
    {
        if (response.StatusCode == HttpStatusCode.NoContent)
        {
            return null;
        }

        string text = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
        if (string.IsNullOrWhiteSpace(text))
        {
            return null;
        }

        try
        {
            using var document = JsonDocument.Parse(text);
            return document.RootElement.Clone();
        }
        catch (JsonException ex)
        {
            throw NetworkError.FromMessage(
                $"{operation}: could not parse the server's response: {ex.Message}");
        }
    }

    /// <summary>
    /// Maps a failed management response onto the &#167;2 taxonomy.
    /// </summary>
    /// <remarks>
    /// &#167;27.4 rule 7 adds three classifications and widens the taxonomy no further:
    /// everything the table does not name falls through to <see cref="ErrorMapper"/>,
    /// which is &#167;2's own mapping and stays the single source of truth for it.
    /// </remarks>
    internal static async Task<Exception> ClassifyAsync(
        string operation, HttpResponseMessage response, CancellationToken cancellationToken)
    {
        string peeked = await PeekAsync(response, cancellationToken).ConfigureAwait(false);
        string detail = Describe(peeked);
        return (int)response.StatusCode switch
        {
            404 => new NotFoundError($"{operation}: not found{detail}") { ErrorCode = ParseString(peeked, "error") },
            409 => new ConflictError($"{operation}: conflict{detail}", ParseString(peeked, "reason_code"))
            {
                ErrorCode = ParseString(peeked, "error"),
                ServerMessage = ParseString(peeked, "message"),
            },
            400 or 422 => new ValidationError($"{operation}: rejected{detail}", ParseFieldErrors(peeked)),
            // §36.4 and §27.6.2 item 3: a 403 is surfaced as the server gave it, so the
            // refusal of a value above the tenant's cap (a 403 with a message and neither
            // `action` nor `resource_id`) reaches the caller, and a manifest's outcome, with
            // its message. Still a plain AuthzError carrying `action` and `resource_id`.
            403 => WithServerMessage((AuthzError)ErrorMapper.FromHttpResponse(response, $"{operation} failed"), detail),
            _ => ErrorMapper.FromHttpResponse(response, $"{operation} failed"),
        };
    }

    /// <summary>At most a few KB of an error body is needed to explain the refusal.</summary>
    private static async Task<string> PeekAsync(
        HttpResponseMessage response, CancellationToken cancellationToken)
    {
        try
        {
            string text = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
            return text.Length > MaxErrorPeekChars ? text[..MaxErrorPeekChars] : text;
        }
        catch (HttpRequestException)
        {
            return string.Empty;
        }
    }

    private static AuthzError WithServerMessage(AuthzError mapped, string detail) =>
        detail.Length == 0 || mapped is SecondFactorRequired
            ? mapped
            : new AuthzError(mapped.Message + detail, mapped.Action, mapped.ResourceId)
            {
                ErrorCode = mapped.ErrorCode,
                ReasonCode = mapped.ReasonCode,
                ServerMessage = mapped.ServerMessage,
            };

    /// <summary>
    /// A string member of an error body, verbatim (<c>reason_code</c>: CONTRACT.md &#167;36.4), or
    /// <c>null</c> when the body is not a JSON object carrying a string by that name.
    /// </summary>
    private static string? ParseString(string body, string member)
    {
        if (string.IsNullOrWhiteSpace(body))
        {
            return null;
        }

        try
        {
            using var document = JsonDocument.Parse(body);
            return document.RootElement.ValueKind == JsonValueKind.Object &&
                   document.RootElement.TryGetProperty(member, out JsonElement code) &&
                   code.ValueKind == JsonValueKind.String
                ? code.GetString()
                : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static string Describe(string body)
    {
        if (string.IsNullOrWhiteSpace(body))
        {
            return string.Empty;
        }

        try
        {
            using var document = JsonDocument.Parse(body);
            JsonElement root = document.RootElement;
            if (root.ValueKind == JsonValueKind.Object)
            {
                if (root.TryGetProperty("message", out JsonElement m) && m.ValueKind == JsonValueKind.String)
                {
                    return ": " + m.GetString();
                }

                if (root.TryGetProperty("error", out JsonElement e) && e.ValueKind == JsonValueKind.String)
                {
                    return ": " + e.GetString();
                }
            }

            return string.Empty;
        }
        catch (JsonException)
        {
            return ": " + (body.Length > MaxErrorTextChars ? body[..MaxErrorTextChars] : body);
        }
    }

    /// <summary>
    /// Pulls field-level detail out of an error body, on a best-effort basis.
    /// </summary>
    /// <remarks>
    /// Two shapes are recognised — an array of <c>{field, message}</c> and an object
    /// keyed by field name. A body in neither shape yields no fields rather than an
    /// error: failing to parse an error body would replace a useful message with a
    /// useless one.
    /// </remarks>
    private static IReadOnlyList<FieldError> ParseFieldErrors(string body)
    {
        if (string.IsNullOrWhiteSpace(body))
        {
            return Array.Empty<FieldError>();
        }

        try
        {
            using var document = JsonDocument.Parse(body);
            if (document.RootElement.ValueKind != JsonValueKind.Object ||
                !document.RootElement.TryGetProperty("errors", out JsonElement errors))
            {
                return Array.Empty<FieldError>();
            }

            var found = new List<FieldError>();
            if (errors.ValueKind == JsonValueKind.Array)
            {
                foreach (JsonElement item in errors.EnumerateArray())
                {
                    if (item.ValueKind != JsonValueKind.Object ||
                        !item.TryGetProperty("field", out JsonElement field) ||
                        field.ValueKind != JsonValueKind.String)
                    {
                        continue;
                    }

                    string message = item.TryGetProperty("message", out JsonElement msg) &&
                                     msg.ValueKind == JsonValueKind.String
                        ? msg.GetString()!
                        : "is invalid";
                    found.Add(new FieldError(field.GetString()!, message));
                }
            }
            else if (errors.ValueKind == JsonValueKind.Object)
            {
                foreach (JsonProperty property in errors.EnumerateObject())
                {
                    found.Add(new FieldError(property.Name, FieldMessage(property.Value)));
                }
            }

            return found;
        }
        catch (JsonException)
        {
            return Array.Empty<FieldError>();
        }
    }

    private static string FieldMessage(JsonElement value) => value.ValueKind switch
    {
        JsonValueKind.String => value.GetString()!,
        JsonValueKind.Array => string.Join("; ", value.EnumerateArray()
            .Where(e => e.ValueKind == JsonValueKind.String)
            .Select(e => e.GetString())),
        _ => value.ToString(),
    };
}
