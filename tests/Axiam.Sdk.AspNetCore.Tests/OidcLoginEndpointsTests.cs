using System.Collections.Concurrent;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using Axiam.Sdk;
using Axiam.Sdk.AspNetCore.Tests.Fixtures;
using Axiam.Sdk.Auth.Oidc;
using Axiam.Sdk.Management;
using Axiam.Sdk.Options;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace Axiam.Sdk.AspNetCore.Tests;

/// <summary>
/// Integration test (real <see cref="TestServer"/>, not a unit stub) for
/// <see cref="OidcLoginEndpointExtensions.MapAxiamOidcLogin"/> — CONTRACT.md &#167;12's
/// "Login with AXIAM" ASP.NET Core glue: the login-redirect endpoint, the callback
/// endpoint's full failure-mapping matrix (&#167;12 T1 reference judgment call 19), and the
/// state-store round trip that links the two requests of the flow.
/// </summary>
[Trait("Category", "Integration")]
public sealed class OidcLoginEndpointsTests
{
    private const string TenantId = "22222222-2222-2222-2222-222222222222";
    private const string ClientId = "test-relying-party";
    private const string CallbackUrl = "https://app.example/login/axiam/callback";
    private static readonly Uri BaseUrl = new("https://axiam.test");

    [Fact]
    public async Task Login_RedirectsToAuthorizationUrl_AndSavesState()
    {
        var fixture = new JwksFixture();
        var serverHandler = new FakeOidcServerHandler(fixture);
        var store = new MemoryOidcStateStore();
        using IHost host = await CreateHostAsync(serverHandler, store);
        HttpClient client = host.GetTestClient();

        HttpResponseMessage response = await client.GetAsync("/login/axiam?return_to=/dashboard", HttpCompletionOption.ResponseHeadersRead);

        Assert.Equal(HttpStatusCode.Found, response.StatusCode);
        Uri location = response.Headers.Location!;
        Assert.StartsWith("https://axiam.test/oauth2/authorize", location.ToString());
        Assert.Contains("client_id=" + ClientId, location.ToString());
        Assert.Equal(1, store.Size);
    }

    [Fact]
    public async Task Login_DiscoveryUnavailable_Returns503()
    {
        var fixture = new JwksFixture();
        var serverHandler = new FakeOidcServerHandler(fixture) { DiscoveryUnavailable = true };
        var store = new MemoryOidcStateStore();
        using IHost host = await CreateHostAsync(serverHandler, store);
        HttpClient client = host.GetTestClient();

        HttpResponseMessage response = await client.GetAsync("/login/axiam");
        string body = await response.Content.ReadAsStringAsync();

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Contains("oidc_unavailable", body);
    }

    [Fact]
    public async Task Callback_IdpError_Returns401()
    {
        var fixture = new JwksFixture();
        var serverHandler = new FakeOidcServerHandler(fixture);
        var store = new MemoryOidcStateStore();
        using IHost host = await CreateHostAsync(serverHandler, store);
        HttpClient client = host.GetTestClient();

        HttpResponseMessage response = await client.GetAsync("/login/axiam/callback?error=access_denied&error_description=user+cancelled");
        string body = await response.Content.ReadAsStringAsync();

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Contains("authentication_failed", body);
    }

    [Fact]
    public async Task Callback_MissingStateOrCode_Returns400()
    {
        var fixture = new JwksFixture();
        var serverHandler = new FakeOidcServerHandler(fixture);
        var store = new MemoryOidcStateStore();
        using IHost host = await CreateHostAsync(serverHandler, store);
        HttpClient client = host.GetTestClient();

        HttpResponseMessage response = await client.GetAsync("/login/axiam/callback?state=only-state");
        string body = await response.Content.ReadAsStringAsync();

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Contains("invalid_request", body);
    }

    [Fact]
    public async Task Callback_UnknownState_Returns401()
    {
        var fixture = new JwksFixture();
        var serverHandler = new FakeOidcServerHandler(fixture);
        var store = new MemoryOidcStateStore();
        using IHost host = await CreateHostAsync(serverHandler, store);
        HttpClient client = host.GetTestClient();

        HttpResponseMessage response = await client.GetAsync("/login/axiam/callback?state=never-issued&code=abc");
        string body = await response.Content.ReadAsStringAsync();

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Contains("authentication_failed", body);
    }

    [Fact]
    public async Task Callback_HappyPath_ExchangesCode_AndReturnsJsonSummary()
    {
        var fixture = new JwksFixture();
        var serverHandler = new FakeOidcServerHandler(fixture);
        var store = new MemoryOidcStateStore();
        using IHost host = await CreateHostAsync(serverHandler, store);
        HttpClient client = host.GetTestClient();

        HttpResponseMessage loginResponse = await client.GetAsync("/login/axiam", HttpCompletionOption.ResponseHeadersRead);
        string authorizeUrl = loginResponse.Headers.Location!.ToString();
        string state = ExtractQueryParam(authorizeUrl, "state");
        string nonce = ExtractQueryParam(authorizeUrl, "nonce");
        serverHandler.NextIdTokenNonce = nonce;

        string cookie = BindingCookieOf(loginResponse);

        HttpResponseMessage callbackResponse = await GetCallbackAsync(client, $"/login/axiam/callback?state={state}&code=auth-code-1", cookie);
        JsonElement body = JsonElement.Parse(await callbackResponse.Content.ReadAsStringAsync());

        Assert.Equal(HttpStatusCode.OK, callbackResponse.StatusCode);
        Assert.True(body.GetProperty("authenticated").GetBoolean());
        Assert.Equal("user-1", body.GetProperty("sub").GetString());
        // Single-use: a replay of the same callback must now fail.
        HttpResponseMessage replay = await GetCallbackAsync(client, $"/login/axiam/callback?state={state}&code=auth-code-1", cookie);
        Assert.Equal(HttpStatusCode.Unauthorized, replay.StatusCode);
    }

    [Fact]
    public async Task Callback_HappyPath_RedirectsToReturnTo_WhenCaptured()
    {
        var fixture = new JwksFixture();
        var serverHandler = new FakeOidcServerHandler(fixture);
        var store = new MemoryOidcStateStore();
        using IHost host = await CreateHostAsync(serverHandler, store);
        HttpClient client = host.GetTestClient();

        HttpResponseMessage loginResponse = await client.GetAsync("/login/axiam?return_to=/dashboard", HttpCompletionOption.ResponseHeadersRead);
        string authorizeUrl = loginResponse.Headers.Location!.ToString();
        string state = ExtractQueryParam(authorizeUrl, "state");
        serverHandler.NextIdTokenNonce = ExtractQueryParam(authorizeUrl, "nonce");

        HttpResponseMessage callbackResponse = await GetCallbackAsync(
            client,
            $"/login/axiam/callback?state={state}&code=auth-code-1",
            BindingCookieOf(loginResponse),
            HttpCompletionOption.ResponseHeadersRead);

        Assert.Equal(HttpStatusCode.Found, callbackResponse.StatusCode);
        Assert.Equal("/dashboard", callbackResponse.Headers.Location!.ToString());
    }

    [Fact]
    public async Task Callback_OnSuccessHook_IsInvokedWithTokensAndEntry()
    {
        var fixture = new JwksFixture();
        var serverHandler = new FakeOidcServerHandler(fixture);
        var store = new MemoryOidcStateStore();
        OidcTokenSet? capturedTokens = null;
        OidcStateEntry? capturedEntry = null;
        using IHost host = await CreateHostAsync(serverHandler, store, options =>
        {
            options.OnSuccessAsync = (context, tokens, entry, ct) =>
            {
                capturedTokens = tokens;
                capturedEntry = entry;
                return Task.CompletedTask;
            };
        });
        HttpClient client = host.GetTestClient();

        HttpResponseMessage loginResponse = await client.GetAsync("/login/axiam", HttpCompletionOption.ResponseHeadersRead);
        string authorizeUrl = loginResponse.Headers.Location!.ToString();
        string state = ExtractQueryParam(authorizeUrl, "state");
        serverHandler.NextIdTokenNonce = ExtractQueryParam(authorizeUrl, "nonce");

        await GetCallbackAsync(client, $"/login/axiam/callback?state={state}&code=auth-code-1", BindingCookieOf(loginResponse));

        Assert.NotNull(capturedTokens);
        Assert.NotNull(capturedEntry);
        Assert.Equal("user-1", capturedTokens!.IdClaims!.Sub);
    }

    [Fact]
    public async Task Callback_TokenEndpointNetworkFailure_Returns503()
    {
        var fixture = new JwksFixture();
        var serverHandler = new FakeOidcServerHandler(fixture);
        var store = new MemoryOidcStateStore();
        using IHost host = await CreateHostAsync(serverHandler, store);
        HttpClient client = host.GetTestClient();

        HttpResponseMessage loginResponse = await client.GetAsync("/login/axiam", HttpCompletionOption.ResponseHeadersRead);
        string state = ExtractQueryParam(loginResponse.Headers.Location!.ToString(), "state");
        serverHandler.TokenEndpointThrowsNetworkError = true;

        HttpResponseMessage response = await GetCallbackAsync(client, $"/login/axiam/callback?state={state}&code=auth-code-1", BindingCookieOf(loginResponse));
        string body = await response.Content.ReadAsStringAsync();

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Contains("oidc_unavailable", body);
    }

    /// <summary>Anyone can write the callback's query into a link: only an RFC 6749 code is repeated.</summary>
    [Theory]
    [InlineData("access_denied", "access_denied")]
    [InlineData("invalid_client", "invalid_client")]
    [InlineData("invalid_grant", "invalid_grant")]
    [InlineData("invalid_request", "invalid_request")]
    [InlineData("invalid_scope", "invalid_scope")]
    [InlineData("server_error", "server_error")]
    [InlineData("temporarily_unavailable", "temporarily_unavailable")]
    [InlineData("unauthorized_client", "unauthorized_client")]
    [InlineData("unsupported_grant_type", "unsupported_grant_type")]
    [InlineData("unsupported_response_type", "unsupported_response_type")]
    [InlineData("call+this+number", "the login could not be completed")]
    public async Task Callback_IdpError_RepeatsOnlyAnRfc6749Code(string error, string message)
    {
        var fixture = new JwksFixture();
        using IHost host = await CreateHostAsync(new FakeOidcServerHandler(fixture), new MemoryOidcStateStore());

        HttpResponseMessage response = await host.GetTestClient().GetAsync(
            $"/login/axiam/callback?error={error}&error_description=visit+evil.example.test");
        using JsonDocument body = JsonDocument.Parse(await response.Content.ReadAsStringAsync());

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(message, body.RootElement.GetProperty("message").GetString());
    }

    /// <summary>Text of another party cannot forge a log line.</summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Callback_LogsAFailedExchangeWithoutControlCharacters(bool transport)
    {
        var fixture = new JwksFixture();
        var server = new FakeOidcServerHandler(fixture)
        {
            TokenEndpointThrowsNetworkError = transport,
            TokenEndpointReturnsInvalidGrant = !transport,
            TokenEndpointFailureText = "first\r\nforged line",
        };
        var store = new MemoryOidcStateStore();
        var logs = new CapturedLogs();
        using IHost host = await CreateHostAsync(server, store, logs: logs);
        HttpClient client = host.GetTestClient();
        HttpResponseMessage login = await client.GetAsync("/login/axiam", HttpCompletionOption.ResponseHeadersRead);
        string state = ExtractQueryParam(login.Headers.Location!.ToString(), "state");

        await GetCallbackAsync(client, $"/login/axiam/callback?state={state}&code=c", BindingCookieOf(login));

        Assert.NotEmpty(logs.Lines);
        Assert.DoesNotContain(logs.Lines, line => line.Any(char.IsControl));
    }

    [Fact]
    public async Task Callback_OAuth2ProtocolError_Returns401()
    {
        var fixture = new JwksFixture();
        var serverHandler = new FakeOidcServerHandler(fixture);
        var store = new MemoryOidcStateStore();
        using IHost host = await CreateHostAsync(serverHandler, store);
        HttpClient client = host.GetTestClient();

        HttpResponseMessage loginResponse = await client.GetAsync("/login/axiam", HttpCompletionOption.ResponseHeadersRead);
        string state = ExtractQueryParam(loginResponse.Headers.Location!.ToString(), "state");
        serverHandler.TokenEndpointReturnsInvalidGrant = true;

        HttpResponseMessage response = await GetCallbackAsync(client, $"/login/axiam/callback?state={state}&code=auth-code-1", BindingCookieOf(loginResponse));
        string body = await response.Content.ReadAsStringAsync();

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Contains("authentication_failed", body);
        // Contract 1.76: the page has a fixed text; what the verifier or the server said is for the log.
        Assert.Contains("\"message\":\"invalid_grant\"", body);
        Assert.DoesNotContain("authorization code", body);
    }

    /// <summary>
    /// The binding cookie (CONTRACT.md &#167;12.8; contract 1.68) the login response set, as the browser
    /// that started the login would send it back on the callback. These tests pinned a callback that
    /// carried no cookie at all, which is the login-CSRF defect (audit C7); they now play the browser.
    /// </summary>
    private static string BindingCookieOf(HttpResponseMessage loginResponse)
    {
        string setCookie = loginResponse.Headers.GetValues("Set-Cookie").Single(c => c.StartsWith("__Host-axiam_oidc_bind=", StringComparison.Ordinal));
        return setCookie.Split(';')[0];
    }

    /// <summary>&#167;12.8 rule 5: a relying party that never signed in has no tenant for the exchange, and is told
    /// which setting to fill in before the user is sent to sign in.</summary>
    [Fact]
    public async Task Login_WithoutATenant_FailsBeforeRedirecting_AndTheOptionSuppliesOne()
    {
        var serverHandler = new FakeOidcServerHandler(new JwksFixture());
        var store = new MemoryOidcStateStore();
        using (IHost host = await CreateHostAsync(serverHandler, store, tenant: "acme"))
        {
            ValidationError refused = await Assert.ThrowsAsync<ValidationError>(() => host.GetTestClient().GetAsync("/login/axiam"));
            Assert.Contains("AxiamOidcLoginOptions.TenantId", refused.Message, StringComparison.Ordinal);
            Assert.Equal(0, store.Size);
        }

        using IHost configured = await CreateHostAsync(serverHandler, store, o => o.TenantId = Guid.Parse(TenantId), "acme");
        HttpClient client = configured.GetTestClient();
        HttpResponseMessage login = await client.GetAsync("/login/axiam", HttpCompletionOption.ResponseHeadersRead);
        Assert.Equal(HttpStatusCode.Found, login.StatusCode);
        serverHandler.NextIdTokenNonce = ExtractQueryParam(login.Headers.Location!.ToString(), "nonce");
        string state = ExtractQueryParam(login.Headers.Location!.ToString(), "state");
        await GetCallbackAsync(client, $"/login/axiam/callback?code=c&state={state}", BindingCookieOf(login));
        Assert.Contains($"tenant_id={TenantId}", serverHandler.TokenRequestQuery, StringComparison.Ordinal);
    }

    private static Task<HttpResponseMessage> GetCallbackAsync(HttpClient client, string pathAndQuery, string cookie, HttpCompletionOption option = HttpCompletionOption.ResponseContentRead)
    {
        var request = new HttpRequestMessage(HttpMethod.Get, pathAndQuery);
        request.Headers.Add("Cookie", cookie);
        return client.SendAsync(request, option);
    }

    private static string ExtractQueryParam(string url, string name)
    {
        var uri = new Uri(url);
        foreach (string pair in uri.Query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            string[] kv = pair.Split('=', 2);
            if (Uri.UnescapeDataString(kv[0]) == name)
            {
                return kv.Length > 1 ? kv[1] : string.Empty;
            }
        }
        throw new InvalidOperationException($"query parameter '{name}' not found in '{url}'");
    }

    private static async Task<IHost> CreateHostAsync(HttpMessageHandler serverHandler, MemoryOidcStateStore store, Action<AxiamOidcLoginOptions>? configureExtra = null, string tenant = TenantId, ILoggerProvider? logs = null)
    {
        AxiamClient fakeClient = AxiamClient.CreateForTesting(
            BaseUrl,
            tenant,
            new AxiamClientOptions { BaseUrl = BaseUrl, TenantId = tenant, OidcClientId = ClientId },
            serverHandler);

        IHostBuilder builder = new HostBuilder()
            .ConfigureWebHost(webHost =>
            {
                webHost.UseTestServer();
                webHost.ConfigureServices(services =>
                {
                    services.AddRouting();
                    if (logs is not null)
                    {
                        services.AddLogging(logging => logging.AddProvider(logs));
                    }
                    services.AddSingleton(fakeClient);
                    services.AddSingleton<IOidcStateStore>(store);
                    services.AddAxiam(options =>
                    {
                        options.BaseUrl = BaseUrl;
                        options.DefaultTenantId = TenantId;
                    });
                });
                webHost.Configure(app =>
                {
                    app.UseRouting();
                    app.UseEndpoints(endpoints =>
                    {
                        endpoints.MapAxiamOidcLogin("/login/axiam", "/login/axiam/callback", options =>
                        {
                            options.RedirectUri = CallbackUrl;
                            configureExtra?.Invoke(options);
                        });
                    });
                });
            });

        return await builder.StartAsync().ConfigureAwait(false);
    }

    /// <summary>
    /// Fake AXIAM OIDC provider transport: serves discovery, JWKS, and a token endpoint
    /// that mints a real Ed25519-signed <c>id_token</c> matching whatever
    /// <see cref="NextIdTokenNonce"/> the test captured from the login redirect.
    /// </summary>
    private sealed class CapturedLogs : ILoggerProvider, ILogger
    {
        public ConcurrentQueue<string> Lines { get; } = new();

        public ILogger CreateLogger(string categoryName) => categoryName == "Axiam.Sdk.AspNetCore.OidcLogin" ? this : NullLogger.Instance;

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
            Lines.Enqueue(formatter(state, exception));

        public void Dispose()
        {
        }
    }

    private sealed class FakeOidcServerHandler : HttpMessageHandler
    {
        private static readonly string[] ArrPublic = new[] { "public" };
        private static readonly string[] ArrSub = new[] { "sub" };
        private static readonly string[] ArrOpenid = new[] { "openid" };
        private static readonly string[] ArrClientSecretPost = new[] { "client_secret_post" };
        private static readonly string[] ArrCode = new[] { "code" };
        private static readonly string[] ArrEddsa = new[] { "EdDSA" };
        private static readonly string[] ArrAuthorizationCode = new[] { "authorization_code" };

        private readonly JwksFixture _fixture;

        public bool DiscoveryUnavailable { get; set; }
        public bool TokenEndpointThrowsNetworkError { get; set; }
        public bool TokenEndpointReturnsInvalidGrant { get; set; }
        public string? TokenEndpointFailureText { get; set; }
        public string NextIdTokenNonce { get; set; } = "unused";
        public string? TokenRequestQuery { get; private set; }

        public FakeOidcServerHandler(JwksFixture fixture) => _fixture = fixture;

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            string path = request.RequestUri!.AbsolutePath;

            if (path == "/.well-known/openid-configuration")
            {
                if (DiscoveryUnavailable)
                {
                    return Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
                }
                return Task.FromResult(Json(HttpStatusCode.OK, DiscoveryJson()));
            }

            if (path == "/oauth2/jwks")
            {
                return Task.FromResult(Json(HttpStatusCode.OK, _fixture.BuildJwksDocument()));
            }

            if (path == "/oauth2/token")
            {
                TokenRequestQuery = request.RequestUri.Query;
                if (TokenEndpointThrowsNetworkError)
                {
                    throw new HttpRequestException(TokenEndpointFailureText ?? "simulated transport failure");
                }
                if (TokenEndpointReturnsInvalidGrant)
                {
                    return Task.FromResult(Json(HttpStatusCode.BadRequest,
                        JsonSerializer.Serialize(new
                        {
                            error = "invalid_grant",
                            error_description = TokenEndpointFailureText ?? "authorization code is invalid or expired",
                        })));
                }

                string idToken = _fixture.SignIdToken(new
                {
                    iss = BaseUrl.ToString().TrimEnd('/'),
                    sub = "user-1",
                    aud = ClientId,
                    exp = DateTimeOffset.UtcNow.AddMinutes(15).ToUnixTimeSeconds(),
                    iat = DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
                    nonce = NextIdTokenNonce,
                });
                string body = JsonSerializer.Serialize(new
                {
                    access_token = "access-token-1",
                    token_type = "Bearer",
                    expires_in = 900,
                    refresh_token = "refresh-token-1",
                    id_token = idToken,
                });
                return Task.FromResult(Json(HttpStatusCode.OK, body));
            }

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
        }

        private static string DiscoveryJson()
        {
            string origin = BaseUrl.ToString().TrimEnd('/');
            return JsonSerializer.Serialize(new
            {
                issuer = origin,
                authorization_endpoint = $"{origin}/oauth2/authorize",
                token_endpoint = $"{origin}/oauth2/token",
                userinfo_endpoint = $"{origin}/oauth2/userinfo",
                jwks_uri = $"{origin}/oauth2/jwks",
                revocation_endpoint = $"{origin}/oauth2/revoke",
                introspection_endpoint = $"{origin}/oauth2/introspect",
                response_types_supported = ArrCode,
                subject_types_supported = ArrPublic,
                id_token_signing_alg_values_supported = ArrEddsa,
                scopes_supported = ArrOpenid,
                token_endpoint_auth_methods_supported = ArrClientSecretPost,
                claims_supported = ArrSub,
                grant_types_supported = ArrAuthorizationCode,
            });
        }

        private static HttpResponseMessage Json(HttpStatusCode status, string json) =>
            new(status) { Content = new StringContent(json, Encoding.UTF8, "application/json") };
    }
}
