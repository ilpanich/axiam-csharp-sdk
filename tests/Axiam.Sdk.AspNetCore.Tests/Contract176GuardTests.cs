using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Axiam.Sdk.AspNetCore.Tests.Fixtures;
using Axiam.Sdk.Options;
using Axiam.Sdk.Tests.Fixtures;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Org.BouncyCastle.Crypto.Signers;
using Xunit;

namespace Axiam.Sdk.AspNetCore.Tests;

/// <summary>CONTRACT.md 1.76 on the ASP.NET Core guard: a JWKS with two keys (&#167;12.4 rule 2), one generic
/// <c>401</c> and a trace for the operator.</summary>
public sealed class Contract176GuardTests
{
    private const string Tenant = "acme";
    private const string Generic = "invalid or expired token";
    private static readonly Uri BaseUrl = new("https://axiam.test");
    private readonly JwksFixture _first = new();
    private readonly JwksFixture _second = new();

    private sealed class Jwks(string? body) : HttpMessageHandler
    {
        public int Fetches;

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref Fetches);
            return Task.FromResult(body is null
                ? new HttpResponseMessage(HttpStatusCode.ServiceUnavailable)
                : new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, "application/json") });
        }
    }

    private sealed class Records : ILoggerProvider, ILogger
    {
        public ConcurrentQueue<(LogLevel Level, string Category, string Text)> Entries { get; private init; } = new();

        private string _category = string.Empty;

        public ILogger CreateLogger(string categoryName) => new Records { _category = categoryName, Entries = Entries };

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            if (_category.StartsWith("Axiam", StringComparison.Ordinal))
            {
                Entries.Enqueue((logLevel, _category, formatter(state, exception) + exception));
            }
        }

        public void Dispose()
        {
        }
    }

    private string TwoKeys()
    {
        static JsonElement Key(JwksFixture f) => JsonDocument.Parse(f.BuildJwksDocument()).RootElement.GetProperty("keys")[0];
        return JsonSerializer.Serialize(new { keys = new[] { Key(_first), Key(_second) } });
    }

    private static string Token(JwksFixture signer, string? subject = "user-1", object? roles = null)
    {
        static string Part(object value) =>
            Convert.ToBase64String(JsonSerializer.SerializeToUtf8Bytes(value)).TrimEnd('=').Replace('+', '-').Replace('/', '_');

        var claims = new Dictionary<string, object> { ["tenant_id"] = Tenant, ["exp"] = DateTimeOffset.UtcNow.AddMinutes(5).ToUnixTimeSeconds() };
        if (subject is not null)
        {
            claims["sub"] = subject;
        }

        if (roles is not null)
        {
            claims["roles"] = roles;
        }

        string signed = $"{Part(new { alg = "EdDSA", kid = signer.Kid, typ = "at+jwt" })}.{Part(claims)}";
        var ed = new Ed25519Signer();
        ed.Init(forSigning: true, signer.PrivateKey);
        byte[] input = Encoding.ASCII.GetBytes(signed);
        ed.BlockUpdate(input, 0, input.Length);
        return $"{signed}.{Convert.ToBase64String(ed.GenerateSignature()).TrimEnd('=').Replace('+', '-').Replace('/', '_')}";
    }

    private static Task<IHost> StartAsync(Jwks jwks, Records records, string tenant = Tenant)
    {
        AxiamClient client = AxiamClient.CreateForTesting(
            BaseUrl, Tenant, new AxiamClientOptions { BaseUrl = BaseUrl, TenantId = Tenant }, jwks);
        return new HostBuilder()
            .ConfigureLogging(logging => logging.ClearProviders().SetMinimumLevel(LogLevel.Debug).AddProvider(records))
            .ConfigureWebHost(web =>
            {
                web.UseTestServer();
                web.ConfigureServices(services =>
                {
                    services.AddRouting();
                    services.AddSingleton(client);
                    services.AddAxiamAspNetCore(o =>
                    {
                        o.BaseUrl = BaseUrl;
                        o.DefaultTenantId = tenant;
                        o.ExpectedAudience = null;
                        o.AcceptAnyTenantAudience = true;
                    });
                });
                web.Configure(app =>
                {
                    app.UseRouting();
                    app.UseMiddleware<AxiamAuthMiddleware>();
                    app.UseAuthorization();
                    app.UseEndpoints(e => e.MapGet("/me", () => "ok").RequireAuthorization());
                });
            }).StartAsync();
    }

    private static async Task<(HttpStatusCode Status, string Body)> GetAsync(IHost host, string token, string? tenantHeader = null)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, "/me");
        if (tenantHeader is not null)
        {
            request.Headers.Add("X-Tenant-ID", tenantHeader);
        }

        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        using HttpResponseMessage response = await host.GetTestClient().SendAsync(request);
        return (response.StatusCode, await response.Content.ReadAsStringAsync());
    }

    private static string Message(string body) => JsonDocument.Parse(body).RootElement.GetProperty("message").GetString()!;

    [Fact]
    public async Task EveryListedKeyVerifiesAndAnUnlistedKeyIsRefused()
    {
        var jwks = new Jwks(TwoKeys());
        using IHost host = await StartAsync(jwks, new Records());

        Assert.Equal(HttpStatusCode.OK, (await GetAsync(host, Token(_second))).Status);
        Assert.Equal(HttpStatusCode.OK, (await GetAsync(host, Token(_first))).Status);
        int held = jwks.Fetches;
        Assert.Equal(HttpStatusCode.Unauthorized, (await GetAsync(host, Token(new JwksFixture()))).Status);
        Assert.Equal(HttpStatusCode.Unauthorized, (await GetAsync(host, Token(new JwksFixture()))).Status);

        Assert.Equal(1, held);
        Assert.InRange(jwks.Fetches - held, 0, 1);
    }

    [Theory]
    [InlineData("acme", null)]
    [InlineData("", "user-1")]
    public async Task ARefusalCarriesTheOneGenericText(string tenant, string? subject)
    {
        var records = new Records();
        using IHost host = await StartAsync(new Jwks(TwoKeys()), records, tenant);

        (HttpStatusCode status, string body) = await GetAsync(host, Token(_first, subject));

        Assert.Equal(HttpStatusCode.Unauthorized, status);
        Assert.Equal(Generic, Message(body));
        Assert.NotEmpty(records.Entries);
    }

    [Theory]
    [InlineData(Tenant, HttpStatusCode.OK)]
    [InlineData("another-tenant", HttpStatusCode.Unauthorized)]
    public async Task TheTenantHeaderMayOnlyNarrowToTheTokensOwnTenant(string header, HttpStatusCode expected)
    {
        var records = new Records();
        using IHost host = await StartAsync(new Jwks(TwoKeys()), records);

        (HttpStatusCode status, string body) = await GetAsync(host, Token(_first), header);

        Assert.Equal(expected, status);
        if (expected == HttpStatusCode.Unauthorized)
        {
            Assert.Equal(Generic, Message(body));
            Assert.Contains("X-Tenant-ID", Assert.Single(records.Entries).Text, StringComparison.Ordinal);
        }
    }

    /// <summary>A signed token the guard cannot turn into a principal is refused, never let through.</summary>
    [Fact]
    public async Task ASignedTokenWithARoleThatIsNoTextIsRefused()
    {
        var records = new Records();
        using IHost host = await StartAsync(new Jwks(TwoKeys()), records);

        (HttpStatusCode status, string body) = await GetAsync(host, Token(_first, roles: new object[] { 7 }));

        Assert.Equal(HttpStatusCode.Unauthorized, status);
        Assert.Equal(Generic, Message(body));
        Assert.Contains("InvalidOperationException", Assert.Single(records.Entries).Text, StringComparison.Ordinal);
    }

    /// <summary>The trace is optional: a host without a logger factory gets the same refusal.</summary>
    [Fact]
    public async Task AHostWithoutLoggingGetsTheSameRefusal()
    {
        using AxiamClient client = AxiamClient.CreateForTesting(
            BaseUrl, Tenant, new AxiamClientOptions { BaseUrl = BaseUrl, TenantId = Tenant }, new Jwks(TwoKeys()));
        IOptions<AxiamOptions> options = Microsoft.Extensions.Options.Options.Create(new AxiamOptions
        {
            BaseUrl = BaseUrl,
            DefaultTenantId = Tenant,
            AcceptAnyTenantAudience = true,
        });
        bool passed = false;
        var guard = new AxiamAuthMiddleware(_ => { passed = true; return Task.CompletedTask; }, options);
        using ServiceProvider none = new ServiceCollection().BuildServiceProvider();
        var context = new DefaultHttpContext { RequestServices = none };
        context.Request.Headers.Authorization = $"Bearer {Token(new JwksFixture())}";
        context.Response.Body = new MemoryStream();

        await guard.InvokeAsync(context, client, options);

        Assert.False(passed);
        Assert.Equal(StatusCodes.Status401Unauthorized, context.Response.StatusCode);
        Assert.Equal(Generic, Message(Encoding.UTF8.GetString(((MemoryStream)context.Response.Body).ToArray())));
    }

    [Theory]
    [InlineData(true, LogLevel.Warning)]
    [InlineData(false, LogLevel.Debug)]
    public async Task ARefusedTokenLeavesATraceWithoutTheToken(bool keysUnavailable, LogLevel level)
    {
        var records = new Records();
        using IHost host = await StartAsync(new Jwks(keysUnavailable ? null : TwoKeys()), records);
        string token = Token(keysUnavailable ? _first : new JwksFixture());

        (_, string body) = await GetAsync(host, token);

        Assert.Equal(Generic, Message(body));
        var entry = Assert.Single(records.Entries);
        Assert.Equal(level, entry.Level);
        Assert.DoesNotContain(token.Split('.')[2], entry.Text, StringComparison.Ordinal);
    }
}
