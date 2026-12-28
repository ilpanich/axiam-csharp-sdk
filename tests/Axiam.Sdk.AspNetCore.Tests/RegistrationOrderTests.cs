using System.Net;
using System.Net.Http.Headers;
using System.Security.Claims;
using System.Text;
using Axiam.Sdk.AspNetCore.Tests.Fixtures;
using Axiam.Sdk.Options;
using Axiam.Sdk.Tests.Fixtures;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Policy;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Xunit;

namespace Axiam.Sdk.AspNetCore.Tests;

/// <summary>AXIAM's authorization services work whatever the order of registration, and keep the application's own.</summary>
public sealed class RegistrationOrderTests
{
    private const string Tenant = "acme";
    private static readonly Uri BaseUrl = new("https://axiam.test");
    private static readonly Guid Resource = Guid.NewGuid();
    private readonly JwksFixture _fixture = new();
    private readonly Server _server;

    public RegistrationOrderTests() => _server = new Server(_fixture.BuildJwksDocument());

    private sealed class Server(string jwks) : HttpMessageHandler
    {
        public int Checks;
        public bool Allow = true;

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            string body = jwks;
            if (request.RequestUri!.AbsolutePath == "/api/v1/authz/check")
            {
                Interlocked.Increment(ref Checks);
                body = Allow ? """{"allowed":true}""" : """{"allowed":false,"reason_code":"no_grant"}""";
            }

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, "application/json") });
        }
    }

    private AxiamClient Client(HttpMessageHandler server) => AxiamClient.CreateForTesting(
        BaseUrl, Tenant, new AxiamClientOptions { BaseUrl = BaseUrl, TenantId = Tenant }, server).SignedIn();

    private sealed class AppProvider(IOptions<AuthorizationOptions> options) : IAuthorizationPolicyProvider
    {
        private readonly DefaultAuthorizationPolicyProvider _defaults = new(options);

        public Task<AuthorizationPolicy> GetDefaultPolicyAsync() => _defaults.GetDefaultPolicyAsync();

        public Task<AuthorizationPolicy?> GetFallbackPolicyAsync() => _defaults.GetFallbackPolicyAsync();

        public Task<AuthorizationPolicy?> GetPolicyAsync(string policyName) => policyName is "app" or "shop:open"
            ? Task.FromResult<AuthorizationPolicy?>(new AuthorizationPolicyBuilder().RequireAssertion(_ => true).Build())
            : _defaults.GetPolicyAsync(policyName);
    }

    private sealed class AppResultHandler : IAuthorizationMiddlewareResultHandler
    {
        public Task HandleAsync(RequestDelegate next, HttpContext context, AuthorizationPolicy policy, PolicyAuthorizationResult result)
        {
            context.Response.Headers["X-App-Handler"] = "seen";
            if (result.Succeeded)
            {
                return next(context);
            }

            context.Response.StatusCode = StatusCodes.Status418ImATeapot;
            return Task.CompletedTask;
        }
    }

    private Task<IHost> StartAsync(Action<IServiceCollection>? before = null, Action<IServiceCollection>? after = null, int times = 1) =>
        new HostBuilder().ConfigureWebHost(web =>
        {
            web.UseTestServer();
            web.ConfigureServices(services =>
            {
                services.AddRouting();
                services.AddSingleton(Client(_server));
                before?.Invoke(services);
                for (int i = 0; i < times; i++)
                {
                    services.AddAxiamAspNetCore(o =>
                    {
                        o.BaseUrl = BaseUrl;
                        o.DefaultTenantId = Tenant;
                        o.ExpectedAudience = "axiam:user";
                    });
                }

                after?.Invoke(services);
            });
            web.Configure(app =>
            {
                app.UseRouting();
                app.UseMiddleware<AxiamAuthMiddleware>();
                app.UseAuthorization();
                app.UseEndpoints(e =>
                {
                    e.MapGet("/docs/{id}", [AxiamAccess("read", "docs")] () => "ok");
                    e.MapGet("/legacy/{id}", [Authorize(Policy = "docs:read")] () => "ok");
                    e.MapGet("/named", [Authorize(Policy = "shop:open")] () => "ok");
                    e.MapGet("/app", [Authorize(Policy = "app")] () => "ok");
                });
            });
        }).StartAsync();

    private string Token(string? issuer)
    {
        var claims = new Dictionary<string, object?>
        {
            ["sub"] = Guid.NewGuid().ToString(),
            ["tenant_id"] = Tenant,
            ["aud"] = "axiam:user",
            ["exp"] = DateTimeOffset.UtcNow.AddMinutes(5).ToUnixTimeSeconds(),
        };
        if (issuer is not null)
        {
            claims["iss"] = issuer;
        }

        return _fixture.SignIdToken(claims);
    }

    private async Task<HttpResponseMessage> GetAsync(IHost host, string path, string? issuer = null)
    {
        HttpClient http = host.GetTestClient();
        http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", Token(issuer));
        return await http.GetAsync(path);
    }

    private async Task AssertAxiamGuardsWork(IHost host, int checksPerRequest = 1)
    {
        _server.Allow = true;
        int before = _server.Checks;
        Assert.Equal(HttpStatusCode.OK, (await GetAsync(host, $"/docs/{Resource}")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await GetAsync(host, $"/legacy/{Resource}")).StatusCode);
        Assert.Equal(before + 2 * checksPerRequest, _server.Checks);
        _server.Allow = false;
        HttpResponseMessage denied = await GetAsync(host, $"/docs/{Resource}");
        Assert.Equal(HttpStatusCode.Forbidden, denied.StatusCode);
        Assert.Contains("authorization_denied", await denied.Content.ReadAsStringAsync(), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("AddControllers")]
    [InlineData("AddAuthorization")]
    public async Task TheOrderOfTheFrameworkRegistrationsDoesNotMatter(string first)
    {
        using IHost host = await StartAsync(before: s =>
        {
            if (first == "AddControllers")
            {
                s.AddControllers();
            }
            else
            {
                s.AddAuthorization();
            }
        }, times: 2);

        await AssertAxiamGuardsWork(host);
    }

    private sealed class OtherHandler : IAuthorizationHandler
    {
        public Task HandleAsync(AuthorizationHandlerContext context) => Task.CompletedTask;
    }

    [Fact]
    public async Task AnApplicationHandlerForSomethingElseDoesNotRemoveAxiams()
    {
        using IHost host = await StartAsync(before: s => s.AddSingleton<IAuthorizationHandler, OtherHandler>());

        await AssertAxiamGuardsWork(host);
    }

    /// <summary>An application's own <see cref="AxiamPolicyHandler"/> replaces the default one, registered either way round.</summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AnApplicationsOwnAxiamHandlerReplacesTheDefaultOne(bool first)
    {
        var own = new Server(_fixture.BuildJwksDocument());
        AxiamClient client = Client(own);
        void Register(IServiceCollection s) => s.AddTransient<IAuthorizationHandler>(
            sp => new AxiamPolicyHandler(client, sp.GetRequiredService<IOptions<AxiamOptions>>()));
        using IHost host = await StartAsync(before: first ? Register : null, after: first ? null : Register);

        Assert.Equal(HttpStatusCode.OK, (await GetAsync(host, $"/docs/{Resource}")).StatusCode);
        Assert.Equal(1, own.Checks);
        Assert.Equal(0, _server.Checks);
    }

    [Fact]
    public async Task AnApplicationsPolicyProviderIsKept()
    {
        using IHost host = await StartAsync(before: s => s.AddSingleton<IAuthorizationPolicyProvider, AppProvider>(), times: 2);

        Assert.Equal(HttpStatusCode.OK, (await GetAsync(host, "/app")).StatusCode);
        await AssertAxiamGuardsWork(host);
    }

    [Fact]
    public async Task APolicyTheApplicationRegisteredWinsOverASynthesizedOne()
    {
        using IHost byName = await StartAsync(after: s => s.AddAuthorization(o =>
            o.AddPolicy("shop:open", p => p.RequireAssertion(_ => true))));
        Assert.Equal(HttpStatusCode.OK, (await GetAsync(byName, "/named")).StatusCode);

        using IHost byProvider = await StartAsync(before: s => s.AddSingleton<IAuthorizationPolicyProvider, AppProvider>());
        Assert.Equal(HttpStatusCode.OK, (await GetAsync(byProvider, "/named")).StatusCode);

        Assert.Equal(0, _server.Checks);
    }

    [Fact]
    public async Task AnApplicationsResultHandlerIsKept_AndAxiamAnswersItsOwnDenials()
    {
        using IHost host = await StartAsync(before: s =>
        {
            s.AddSingleton<IAuthorizationMiddlewareResultHandler, AppResultHandler>();
            s.AddAuthorization(o => o.AddPolicy("app", p => p.RequireAssertion(_ => false)));
        });

        HttpResponseMessage own = await GetAsync(host, "/app");
        Assert.Equal((HttpStatusCode)418, own.StatusCode);
        await AssertAxiamGuardsWork(host);
        _server.Allow = true;
        Assert.True((await GetAsync(host, $"/docs/{Resource}")).Headers.Contains("X-App-Handler"));
    }

    /// <summary>The issuer the guard is configured with applies also to a client the application registered.</summary>
    [Fact]
    public async Task TheExpectedIssuerIsRequiredAlsoWithAnApplicationsOwnClient()
    {
        using IHost host = await StartAsync(after: s => s.Configure<AxiamOptions>(o => o.ExpectedIssuer = "https://issuer.test"));

        Assert.Equal(HttpStatusCode.Unauthorized, (await GetAsync(host, $"/docs/{Resource}")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await GetAsync(host, $"/docs/{Resource}", "https://other.test")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await GetAsync(host, $"/docs/{Resource}", "https://issuer.test")).StatusCode);
    }

    public static TheoryData<string> Unverified => new() { "claim-only", "other-request", "with-permissions" };

    /// <summary>
    /// The handler takes the user only from an identity AXIAM's middleware verified in this request: another
    /// scheme's <c>user_id</c> claim is not one, and there is then no call to the server (§11.2 rule 13).
    /// </summary>
    [Theory]
    [MemberData(nameof(Unverified))]
    public async Task APrincipalAxiamDidNotVerifyInThisRequestIsNeverAskedAbout(string kind)
    {
        using IHost host = await StartAsync();
        IAuthorizationService authorization = host.Services.GetRequiredService<IAuthorizationService>();
        var requirement = new AxiamRequirement("docs", "read");
        var request = new DefaultHttpContext();
        request.Request.RouteValues["id"] = Resource.ToString();
        ClaimsPrincipal principal = kind == "other-request"
            ? (await VerifiedAsync(host)).User
            : new ClaimsPrincipal(new ClaimsIdentity([new Claim("user_id", Guid.NewGuid().ToString())], "Cookies"));

        Assert.False((await authorization.AuthorizeAsync(principal, request, requirement)).Succeeded);
        if (kind == "with-permissions")
        {
            // Added beside a verified identity, it neither replaces the user nor stands in for the token's list.
            HttpContext verified = await VerifiedAsync(host);
            verified.User.AddIdentity((ClaimsIdentity)principal.Identity!);
            Assert.True((await authorization.AuthorizeAsync(verified.User, verified, requirement)).Succeeded);
            Assert.Equal(1, _server.Checks);
            return;
        }

        Assert.Equal(0, _server.Checks);
    }

    // A request the middleware has run on, with its principal copied as a framework would copy it.
    private async Task<HttpContext> VerifiedAsync(IHost host)
    {
        var context = new DefaultHttpContext { RequestServices = host.Services };
        context.Request.Method = "GET";
        context.Request.RouteValues["id"] = Resource.ToString();
        context.Request.Headers.Authorization = "Bearer " + Token(null);
        var middleware = new AxiamAuthMiddleware(_ => Task.CompletedTask, host.Services.GetRequiredService<IOptions<AxiamOptions>>());
        await middleware.InvokeAsync(
            context, host.Services.GetRequiredService<AxiamClient>(), host.Services.GetRequiredService<IOptions<AxiamOptions>>());
        context.User = context.User.Clone();
        return context;
    }
}
