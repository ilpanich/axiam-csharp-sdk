using Axiam.Sdk.Tests.Fixtures;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using Axiam.Sdk.AspNetCore.Tests.Fixtures;
using Axiam.Sdk.Management;
using Axiam.Sdk.Options;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Options;
using Xunit;

namespace Axiam.Sdk.AspNetCore.Tests;

/// <summary>
/// CONTRACT.md (1.75) &#167;10.1 "Rule 6 at start-up", rule 14 and &#167;11.2 rule 12, on the
/// ASP.NET Core guard.
/// </summary>
public sealed class Contract175GuardTests
{
    private const string Tenant = "acme";
    private static readonly Uri BaseUrl = new("https://axiam.test");
    private static readonly Guid Resource = Guid.NewGuid();
    private readonly JwksFixture _fixture = new();
    private readonly Server _server;

    public Contract175GuardTests() => _server = new Server(_fixture.BuildJwksDocument());

    private sealed class Server(string jwks) : HttpMessageHandler
    {
        public int Checks;
        public bool Allow = true;
        public string? LastCheck;

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            string body = jwks;
            if (request.RequestUri!.AbsolutePath == "/api/v1/authz/check")
            {
                Interlocked.Increment(ref Checks);
                LastCheck = request.Content!.ReadAsStringAsync(cancellationToken).GetAwaiter().GetResult();
                body = Allow ? """{"allowed":true}""" : """{"allowed":false,"reason_code":"no_grant"}""";
            }

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, "application/json") });
        }
    }

    private Task<IHost> StartAsync(Action<AxiamOptions> configure)
    {
        AxiamClient client = AxiamClient.CreateForTesting(
            BaseUrl, Tenant, new AxiamClientOptions { BaseUrl = BaseUrl, TenantId = Tenant }, _server).SignedIn();
        return new HostBuilder().ConfigureWebHost(web =>
        {
            web.UseTestServer();
            web.ConfigureServices(services =>
            {
                services.AddRouting();
                services.AddSingleton(client);
                services.AddAxiamAspNetCore(o =>
                {
                    o.BaseUrl = BaseUrl;
                    o.DefaultTenantId = Tenant;
                    configure(o);
                });
            });
            web.Configure(app =>
            {
                app.UseRouting();
                app.UseMiddleware<AxiamAuthMiddleware>();
                app.UseAuthorization();
                app.UseEndpoints(e =>
                {
                    e.MapGet("/me", (HttpContext c) =>
                        c.User.GetAxiamPermissions() is { } listed ? $"rpt:{listed.Count}" : "user").RequireAuthorization();
                    e.MapGet("/docs/{id}", [AxiamAccess("read", "docs", ResourceRouteParam = "id")] () => "ok");
                    e.MapGet("/admin", () => "ok").RequireAuthorization(new AuthorizeAttribute { Roles = "admin" });
                });
            });
        }).StartAsync();
    }

    /// <summary>
    /// &#167;11.2 rule 13: the question is about the principal the handler is asked about, never another. A
    /// principal the middleware did not verify is refused without a call.
    /// </summary>
    [Fact]
    public async Task TheHandlerAsksAboutThePrincipalItIsGiven_AndNotAtAllWithoutOne()
    {
        using IHost host = await StartAsync(o => o.ExpectedAudience = "axiam:user");
        var handler = new AxiamPolicyHandler(
            host.Services.GetRequiredService<AxiamClient>(), host.Services.GetRequiredService<IOptions<AxiamOptions>>());
        IAuthorizationService authorization = host.Services.GetRequiredService<IAuthorizationService>();
        var request = new DefaultHttpContext { RequestServices = host.Services };
        request.Request.Method = "GET";
        request.Request.RouteValues["id"] = Resource.ToString();
        request.Request.Headers.Authorization = "Bearer " + Token();
        IOptions<AxiamOptions> options = host.Services.GetRequiredService<IOptions<AxiamOptions>>();
        await new AxiamAuthMiddleware(_ => Task.CompletedTask, options)
            .InvokeAsync(request, host.Services.GetRequiredService<AxiamClient>(), options);
        var requirement = new AxiamRequirement("docs", "read");

        Assert.True((await authorization.AuthorizeAsync(request.User, request, requirement)).Succeeded);
        Assert.Contains($"\"subject_id\":\"{request.User.FindFirst("user_id")!.Value}\"", _server.LastCheck, StringComparison.Ordinal);

        int checks = _server.Checks;
        Assert.False((await authorization.AuthorizeAsync(Principal(Guid.NewGuid()), request, requirement)).Succeeded);
        Assert.False((await authorization.AuthorizeAsync(new ClaimsPrincipal(new ClaimsIdentity("cookie")), request, requirement)).Succeeded);
        var emptySubject = new ClaimsPrincipal(new ClaimsIdentity([new Claim("user_id", "")], "Axiam"));
        Assert.False((await authorization.AuthorizeAsync(emptySubject, request, requirement)).Succeeded);
        Assert.Equal(checks, _server.Checks);
        Assert.NotNull(handler);
    }

    private static ClaimsPrincipal Principal(Guid user) =>
        new(new ClaimsIdentity([new Claim("user_id", user.ToString())], "Axiam"));

    /// <summary>The middleware sets the identity of the request; the application's own cookie sign-in is left as it was.</summary>
    [Fact]
    public async Task AnAxiamTokenDoesNotChangeTheApplicationsOwnSignIn()
    {
        AxiamClient client = AxiamClient.CreateForTesting(
            BaseUrl, Tenant, new AxiamClientOptions { BaseUrl = BaseUrl, TenantId = Tenant }, _server).SignedIn();
        using IHost host = await new HostBuilder().ConfigureWebHost(web =>
        {
            web.UseTestServer();
            web.ConfigureServices(services =>
            {
                services.AddRouting();
                services.AddSingleton(client);
                services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme).AddCookie();
                services.AddAxiam(o =>
                {
                    o.BaseUrl = BaseUrl;
                    o.DefaultTenantId = Tenant;
                    o.ExpectedAudience = "axiam:user";
                });
            });
            web.Configure(app =>
            {
                app.UseRouting();
                app.UseAuthentication();
                app.UseMiddleware<AxiamAuthMiddleware>();
                app.UseEndpoints(e =>
                {
                    e.MapGet("/login", (HttpContext c) => c.SignInAsync(Principal(Guid.Empty)));
                    e.MapGet("/who", (HttpContext c) => c.User.FindFirst("user_id")?.Value ?? "nobody");
                });
            });
        }).StartAsync();
        HttpClient http = host.GetTestClient();
        string cookie = (await http.GetAsync("/login")).Headers.GetValues("Set-Cookie").First().Split(';')[0];
        http.DefaultRequestHeaders.Add("Cookie", cookie);

        http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", Token());
        HttpResponseMessage withToken = await http.GetAsync("/who");
        Assert.NotEqual(Guid.Empty.ToString(), await withToken.Content.ReadAsStringAsync());
        Assert.False(withToken.Headers.Contains("Set-Cookie"));

        http.DefaultRequestHeaders.Authorization = null;
        Assert.Equal(Guid.Empty.ToString(), await http.GetStringAsync("/who"));
    }

    /// <summary>A blank member in a configuration file leaves the list unconfigured: the binder must not drop it.</summary>
    [Theory]
    [InlineData("""["axiam:user", ""]""")]
    [InlineData("""["axiam:user", null]""")]
    [InlineData("""[""]""")]
    public async Task ABlankAudienceInASettingsFileDoesNotStartAGuard(string list)
    {
        IConfigurationRoot configuration = new ConfigurationBuilder()
            .AddJsonStream(new MemoryStream(Encoding.UTF8.GetBytes("{\"Axiam\":{\"ExpectedAudiences\":" + list + "}}")))
            .Build();
        await Assert.ThrowsAsync<ValidationError>(() => StartAsync(o => configuration.GetSection("Axiam").Bind(o)));
    }

    private string Token(string? audience = "axiam:user", object? permissions = null, bool rpt = false, string tenant = Tenant, int minutes = 5)
    {
        var claims = new Dictionary<string, object?>
        {
            ["sub"] = Guid.NewGuid().ToString(),
            ["tenant_id"] = tenant,
            ["aud"] = audience,
            ["exp"] = DateTimeOffset.UtcNow.AddMinutes(minutes).ToUnixTimeSeconds(),
            ["roles"] = new[] { "admin" },
            ["scope"] = "admin",
        };
        if (rpt)
        {
            claims["permissions"] = permissions;
        }

        return _fixture.SignIdToken(claims);
    }

    private static async Task<HttpResponseMessage> GetAsync(IHost host, string path, string token)
    {
        HttpClient http = host.GetTestClient();
        http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return await http.GetAsync(path);
    }

    private static object[] Listing(Guid resource, string action = "docs:read", int minutes = 5) =>
    [
        new { resource_id = resource.ToString(), resource_scopes = new[] { action }, exp = DateTimeOffset.UtcNow.AddMinutes(minutes).ToUnixTimeSeconds() },
    ];

    public static TheoryData<string?, string[]?> Unconfigured => new()
    {
        { null, null },
        { "", null },
        { "  ", null },
        { null, [] },
        { null, [""] },
        { null, ["axiam:user", " "] },
    };

    [Theory]
    [MemberData(nameof(Unconfigured))]
    public async Task AGuardWithoutAnAudienceDoesNotStart_AndNamesBothOptions(string? one, string[]? many)
    {
        ValidationError refused = await Assert.ThrowsAsync<ValidationError>(() => StartAsync(o =>
        {
            o.ExpectedAudience = one;
            o.ExpectedAudiences = many;
        }));
        Assert.Contains("ExpectedAudience", refused.Message, StringComparison.Ordinal);
        Assert.Contains("AcceptAnyTenantAudience", refused.Message, StringComparison.Ordinal);
        Assert.Contains("axiam:m2m", refused.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ContradictoryAudienceSettingsDoNotStart()
    {
        await Assert.ThrowsAsync<ValidationError>(() => StartAsync(o =>
        {
            o.ExpectedAudience = "axiam:user";
            o.AcceptAnyTenantAudience = true;
        }));
        await Assert.ThrowsAsync<ValidationError>(() => StartAsync(o =>
        {
            o.ExpectedAudience = "axiam:user";
            o.ExpectedAudiences = ["axiam:m2m"];
        }));
        await Assert.ThrowsAsync<ValidationError>(() => StartAsync(o =>
        {
            o.AcceptAnyTenantAudience = true;
            o.ResourceMetadataUrl = "https://rs.example.com/.well-known/oauth-protected-resource";
        }));
        await Assert.ThrowsAsync<ValidationError>(() => StartAsync(o =>
        {
            o.ExpectedAudiences = ["https://rs.example.com", "axiam:user"];
            o.ResourceMetadataUrl = "https://rs.example.com/.well-known/oauth-protected-resource";
        }));
    }

    [Fact]
    public async Task TheAudiencesBindFromConfiguration()
    {
        using IHost host = await StartAsync(o => o.ExpectedAudiences = ["axiam:user", "axiam:m2m"]);
        Assert.Equal(HttpStatusCode.OK, (await GetAsync(host, "/me", Token("axiam:user"))).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await GetAsync(host, "/me", Token("axiam:m2m"))).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await GetAsync(host, "/me", Token("other"))).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await GetAsync(host, "/me", Token(audience: null))).StatusCode);
    }

    [Fact]
    public async Task TheOptOutAdmitsAnyAudienceAndNothingElse()
    {
        using IHost host = await StartAsync(o => o.AcceptAnyTenantAudience = true);
        Assert.Equal(HttpStatusCode.OK, (await GetAsync(host, "/me", Token("whatever"))).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await GetAsync(host, "/me", Token(tenant: "other"))).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await GetAsync(host, "/me", Token(minutes: -5))).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await GetAsync(host, "/me", Token(rpt: true, permissions: Listing(Resource)))).StatusCode);
    }

    public static TheoryData<object?, bool> Permissions => new()
    {
        { Listing(Resource), true },
        { Array.Empty<object>(), true },
        { null, false },
        { "read", false },
        { new object[] { "read" }, false },
        { new object[] { new { resource_id = "x", resource_scopes = new[] { "read" }, exp = 1 } }, false },
    };

    [Theory]
    [MemberData(nameof(Permissions))]
    public async Task APermissionTokenIsRefusedUnlessOptedIn_AndThenOnlyWhenWellFormed(object? permissions, bool wellFormed)
    {
        foreach (bool optOutOfAudience in new[] { false, true })
        {
            using IHost byDefault = await StartAsync(o =>
            {
                o.ExpectedAudience = optOutOfAudience ? null : "axiam:user";
                o.AcceptAnyTenantAudience = optOutOfAudience;
            });
            Assert.Equal(HttpStatusCode.Unauthorized, (await GetAsync(byDefault, "/me", Token(rpt: true, permissions: permissions))).StatusCode);
        }

        using IHost optedIn = await StartAsync(o =>
        {
            o.ExpectedAudience = "axiam:user";
            o.AcceptPermissionTokens = true;
        });
        HttpResponseMessage response = await GetAsync(optedIn, "/me", Token(rpt: true, permissions: permissions));
        Assert.Equal(wellFormed ? HttpStatusCode.OK : HttpStatusCode.Unauthorized, response.StatusCode);
        if (wellFormed)
        {
            Assert.StartsWith("rpt:", await response.Content.ReadAsStringAsync(), StringComparison.Ordinal);
        }

        // The opt-in does not satisfy the audience rule, and an ordinary identity says nothing of an RPT.
        Assert.Equal(HttpStatusCode.Unauthorized, (await GetAsync(optedIn, "/me", Token("other", permissions, rpt: true))).StatusCode);
        Assert.Equal("user", await (await GetAsync(optedIn, "/me", Token())).Content.ReadAsStringAsync());
    }

    [Theory]
    [InlineData(true, HttpStatusCode.OK)]
    [InlineData(false, HttpStatusCode.Forbidden)]
    public async Task AListedPermissionIsStillCheckedByTheServer_WhichAnswersFinally(bool allow, HttpStatusCode expected)
    {
        _server.Allow = allow;
        using IHost host = await StartAsync(o =>
        {
            o.ExpectedAudience = "axiam:user";
            o.AcceptPermissionTokens = true;
        });
        Assert.Equal(expected, (await GetAsync(host, $"/docs/{Resource}", Token(rpt: true, permissions: Listing(Resource)))).StatusCode);
        Assert.Equal(1, _server.Checks);
    }

    public static TheoryData<object[]> NotCovering => new()
    {
        Listing(Resource, "read"),
        Listing(Guid.NewGuid()),
        Listing(Resource, minutes: -5),
        Array.Empty<object>(),
    };

    [Theory]
    [MemberData(nameof(NotCovering))]
    public async Task AnUnlistedPermissionIsForbiddenWithoutAskingTheServer(object[] permissions)
    {
        using IHost host = await StartAsync(o =>
        {
            o.ExpectedAudience = "axiam:user";
            o.AcceptPermissionTokens = true;
        });
        Assert.Equal(HttpStatusCode.Forbidden, (await GetAsync(host, $"/docs/{Resource}", Token(rpt: true, permissions: permissions))).StatusCode);
        Assert.Equal(0, _server.Checks);
    }

    [Fact]
    public async Task ARoleGuardRefusesAPermissionToken_WhateverRolesItClaims()
    {
        using IHost host = await StartAsync(o =>
        {
            o.ExpectedAudience = "axiam:user";
            o.AcceptPermissionTokens = true;
        });
        Assert.Equal(HttpStatusCode.OK, (await GetAsync(host, "/admin", Token())).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await GetAsync(host, "/admin", Token(rpt: true, permissions: Listing(Resource)))).StatusCode);
    }
}
