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

    private Task<IHost> StartAsync(Action<AxiamOptions> configure)
    {
        AxiamClient client = AxiamClient.CreateForTesting(
            BaseUrl, Tenant, new AxiamClientOptions { BaseUrl = BaseUrl, TenantId = Tenant }, _server);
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
