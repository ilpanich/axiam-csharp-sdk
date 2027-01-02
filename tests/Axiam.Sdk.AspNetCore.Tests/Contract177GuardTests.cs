using System.Net;
using System.Text;
using System.Text.Json;
using Axiam.Sdk.AspNetCore.Tests.Fixtures;
using Axiam.Sdk.Options;
using Axiam.Sdk.Tests.Conformance;
using Axiam.Sdk.Tests.Fixtures;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.ApplicationParts;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Xunit;

namespace Axiam.Sdk.AspNetCore.Tests;

// CONTRACT.md §11.2 rule 14: guards on a base class and on an overridden method.

[AxiamAccess("read", "docs")]
[Authorize(Roles = "admin")]
public abstract class GuardedBaseController : ControllerBase
{
}

public abstract class MiddleController : GuardedBaseController
{
}

[Route("inherited/{id}")]
public sealed class InheritingController : MiddleController
{
    [HttpGet]
    public string Get() => "ok";
}

public abstract class GuardedMethodController : ControllerBase
{
    [HttpGet]
    [AxiamAccess("read", "docs")]
    public virtual string Get() => "base";
}

[Route("overridden/{id}")]
public sealed class OverridingController : GuardedMethodController
{
    public override string Get() => "ok";
}

/// <summary>CONTRACT.md 1.77: inherited guards, <c>guard_input</c> (§11.2 rule 16) and the wire method (§3).</summary>
public sealed class Contract177GuardTests
{
    private const string Tenant = "acme";
    private static readonly Uri BaseUrl = new("https://axiam.test");
    private readonly JwksFixture _fixture = new();

    private sealed class Server(string jwks) : HttpMessageHandler
    {
        public bool Allow = true;

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            string body = request.RequestUri!.AbsolutePath == "/api/v1/authz/check"
                ? Allow ? """{"allowed":true}""" : """{"allowed":false,"reason_code":"no_grant"}"""
                : jwks;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, "application/json") });
        }
    }

    private async Task<IHost> StartAsync(Server server, Action<IApplicationBuilder>? before = null)
    {
        AxiamClient client = AxiamClient.CreateForTesting(
            BaseUrl, Tenant, new AxiamClientOptions { BaseUrl = BaseUrl, TenantId = Tenant }, server).SignedIn();
        return await new HostBuilder().ConfigureWebHost(web =>
        {
            web.UseTestServer();
            web.ConfigureServices(services =>
            {
                services.AddSingleton(client);
                services.AddControllers().ConfigureApplicationPartManager(
                    parts => parts.ApplicationParts.Add(new AssemblyPart(typeof(Contract177GuardTests).Assembly)));
                services.AddAxiamAspNetCore(o =>
                {
                    o.BaseUrl = BaseUrl;
                    o.DefaultTenantId = Tenant;
                    o.ExpectedAudience = "axiam:user";
                });
            });
            web.Configure(app =>
            {
                before?.Invoke(app);
                app.UseRouting();
                app.UseMiddleware<AxiamAuthMiddleware>();
                app.UseAuthorization();
                app.UseEndpoints(e =>
                {
                    e.MapControllers();
                    e.MapGet("/docs/{id}", [AxiamAccess("read", "docs")] () => "ok");
                    e.MapPost("/write", [Authorize] () => "ok");
                    e.MapGet("/write", [Authorize] () => "ok");
                });
            });
        }).StartAsync();
    }

    private string Token(params string[] roles) => _fixture.SignIdToken(new Dictionary<string, object?>
    {
        ["sub"] = Guid.NewGuid().ToString(),
        ["tenant_id"] = Tenant,
        ["aud"] = "axiam:user",
        ["exp"] = DateTimeOffset.UtcNow.AddMinutes(5).ToUnixTimeSeconds(),
        ["roles"] = roles,
    });

    [Theory]
    [InlineData("inherited", "admin", true, HttpStatusCode.OK)]
    [InlineData("inherited", "reader", true, HttpStatusCode.Forbidden)]
    [InlineData("inherited", "admin", false, HttpStatusCode.Forbidden)]
    [InlineData("overridden", "admin", true, HttpStatusCode.OK)]
    [InlineData("overridden", "admin", false, HttpStatusCode.Forbidden)]
    public async Task AGuardOnABaseTypeOrMethodHolds(string route, string role, bool allow, HttpStatusCode expected)
    {
        using IHost host = await StartAsync(new Server(_fixture.BuildJwksDocument()) { Allow = allow });
        HttpClient http = host.GetTestClient();
        var request = new HttpRequestMessage(HttpMethod.Get, $"/{route}/{Guid.NewGuid()}");

        Assert.Equal(HttpStatusCode.Unauthorized, (await http.GetAsync($"/{route}/{Guid.NewGuid()}")).StatusCode);

        request.Headers.Authorization = new("Bearer", Token(role));
        Assert.Equal(expected, (await http.SendAsync(request)).StatusCode);
    }

    public static TheoryData<string> GuardInputCases => Vectors.Names("guard_input");

    [Theory]
    [MemberData(nameof(GuardInputCases))]
    public async Task GuardInput(string name)
    {
        JsonElement c = Vectors.Case("guard_input", name);

        // One character per byte: what a server that accepts any header byte hands on.
        string value = Encoding.Latin1.GetString(Convert.FromBase64String(c.GetProperty("value_b64").GetString()!));
        string where = c.GetProperty("where").GetString()!;
        string token = Token("admin");
        using IHost host = await StartAsync(new Server(_fixture.BuildJwksDocument()));

        HttpContext response = await host.GetTestServer().SendAsync(context =>
        {
            context.Request.Method = "GET";
            context.Request.Scheme = "https";
            context.Request.Path = "/docs/" + (where == "resource_id" ? value : Guid.NewGuid().ToString());
            switch (where)
            {
                case "bearer_token":
                    context.Request.Headers.Authorization = "Bearer " + value;
                    break;
                case "session_cookie":
                    context.Request.Headers.Cookie = "axiam_access=" + value;
                    break;
                case "resource_id":
                    context.Request.Headers.Authorization = "Bearer " + token;
                    break;
                default:
                    Assert.Fail($"unknown where value {where}");
                    break;
            }
        });

        Assert.Equal(c.GetProperty("status").GetInt32(), response.Response.StatusCode);
        using JsonDocument body = await JsonDocument.ParseAsync(response.Response.Body);
        Assert.Equal(c.GetProperty("error").GetString(), body.RootElement.GetProperty("error").GetString());
    }

    [Theory]
    [InlineData("https://api.example.test/.well-known/oauth-protected-resource", true)]
    [InlineData("https://api.example.test/.well-known/oauth-protected-resource/mcp", true)]
    [InlineData("https://api.example.test/.well-known/oauth-protected-resources", false)]
    [InlineData("https://api.example.test/write", false)]
    public async Task OnlyAWellKnownMetadataPathIsExempt(string url, bool exempt)
    {
        var options = Microsoft.Extensions.Options.Options.Create(new AxiamOptions
        {
            BaseUrl = BaseUrl,
            DefaultTenantId = Tenant,
            ResourceMetadataUrl = url,
            ExpectedAudience = "https://api.example.test",
        });
        AxiamClient client = AxiamClient.CreateForTesting(
            BaseUrl, Tenant, new AxiamClientOptions { BaseUrl = BaseUrl, TenantId = Tenant }, new Server(_fixture.BuildJwksDocument()));
        var context = new DefaultHttpContext { RequestServices = new ServiceCollection().BuildServiceProvider() };
        context.Request.Method = "GET";
        context.Request.Path = new Uri(url).AbsolutePath;
        context.Request.Headers.Authorization = "Bearer not-a-token";
        bool passed = false;

        await new AxiamAuthMiddleware(_ => { passed = true; return Task.CompletedTask; }, options)
            .InvokeAsync(context, client, options);

        Assert.Equal(exempt, passed);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AnOverriddenMethodNeverMakesARequestSafe(bool formField)
    {
        using IHost host = await StartAsync(
            new Server(_fixture.BuildJwksDocument()),
            app => app.UseHttpMethodOverride(new HttpMethodOverrideOptions { FormFieldName = formField ? "_method" : null! }));
        var request = new HttpRequestMessage(HttpMethod.Post, "/write");
        request.Headers.Add("Cookie", "axiam_access=" + Token("admin"));
        if (formField)
        {
            request.Content = new FormUrlEncodedContent([new("_method", "GET")]);
        }
        else
        {
            request.Headers.Add("X-HTTP-Method-Override", "GET");
        }

        Assert.Equal(HttpStatusCode.Forbidden, (await host.GetTestClient().SendAsync(request)).StatusCode);
    }
}
