using System.Security.Claims;
using Axiam.Sdk.AspNetCore;
using Examples.Shared;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;

// AspNetCoreSample (SC#3): a runnable ASP.NET Core 8+ web app demonstrating
// Axiam.Sdk.AspNetCore's middleware + ClaimsPrincipal injection (D-06/CONTRACT.md
// §10), the legacy policy-string authorization surface (D-08), the declarative
// [AxiamAccess(...)] attribute (CONTRACT.md §11), and "Login with AXIAM"
// (CONTRACT.md §12, MapAxiamOidcLogin). See README.md for how to run this
// against a live AXIAM server (manual-only per 21-VALIDATION.md) and what to
// observe: 401 without a token, 400/401/403/503 with an invalid/denied/
// unresolvable/unreachable check, 200 with a valid, authorized token; for the
// §12 endpoints, a redirect to AXIAM's authorization endpoint from
// /login/axiam, and either a redirect or a JSON summary from
// /login/axiam/callback once the IdP redirects back.
var builder = WebApplication.CreateBuilder(args);

Uri baseUrl = new(builder.Configuration["Axiam:BaseUrl"] ?? "https://localhost:8443");
// The tenant UUID, not its slug: a token's tenant_id claim is compared with it (CONTRACT.md §10.1 rule 4).
string tenantId = builder.Configuration["Axiam:TenantId"] ?? "00000000-0000-0000-0000-000000000000";

// The decisions are asked by the application's own service account, about the caller. Registered
// BEFORE AddAxiamAspNetCore, so this handler replaces the SDK's default one, which would use the
// shared client that never signs in. A sign-in that fails ends the program here, before it listens.
ServiceAccountSession serviceAccount = await ServiceAccountSession.SignInAsync(baseUrl, tenantId);
builder.Services.AddHostedService(_ => serviceAccount);
builder.Services.AddTransient<IAuthorizationHandler>(sp =>
    new AxiamPolicyHandler(serviceAccount.Current, sp.GetRequiredService<IOptions<AxiamOptions>>()));

// D-07: DI extensions + Options pattern. AddAxiamAspNetCore() registers the
// typed AxiamOptions + a single shared AxiamClient (also registers a
// MemoryOidcStateStore for the §12 endpoints below, CONTRACT.md §12.3 rule 1)
// AND additionally wires the D-08 policy-based authorization surface
// ([Authorize(Policy="resource:action")] -> client.CheckAccessAsync, 403 on
// deny).
builder.Services.AddAxiamAspNetCore(options =>
{
    options.BaseUrl = baseUrl;
    options.DefaultTenantId = tenantId;
    // Required (contract 1.75): the middleware does not start without an audience. "axiam:user"
    // serves people; a service that serves machines expects "axiam:m2m".
    options.ExpectedAudience = builder.Configuration["Axiam:Audience"] ?? "axiam:user";
    // CONTRACT.md §12.1: client_id is client CONFIGURATION, not a per-call
    // argument — required before OidcBegin/OidcExchangeAsync/etc. can be used.
    // OidcClientSecret is omitted here: the authorization-code + PKCE flow does
    // not require a confidential client.
    options.OidcClientId = builder.Configuration["Axiam:OidcClientId"] ?? "aspnetcore-sample";
});

// AFTER AddAxiamAspNetCore: AddControllers registers ASP.NET Core's own policy provider and result
// handler, and the SDK's are only added where none is registered yet.
builder.Services.AddControllers();

var app = builder.Build();

// CONTRACT.md §10 literal form — the contract-mandated middleware registration
// (D-06). Extracts the Authorization: Bearer header or the axiam_access cookie,
// verifies it via the shared AxiamClient's internal JwksVerifier, and sets
// HttpContext.User to a ClaimsPrincipal (user_id/tenant_id/roles) on success.
app.UseMiddleware<AxiamAuthMiddleware>();

app.UseAuthorization();

app.MapControllers();

// CONTRACT.md §12 "Login with AXIAM": wires the login-redirect
// (GET /login/axiam) and callback (GET /login/axiam/callback) endpoints. The
// caller owns what a session means (§12 leaves this to the application) —
// OnSuccessAsync is where this sample WOULD sign its own cookie/session; it
// only logs here to keep the example server-framework-agnostic about session
// storage.
app.MapAxiamOidcLogin("/login/axiam", "/login/axiam/callback", options =>
{
    options.RedirectUri = builder.Configuration["Axiam:OidcRedirectUri"]
        ?? "https://localhost:5001/login/axiam/callback";
    options.SuccessRedirect = "/api/me";
    options.OnSuccessAsync = (context, tokens, entry, cancellationToken) =>
    {
        string? sub = tokens.IdClaims?.Sub;
        Console.WriteLine($"OIDC login succeeded for sub={sub}; establish your OWN application session here.");
        return Task.CompletedTask;
    };
});

app.Run();

namespace AspNetCoreSample
{
    /// <summary>
    /// Demonstrates both SC#3 authorization halves against a live AXIAM server
    /// (manual-only run — see README.md):
    /// <list type="bullet">
    /// <item><description><c>GET /api/me</c> — <c>[Authorize]</c> only: proves the
    /// authentication half. No credential -&gt; 401 (framework's own authorization
    /// middleware, since <see cref="AxiamAuthMiddleware"/> passes an unauthenticated
    /// request through untouched); a valid, verified token -&gt; 200 with the
    /// injected <see cref="ClaimsPrincipal"/>'s claims echoed back.</description></item>
    /// <item><description><c>GET /api/documents/{id}</c> —
    /// <c>[Authorize(Policy="documents:read")]</c>: proves the D-08 authorization
    /// half. A valid token whose caller is denied the <c>documents:read</c> action
    /// by the AXIAM server's RBAC engine -&gt; 403 (<c>AuthzError</c>); a valid token
    /// whose caller is allowed -&gt; 200. Every check is a FRESH
    /// <c>CheckAccessAsync</c> call — never a client-side cache.</description></item>
    /// <item><description><c>GET /api/reports/{id}</c> —
    /// <c>[AxiamAccess("read", "documents")]</c>: the CONTRACT.md &#167;11 declarative
    /// equivalent of the endpoint above, same outcomes plus two additional ones the
    /// legacy policy-string form does not surface as cleanly: a missing/non-UUID
    /// <c>id</c> route value -&gt; 400 (<c>invalid_request</c>), and a transport
    /// failure while calling the authz endpoint -&gt; 503 (<c>authz_unavailable</c>,
    /// fail-closed).</description></item>
    /// </list>
    /// </summary>
    [ApiController]
    [Route("api")]
    public sealed class DocumentsController : ControllerBase
    {
        /// <summary>Authentication-only endpoint (SC#3 authn half).</summary>
        [HttpGet("me")]
        [Authorize]
        public IActionResult Me()
        {
            string? userId = User.FindFirst("user_id")?.Value;
            string? tenantId = User.FindFirst("tenant_id")?.Value;
            IEnumerable<string> roles = User.FindAll(ClaimTypes.Role).Select(c => c.Value);
            return Ok(new { userId, tenantId, roles });
        }

        /// <summary>Policy-based authorization endpoint (SC#3/D-08 authz half) —
        /// routes through <see cref="AxiamPolicyHandler"/> to a fresh
        /// <c>CheckAccessAsync("documents:read", ...)</c> call. Kept as the legacy
        /// <c>"resource:action"</c> policy-string form alongside
        /// <see cref="GetReport(Guid)"/>'s declarative <see cref="AxiamAccessAttribute"/>
        /// form below — both are fully supported (CONTRACT.md &#167;11).</summary>
        [HttpGet("documents/{id:guid}")]
        [Authorize(Policy = "documents:read")]
        public IActionResult GetDocument(Guid id) => Ok(new { id, status = "ok" });

        /// <summary>
        /// Declarative CONTRACT.md &#167;11 authorization endpoint —
        /// <c>[AxiamAccess("read", "documents")]</c> is sugar over the same
        /// <see cref="AxiamPolicyHandler"/>/fresh <c>CheckAccessAsync</c> call as
        /// <see cref="GetDocument(Guid)"/> above, resolving the resource id from the
        /// default <c>"id"</c> route value. A denied caller gets 403
        /// (<c>authorization_denied</c>); a missing/non-UUID <c>id</c> route value gets
        /// 400 (<c>invalid_request</c>); an authz-endpoint transport failure gets 503
        /// (<c>authz_unavailable</c>, fail-closed).
        /// </summary>
        [HttpGet("reports/{id:guid}")]
        [AxiamAccess("read", "documents")]
        public IActionResult GetReport(Guid id) => Ok(new { id, status = "ok" });
    }
}
