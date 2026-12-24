using Axiam.Sdk;
using Axiam.Sdk.AspNetCore;
using Axiam.Sdk.Auth.Oidc;
using Axiam.Sdk.Core;
using Axiam.Sdk.Options;
using Examples.Shared;
using Microsoft.AspNetCore.Authorization;
using Microsoft.Extensions.Options;

// UMA 2.0 (CONTRACT.md §20) — the RESOURCE-SERVER half of the example pair.
//
// The situation: this service holds invoices that belong to *users*, not to
// itself. When someone asks for one, the useful answer is not just "no" — it is
// "not with what you're carrying, and here is where to go and get better". That
// actionable refusal is what UMA adds over plain RBAC.
//
// What this shows, in order:
//
//   1. Mint a PAT — a client-credentials token carrying `uma_protection`.
//      §20.2 rule 1 requires a *client* token: a minted ticket is bound to the
//      client_id that minted it, so a user token cannot stand in.
//   2. Register the resource this service guards. The returned id IS the AXIAM
//      resource id — there is no parallel resource store to keep in sync.
//   3. Register a UmaChallenger, so a denied [Authorize(Policy=…)] carries
//      `WWW-Authenticate: UMA` with a fresh ticket.
//
// Its counterpart is examples/UmaClient, which consumes that header.
var builder = WebApplication.CreateBuilder(args);

Uri baseUrl = new(builder.Configuration["Axiam:BaseUrl"] ?? "https://localhost:8443");
// The tenant UUID, not its slug: tokens carry it, and the /oauth2 endpoints take it.
string tenantId = builder.Configuration["Axiam:TenantId"] ?? "00000000-0000-0000-0000-000000000000";
string clientId = builder.Configuration["Axiam:OidcClientId"] ?? "invoices-resource-server";
string clientSecret = builder.Configuration["Axiam:OidcClientSecret"] ?? "resource-server-secret";

// The decisions about a caller are asked by this service's own service account, holding
// authz:check_as (the PAT below is an OAuth2 client's token, which the check endpoint does not
// admit). Registered before AddAxiamAspNetCore, so it replaces the SDK's default handler.
ServiceAccountSession serviceAccount = await ServiceAccountSession.SignInAsync(baseUrl, tenantId);
builder.Services.AddHostedService(_ => serviceAccount);
builder.Services.AddTransient<IAuthorizationHandler>(sp => new AxiamPolicyHandler(
    serviceAccount.Current, sp.GetRequiredService<IOptions<AxiamOptions>>(), sp.GetService<UmaChallenger>()));

builder.Services.AddAxiamAspNetCore(options =>
{
    options.BaseUrl = baseUrl;
    options.DefaultTenantId = tenantId;
    options.ExpectedAudience = "axiam:user"; // an RPT's subject is the requesting party, a user
    // This is a UMA resource server, so it takes the RPT its own challenge leads to (off by
    // default, CONTRACT.md §10.1 rule 14). Such a token authorizes only what it lists: the
    // policy below requires the listed permission before asking the server.
    options.AcceptPermissionTokens = true;
    options.OidcClientId = clientId;
    // The Protection API needs a confidential client: the PAT below is a
    // client-credentials token, and that grant authenticates with the secret.
    options.OidcClientSecret = clientSecret;
});

// The bootstrap below needs a client before the host is built, so it constructs
// its own rather than resolving the DI singleton. Both point at the same server;
// only this one is used for registration and minting.
using var bootstrapClient = new AxiamClient(baseUrl, tenantId, new AxiamClientOptions
{
    BaseUrl = baseUrl,
    TenantId = tenantId,
    OidcClientId = clientId,
    OidcClientSecret = clientSecret,
});

// ---- 1. The PAT ----
//
// §20.2 rule 1: a client-credentials token carrying `uma_protection`. Not a user
// token, and not this client's ambient session — the SDK will not substitute
// either, and the Protection API would refuse them anyway.
OidcTokenSet session = await bootstrapClient
    .LoginClientCredentialsAsync(new LoginClientCredentialsParams { Scope = "uma_protection" })
    .ConfigureAwait(false);
Sensitive<string> pat = session.AccessToken;

// ---- 2. Registration ----
//
// Registering the same name twice creates two resources, so a real service
// registers once at provisioning time and stores the id, or reconciles by
// listing. Inline here because it is the step that shows the returned id is the
// AXIAM resource id.
ResourceSet registered = await bootstrapClient.UmaRegisterResourceAsync(
    pat,
    new ResourceSet(
        Name: "invoice-7",
        Type: "invoice",
        // The declared scopes are the allow-list the permission endpoint
        // validates a ticket request against. A resource registered with none
        // can never appear in a ticket.
        ResourceScopes: new[] { "invoices:read", "invoices:approve" })).ConfigureAwait(false);

// ---- 3. The challenger ----
//
// AsUri names where the caller should redeem the ticket. Read it from the
// discovery document rather than assembling it by hand — a deployment is free to
// move its endpoints, which is why §12.3 rule 6 forbids hardcoding them.
OidcConfiguration configuration = await bootstrapClient.OidcDiscoverAsync().ConfigureAwait(false);

// The load-bearing line. Without it this is an ordinary §11 policy handler and a
// denial is a bare 403; with it, the denial carries a ticket and the caller can
// act on it.
builder.Services.AddAxiamUmaChallenge(new UmaChallenger("invoices", configuration.Issuer, pat));

var app = builder.Build();

app.UseMiddleware<AxiamAuthMiddleware>();
app.UseAuthorization();

// Reached only when the engine allowed it — including honouring any deny rule,
// which UMA does not bypass: the ticket minted on a refusal asks for the same
// action this check just evaluated, so the same grants and denies apply to
// whatever RPT comes back.
app.MapGet("/invoices/{id:guid}", (Guid id) => Results.Json(new { id, total = "42.00", currency = "EUR" }))
   .RequireAuthorization("invoices:read");

// Behind a bare [Authorize] an RPT is admitted whatever it lists, so the handler looks itself.
app.MapGet("/me", (HttpContext context) => Results.Json(new
{
    permissionToken = context.User.GetAxiamPermissions() is not null,
    listed = context.User.GetAxiamPermissions()?.Count ?? 0,
})).RequireAuthorization();

Console.WriteLine($"registered invoice-7 as {registered.Id}");
Console.WriteLine($"try:  curl -i http://127.0.0.1:5081/invoices/{registered.Id}");

await app.RunAsync("http://127.0.0.1:5081").ConfigureAwait(false);
