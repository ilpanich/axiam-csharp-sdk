using System.Security.Claims;
using System.Text.Json;
using Axiam.Sdk.Auth;
using Axiam.Sdk.Auth.Oidc;

namespace Axiam.Sdk.AspNetCore;

/// <summary>What <see cref="AxiamAuthMiddleware"/>'s identity says beyond the framework's own claims.</summary>
public static class AxiamPrincipalExtensions
{
    /// <summary>The claim holding a UMA permission token's raw <c>permissions</c> array.</summary>
    internal const string PermissionsClaim = "axiam:permissions";

    /// <summary>
    /// The unexpired permissions of a request authenticated by a UMA permission token (RPT), which
    /// reaches the application only with <see cref="AxiamOptions.AcceptPermissionTokens"/> set
    /// (CONTRACT.md &#167;10.1 rule 14). <c>null</c> for any other request; an empty list for an RPT
    /// that grants nothing.
    /// </summary>
    /// <remarks>
    /// An endpoint behind a bare <c>[Authorize]</c> admits such a token whatever it lists, so its
    /// handler MUST check this value: the token authorizes only what is in it.
    /// <c>[AxiamAccess]</c> already does.
    /// </remarks>
    /// <param name="principal">The request's <c>HttpContext.User</c>.</param>
    public static IReadOnlyList<RptPermission>? GetAxiamPermissions(this ClaimsPrincipal principal)
    {
        ArgumentNullException.ThrowIfNull(principal);
        if (principal.FindFirst(PermissionsClaim)?.Value is not { } json)
        {
            return null;
        }

        using JsonDocument permissions = JsonDocument.Parse(json);
        return JwksVerifier.UnexpiredPermissions(permissions.RootElement);
    }
}
