using System.Security.Claims;
using Microsoft.AspNetCore.Http;

namespace Axiam.Sdk.AspNetCore;

// The identity AxiamAuthMiddleware sets. A claim can be written by anything that signs a user in, so the
// policy handler takes the user only from this type, and only in the request it was verified in.
internal sealed class AxiamIdentity : ClaimsIdentity
{
    private static readonly object RequestKey = new();

    // The identity the middleware created for the request; a clone carries it on.
    private readonly AxiamIdentity _verified;

    private AxiamIdentity()
        : base("Axiam") => _verified = this;

    private AxiamIdentity(AxiamIdentity source)
        : base(source) => _verified = source._verified;

    public override ClaimsIdentity Clone() => new AxiamIdentity(this);

    internal static AxiamIdentity VerifiedIn(HttpContext context)
    {
        var identity = new AxiamIdentity();
        context.Items[RequestKey] = identity;
        return identity;
    }

    // Without an HttpContext there is no request to compare with, and no resource id to decide about either.
    internal static AxiamIdentity? Of(ClaimsPrincipal principal, HttpContext? context) =>
        principal.Identities.OfType<AxiamIdentity>().FirstOrDefault(identity => context is null
            || (context.Items.TryGetValue(RequestKey, out object? current) && ReferenceEquals(current, identity._verified)));
}
