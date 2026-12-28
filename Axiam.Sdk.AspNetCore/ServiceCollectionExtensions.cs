using Axiam.Sdk;
using Axiam.Sdk.Auth.Oidc;
using Axiam.Sdk.Options;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Policy;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;

namespace Axiam.Sdk.AspNetCore;

/// <summary>
/// <c>IServiceCollection</c> DI extensions (D-07): <see cref="AddAxiam"/> registers the
/// typed <see cref="AxiamOptions"/> plus a single shared <see cref="AxiamClient"/>;
/// <see cref="AddAxiamAspNetCore"/> additionally wires the policy-based authorization
/// surface (D-08). The raw <c>app.UseMiddleware&lt;AxiamAuthMiddleware&gt;()</c> form
/// (CONTRACT.md &#167;10) remains available and works with either registration path.
/// </summary>
/// <remarks>
/// An explicit consumer registration made BEFORE calling these methods always wins (the authorization
/// services are wrapped around it, see <see cref="AddAxiamAspNetCore"/>) — the .NET
/// equivalent of Java's <c>AxiamAutoConfiguration</c> <c>@ConditionalOnMissingBean</c>
/// precedence (PATTERNS.md "ServiceCollectionExtensions.cs"). This is exercised
/// directly by the SC#3 integration test, which registers a test-seam
/// <see cref="AxiamClient"/> (pointed at a fake transport) BEFORE calling
/// <see cref="AddAxiamAspNetCore"/>.
/// </remarks>
public static class ServiceCollectionExtensions
{
    /// <summary>
    /// Registers <see cref="AxiamOptions"/> (Options pattern) and a single shared
    /// <see cref="AxiamClient"/> singleton built from it. Does NOT register any
    /// authorization/middleware services — use <see cref="AddAxiamAspNetCore"/> for the
    /// full ASP.NET Core integration.
    /// </summary>
    public static IServiceCollection AddAxiam(this IServiceCollection services, Action<AxiamOptions> configure)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);

        services.Configure(configure);
        services.TryAddSingleton(BuildClient);

        // CONTRACT.md §12.3 rule 1: an in-memory IOidcStateStore, registered so
        // MapAxiamOidcLogin (Axiam.Sdk.AspNetCore's OIDC login/callback glue) has one
        // available out of the box. TryAdd — an app that wants a shared, multi-instance
        // store (Redis, a database) registers its own IOidcStateStore BEFORE calling
        // AddAxiam/AddAxiamAspNetCore and that registration wins.
        services.TryAddSingleton<IOidcStateStore>(_ => new MemoryOidcStateStore());
        return services;
    }

    /// <summary>
    /// Calls <see cref="AddAxiam"/> and additionally registers the policy-based
    /// authorization surface (D-08): <see cref="AxiamPolicyHandler"/>,
    /// <see cref="AxiamPolicyProvider"/>, and
    /// <see cref="AxiamAuthorizationMiddlewareResultHandler"/> (standardized
    /// 401/403 JSON bodies). Also calls the framework's own
    /// <c>AddAuthorization()</c> so the base authorization services exist even if the
    /// consuming app never calls it itself — safe to call even when the app already
    /// has, since ASP.NET Core's own <c>AddAuthorization()</c> uses <c>TryAdd*</c>
    /// internally.
    /// The order relative to <c>AddControllers</c> and <c>AddAuthorization</c> does not matter. A policy provider
    /// or result handler that the application registered before this call is kept, wrapped.
    /// </summary>
    public static IServiceCollection AddAxiamAspNetCore(this IServiceCollection services, Action<AxiamOptions> configure)
    {
        ArgumentNullException.ThrowIfNull(services);

        services.AddAxiam(configure);

        // The order of the application's own registrations does not matter. AddAuthorization() runs first, so
        // there is always a policy provider and a result handler: the framework's own are replaced, and one the
        // application registered is wrapped.
        services.AddAuthorization();

        // Typed as AxiamPolicyHandler, so that it is added once and not beside an application's own
        // registration of that type. A registration through a factory cannot be told apart here; the default
        // handler then stands aside when it runs.
        services.TryAddEnumerable(ServiceDescriptor.Transient<IAuthorizationHandler, AxiamPolicyHandler>(
            AxiamPolicyHandler.CreateDefault));

        Decorate<IAuthorizationPolicyProvider, AxiamPolicyProvider, DefaultAuthorizationPolicyProvider>(
            services,
            (sp, inner) => new AxiamPolicyProvider(sp.GetRequiredService<IOptions<AuthorizationOptions>>(), inner));
        Decorate<IAuthorizationMiddlewareResultHandler, AxiamAuthorizationMiddlewareResultHandler, AuthorizationMiddlewareResultHandler>(
            services,
            (sp, inner) => new AxiamAuthorizationMiddlewareResultHandler(sp.GetRequiredService<IOptions<AxiamOptions>>(), inner));
        return services;
    }

    // Registers TOurs in place of the framework's TDefault, or around whatever else is registered for TService.
    private static void Decorate<TService, TOurs, TDefault>(
        IServiceCollection services,
        Func<IServiceProvider, TService, TService> wrap)
        where TService : class
        where TOurs : class, TService
    {
        ServiceDescriptor? current = services.LastOrDefault(d => d.ServiceType == typeof(TService) && !d.IsKeyedService);
        if (current?.ImplementationType == typeof(TOurs) || current?.ImplementationInstance is TOurs
            || current?.ImplementationFactory?.Target is Wrapper<TService>)
        {
            return;
        }

        if (current is null || current.ImplementationType == typeof(TDefault))
        {
            services.RemoveAll<TService>();
            services.AddSingleton<TService, TOurs>();
            return;
        }

        // Kept under a key of its own, so that the container still creates and disposes it as registered.
        var key = new object();
        services.Remove(current);
        services.Add(current switch
        {
            { ImplementationInstance: { } instance } => new ServiceDescriptor(typeof(TService), key, instance),
            { ImplementationFactory: { } factory } =>
                new ServiceDescriptor(typeof(TService), key, (sp, _) => factory(sp), current.Lifetime),
            _ => new ServiceDescriptor(typeof(TService), key, current.ImplementationType!, current.Lifetime),
        });
        var wrapper = new Wrapper<TService>(key, wrap);
        services.Add(new ServiceDescriptor(typeof(TService), wrapper.Create, current.Lifetime));
    }

    private sealed class Wrapper<TService>(object key, Func<IServiceProvider, TService, TService> wrap)
        where TService : class
    {
        public TService Create(IServiceProvider services) => wrap(services, services.GetRequiredKeyedService<TService>(key));
    }

    /// <summary>
    /// Registers a <see cref="UmaChallenger"/> so an <c>[Authorize(Policy=…)]</c>
    /// denial answers with <c>WWW-Authenticate: UMA</c> carrying a freshly minted
    /// permission ticket (CONTRACT.md &#167;20.3) instead of a bare 403.
    /// </summary>
    /// <remarks>
    /// Opt-in on purpose: emitting a challenge means minting a credential, and a
    /// handler that did that on every denial by default would put a Protection API
    /// call behind every unauthorized request. See <see cref="UmaChallenger"/> for
    /// that reasoning and for why a minting failure still denies plainly.
    /// </remarks>
    /// <param name="services">The service collection.</param>
    /// <param name="challenger">
    /// The configured emitter. Build its <c>asUri</c> from the discovery document
    /// rather than by hand (&#167;12.3 rule 6), and its PAT from a
    /// client-credentials login carrying <c>uma_protection</c> (&#167;20.2 rule 1).
    /// </param>
    /// <returns>The same collection, for chaining.</returns>
    public static IServiceCollection AddAxiamUmaChallenge(this IServiceCollection services, UmaChallenger challenger)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(challenger);

        services.TryAddSingleton(challenger);
        return services;
    }

    private static AxiamClient BuildClient(IServiceProvider serviceProvider)
    {
        AxiamOptions options = serviceProvider.GetRequiredService<IOptions<AxiamOptions>>().Value;
        var clientOptions = new AxiamClientOptions
        {
            BaseUrl = options.BaseUrl,
            TenantId = options.DefaultTenantId,
            OrgId = options.OrgId,
            OrgSlug = options.OrgSlug,
            CustomCaPem = options.CustomCaPem,
            ClientCertificatePem = options.ClientCertificatePem,
            ClientKeyPem = options.ClientKeyPem,
            JwksCacheTtl = options.JwksCacheTtl,
            ExpectedIssuer = options.ExpectedIssuer,
            ExpectedAudience = options.ExpectedAudience,
            ExpectedAudiences = options.ExpectedAudiences,
            AcceptAnyTenantAudience = options.AcceptAnyTenantAudience,
            AcceptPermissionTokens = options.AcceptPermissionTokens,
            OidcClientId = options.OidcClientId,
            OidcClientSecret = options.OidcClientSecret,
            OidcDiscoveryTtl = options.OidcDiscoveryTtl,
        };
        return new AxiamClient(options.BaseUrl, options.DefaultTenantId, clientOptions);
    }
}
