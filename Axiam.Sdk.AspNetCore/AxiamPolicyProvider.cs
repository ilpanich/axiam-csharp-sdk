using System.Threading.Tasks;
using Microsoft.AspNetCore.Authorization;
using Microsoft.Extensions.Options;

namespace Axiam.Sdk.AspNetCore;

/// <summary>
/// Builds an <see cref="AuthorizationPolicy"/> containing a single
/// <see cref="AxiamRequirement"/> for either the structured policy name produced by
/// <see cref="AxiamAccessAttribute"/> or the legacy policy name shaped
/// <c>"resource:action"</c> (e.g. <c>"documents:read"</c>) — the novel .NET-idiom file
/// this phase introduces (D-08; no direct Spring/method-security equivalent, built from
/// RESEARCH.md Pattern 5). Falls back to <see cref="DefaultAuthorizationPolicyProvider"/>
/// for every other policy name, so consumer-defined policies (registered via the normal
/// <c>AddAuthorization(options =&gt; options.AddPolicy(...))</c> path) keep working
/// completely unmodified.
/// </summary>
public sealed class AxiamPolicyProvider : IAuthorizationPolicyProvider
{
    private const char Separator = ':';

    private readonly IAuthorizationPolicyProvider _fallback;
    private readonly AuthorizationOptions _options;

    /// <summary>Constructs the provider, wrapping a <see cref="DefaultAuthorizationPolicyProvider"/>
    /// built from the same <paramref name="options"/> for the fallback path.</summary>
    /// <param name="options">The framework's <see cref="AuthorizationOptions"/>, forwarded to the fallback provider.</param>
    public AxiamPolicyProvider(IOptions<AuthorizationOptions> options)
    {
        _fallback = new DefaultAuthorizationPolicyProvider(options);
        _options = options.Value;
    }

    // Around the provider the application registered, which keeps everything AXIAM does not name.
    internal AxiamPolicyProvider(IOptions<AuthorizationOptions> options, IAuthorizationPolicyProvider inner)
    {
        _fallback = inner;
        _options = options.Value;
    }

    /// <inheritdoc />
    public Task<AuthorizationPolicy> GetDefaultPolicyAsync() => _fallback.GetDefaultPolicyAsync();

    /// <inheritdoc />
    public Task<AuthorizationPolicy?> GetFallbackPolicyAsync() => _fallback.GetFallbackPolicyAsync();

    /// <summary>
    /// Recognizes two policy-name shapes and builds an <see cref="AxiamRequirement"/>-backed
    /// policy for either on the fly — the consumer never has to explicitly register these
    /// policies via <c>AddAuthorization(options =&gt; options.AddPolicy(...))</c>:
    /// <list type="bullet">
    /// <item><description>The structured form produced by <see cref="AxiamAccessAttribute"/>
    /// (<c>"axiam::&lt;action&gt;::&lt;resource&gt;::&lt;scope&gt;::&lt;param&gt;"</c>),
    /// carrying <see cref="AxiamAccessAttribute.Scope"/> and
    /// <see cref="AxiamAccessAttribute.ResourceRouteParam"/> through to the built
    /// requirement. Checked FIRST.</description></item>
    /// <item><description>The legacy <c>"resource:action"</c>-shaped policy name (exactly
    /// one non-empty resource half and one non-empty action half, separated by a single
    /// <c>':'</c>, e.g. <c>"documents:read"</c>) — kept fully supported for existing
    /// <c>[Authorize(Policy = "resource:action")]</c> consumers.</description></item>
    /// </list>
    /// Any other policy name (including one containing no <c>':'</c>, or an explicitly
    /// pre-registered policy that happens to be named with a colon) falls through to
    /// <see cref="DefaultAuthorizationPolicyProvider"/> unmodified.
    /// </summary>
    public Task<AuthorizationPolicy?> GetPolicyAsync(string policyName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(policyName);

        if (AxiamAccessAttribute.TryParse(policyName, out string structuredAction, out string? structuredResource, out string? structuredScope, out string resourceRouteParam))
        {
            AuthorizationPolicy structuredPolicy = new AuthorizationPolicyBuilder()
                .AddRequirements(new AxiamRequirement(structuredResource, structuredAction, structuredScope, resourceRouteParam))
                .Build();
            // Only a policy registered under this very name replaces it: a provider that answers any name
            // must not stand in for [AxiamAccess].
            return Task.FromResult<AuthorizationPolicy?>(_options.GetPolicy(policyName) ?? structuredPolicy);
        }

        int separatorIndex = policyName.IndexOf(Separator);
        if (separatorIndex > 0 && separatorIndex < policyName.Length - 1 &&
            policyName.IndexOf(Separator, separatorIndex + 1) < 0)
        {
            return RegisteredOrSynthesizedAsync(policyName, policyName[..separatorIndex], policyName[(separatorIndex + 1)..]);
        }

        return _fallback.GetPolicyAsync(policyName);
    }

    // A policy the application registered wins; one is synthesized only where there is none.
    private async Task<AuthorizationPolicy?> RegisteredOrSynthesizedAsync(string policyName, string resource, string action) =>
        await _fallback.GetPolicyAsync(policyName).ConfigureAwait(false)
        ?? new AuthorizationPolicyBuilder().AddRequirements(new AxiamRequirement(resource, action)).Build();
}
