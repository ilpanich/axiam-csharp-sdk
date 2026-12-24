using Axiam.Sdk.Management;

namespace Axiam.Sdk.Auth;

/// <summary>
/// CONTRACT.md &#167;10.1 "Rule 6 at start-up" (contract 1.75): a guard states the audience it
/// accepts, or says by name that any audience of the tenant will do.
/// </summary>
internal static class AudienceRule
{
    /// <summary>The configured audiences, or <c>null</c> when none is: a blank value, an empty
    /// list and a list with a blank member all count as not configured, never as "any".</summary>
    internal static string[]? Configured(string? one, IReadOnlyList<string>? many) =>
        Many(many) ?? (string.IsNullOrWhiteSpace(one) ? null : [one]);

    /// <summary>The audiences a guard checks; <c>null</c> means the opt-out was taken.</summary>
    /// <exception cref="ValidationError">Neither is configured, both are, or the single and the
    /// list form name different sets.</exception>
    internal static string[]? Require(string operation, string? one, IReadOnlyList<string>? many, bool acceptAny)
    {
        if (!string.IsNullOrWhiteSpace(one) && Many(many) is { } list && !new HashSet<string>(list, StringComparer.Ordinal).SetEquals([one]))
        {
            throw Refuse(operation, "ExpectedAudience and ExpectedAudiences name different sets; set one of them");
        }

        string[]? audiences = Configured(one, many);
        if (audiences is null && !acceptAny)
        {
            throw Refuse(
                operation,
                "set ExpectedAudience (or ExpectedAudiences), e.g. \"axiam:user\" for a service that serves people and " +
                "\"axiam:m2m\" for one that serves machines, or set AcceptAnyTenantAudience to admit a token issued for " +
                "any audience of this tenant");
        }

        return audiences is not null && acceptAny
            ? throw Refuse(operation, "ExpectedAudience and AcceptAnyTenantAudience are both set; keep one of them")
            : audiences;
    }

    private static string[]? Many(IReadOnlyList<string>? many) =>
        many is { Count: > 0 } && !many.Any(string.IsNullOrWhiteSpace) ? [.. many] : null;

    private static ValidationError Refuse(string operation, string why) => new(
        $"{operation}: {why} (CONTRACT.md §10.1)",
        [new FieldError("ExpectedAudience", why), new FieldError("AcceptAnyTenantAudience", why)]);
}
