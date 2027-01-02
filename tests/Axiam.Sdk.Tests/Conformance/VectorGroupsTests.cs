using Axiam.Sdk.Tests.Fixtures;
using Xunit;

namespace Axiam.Sdk.Tests.Conformance;

/// <summary>A group this SDK does not know fails the build, so a re-vendored file cannot add one unseen.</summary>
public sealed class VectorGroupsTests
{
    [Fact]
    public void EveryGroupIsKnown()
    {
        string[] run =
        [
            "jws", "dpop_algorithms", "url_policy", "authz_limits", "manifest_grants", "reactor_events",
            "second_factor", "introspection", "possession", "revocation_feed",
            "guard_input", // in Axiam.Sdk.AspNetCore.Tests
        ];
        string[] notBound =
        [
            "management_ids", // §27.4 rule 2: every UUID path parameter is a Guid, so no text can reach a path
            "mailed_links", // §25.4 rule 4: this SDK has no helper that parses a mailed link
        ];

        Assert.Equal(
            run.Concat(notBound).Order(StringComparer.Ordinal),
            Vectors.Groups.EnumerateObject().Select(g => g.Name).Order(StringComparer.Ordinal));
    }
}
