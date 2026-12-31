using System.Text;
using Axiam.Sdk.Amqp;
using Xunit;

namespace Axiam.Sdk.Tests;

/// <summary>The tenant a signed message names is compared with the consumer's own as a UUID.</summary>
public sealed class SignedTenantTests
{
    private const string Mine = "abcdef01-2345-4678-89ab-cdef01234567";

    [Theory]
    [InlineData(Mine, Mine, true)]
    [InlineData("ABCDEF01-2345-4678-89AB-CDEF01234567", Mine, true)]
    [InlineData("11111111-1111-1111-1111-111111111111", Mine, false)]
    [InlineData("not-a-uuid", Mine, false)]
    [InlineData(Mine, "acme", false)]
    [InlineData("acme", "acme", false)]
    public void OnlyTheSameUuidNamesThisTenant(string named, string configured, bool expected)
    {
        byte[] body = Encoding.UTF8.GetBytes($"{{\"tenant_id\":\"{named}\"}}");

        Assert.Equal(expected, SignedJson.NamesTenant(body, configured));
    }
}
