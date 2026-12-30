using System.Security.Cryptography;
using Axiam.Sdk.Reactor;
using Xunit;

namespace Axiam.Sdk.Tests;

/// <summary>A broker URI can hold a password: no refusal repeats the URI, or a parser message that quotes it.</summary>
public class BrokerUriInErrorsTests
{
    [Theory]
    [InlineData("amqps://user:{0}@[broker")]
    [InlineData("amqp://user:{0}@broker.example")]
    [InlineData("amqps://user@broker.example/{0}/b")]
    [InlineData("{0}:x@broker.example")]
    [InlineData("user:{0}@broker.example")]
    [InlineData("{0}")]
    public void NoRefusalRepeatsTheUri(string shape)
    {
        string secret = "s" + Convert.ToHexString(RandomNumberGenerator.GetBytes(12)).ToLowerInvariant();
        string uri = string.Format(System.Globalization.CultureInfo.InvariantCulture, shape, secret);

        ArgumentException refused = Assert.ThrowsAny<ArgumentException>(
            () => ReactorConnections.CreateConnectionFactory(uri));

        Assert.DoesNotContain(secret, refused.ToString(), StringComparison.OrdinalIgnoreCase);
    }
}
