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

    /// <summary>The same when the broker cannot be reached: nothing in the failure holds the password.</summary>
    [Fact]
    public async Task AnUnreachableBrokerErrorDoesNotHoldThePassword()
    {
        string secret = "s" + Convert.ToHexString(RandomNumberGenerator.GetBytes(12)).ToLowerInvariant();
        var factory = ReactorConnections.CreateConnectionFactory($"amqps://user:{secret}@127.0.0.1:1");

        Exception error = await Assert.ThrowsAnyAsync<Exception>(() => factory.CreateConnectionAsync());

        Assert.DoesNotContain(secret, error.ToString(), StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>No host, or a port that is none: refused, never localhost or guest by default.</summary>
    [Theory]
    [InlineData("amqps:///v")]
    [InlineData("amqps://u:{0}@/v")]
    [InlineData("amqps://:5671/v")]
    [InlineData("amqps://broker:99x/v")]
    [InlineData("amqps://u:{0}@broker:99x/v")]
    public void AnEmptyOrUnreadableHostIsRefused(string shape)
    {
        string secret = "s" + Convert.ToHexString(RandomNumberGenerator.GetBytes(12)).ToLowerInvariant();
        string uri = string.Format(System.Globalization.CultureInfo.InvariantCulture, shape, secret);

        ArgumentException refused = Assert.ThrowsAny<ArgumentException>(
            () => ReactorConnections.CreateConnectionFactory(uri));

        Assert.DoesNotContain(secret, refused.ToString(), StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("localhost", refused.ToString(), StringComparison.OrdinalIgnoreCase);
    }
}
