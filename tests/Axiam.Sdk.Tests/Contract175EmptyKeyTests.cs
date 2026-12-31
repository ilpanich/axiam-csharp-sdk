using System.Text;
using Axiam.Sdk.Amqp;
using Axiam.Sdk.Core;
using Axiam.Sdk.Reactor;
using Axiam.Sdk.Webhooks;
using Xunit;

namespace Axiam.Sdk.Tests;

/// <summary>CONTRACT.md (1.75) &#167;8 rule 1 and &#167;13.3 rule 8: an empty key or secret verifies nothing.</summary>
public sealed class Contract175EmptyKeyTests
{
    [Fact]
    public void TheAmqpAndReactorPrimitivesRefuseAnEmptyKey()
    {
        byte[] body = "{}"u8.ToArray();
        Assert.Contains("empty", Assert.Throws<ArgumentException>(() => Hmac.Verify([], body)).Message, StringComparison.Ordinal);
        Assert.Throws<ArgumentException>(() => ReactorProtocol.VerifyEvent([], body));
        Assert.Throws<ArgumentException>(() => ReactorProtocol.SignedReply(
            [], Guid.NewGuid(), Guid.NewGuid(), ReactorEvents.LoginPostAuth, ReactorDecision.Allowed(), Guid.NewGuid(), DateTimeOffset.UtcNow));
    }

    [Fact]
    public async Task TheConsumerRefusesAnEmptyKeyBeforeItConnects() =>
        await Assert.ThrowsAsync<ArgumentException>(() => new AxiamAmqpConsumer().StartAsync(
            "amqps://broker.invalid", "queue", AmqpEventType.AuditEvent, "11111111-1111-1111-1111-111111111111", [], (_, _) => Task.CompletedTask));

    [Fact]
    public void ADeliverySignedWithAnEmptySecretIsRejected()
    {
        long t = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        string mac = Convert.ToHexString(System.Security.Cryptography.HMACSHA256.HashData(
            Array.Empty<byte>(), Encoding.ASCII.GetBytes($"{t}.{{}}"))).ToLowerInvariant();
        Assert.Throws<WebhookVerificationException>(
            () => AxiamWebhooks.Verify(Sensitive.Of(string.Empty), $"t={t},v1={mac}", "{}"u8));
    }

    /// <summary>A tolerance with no bound switches the freshness check off: refused, never honoured or replaced.</summary>
    [Fact]
    public async Task AnInfiniteToleranceIsRefused()
    {
        foreach (TimeSpan infinite in new[] { TimeSpan.MaxValue, Timeout.InfiniteTimeSpan })
        {
            Assert.Throws<WebhookVerificationException>(
                () => AxiamWebhooks.Verify(Sensitive.Of("secret"), "t=1,v1=00", "{}"u8, tolerance: infinite));
            ArgumentOutOfRangeException guard = Assert.Throws<ArgumentOutOfRangeException>(() => new ReplayGuard(infinite));
            Assert.Equal("skew", guard.ParamName);
            await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => new AxiamAmqpConsumer().StartAsync(
                "amqps://broker.invalid", "queue", AmqpEventType.AuditEvent, "11111111-1111-1111-1111-111111111111", [1], (_, _) => Task.FromResult(true), replaySkew: infinite));
        }
    }
}
