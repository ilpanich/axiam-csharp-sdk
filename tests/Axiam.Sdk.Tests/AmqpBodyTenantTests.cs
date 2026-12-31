using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Axiam.Sdk.Amqp;
using Microsoft.Extensions.Logging;
using Moq;
using RabbitMQ.Client;
using RabbitMQ.Client.Events;
using Xunit;

namespace Axiam.Sdk.Tests;

/// <summary>
/// CONTRACT.md §8, "The body names the consumer's tenant" (contract 1.76): every holder of a tenant's subkey can
/// sign, so a correctly signed body naming another tenant is refused as <c>malformed</c>, before its nonce is
/// recorded.
/// </summary>
public sealed class AmqpBodyTenantTests
{
    /// <summary>Hex letters, so that upper and lower case differ.</summary>
    private const string Tenant = "abcdefab-cdef-4bcd-afab-cdefabcdefab";

    private readonly byte[] _key = RandomNumberGenerator.GetBytes(32);
    private readonly List<string> _acks = new();
    private readonly List<string> _reasons = new();
    private int _handled;

    private byte[] Body(string tenant, string nonce)
    {
        string canonical =
            $$"""{"correlation_id":"{{Guid.NewGuid()}}","tenant_id":"{{tenant}}","subject_id":"{{Guid.NewGuid()}}","action":"read","resource_id":"{{Guid.NewGuid()}}","key_version":2,"nonce":"{{nonce}}","issued_at":"{{DateTime.UtcNow:yyyy-MM-ddTHH:mm:ssZ}}"}""";
        string mac = Convert.ToHexString(HMACSHA256.HashData(_key, Encoding.UTF8.GetBytes(canonical))).ToLowerInvariant();
        return Encoding.UTF8.GetBytes($"{canonical[..^1]},\"hmac_signature\":\"{mac}\"}}");
    }

    private AsyncEventHandler<BasicDeliverEventArgs> Consumer(string configured)
    {
        var channel = new Mock<IChannel>();
        channel.Setup(c => c.BasicAckAsync(It.IsAny<ulong>(), It.IsAny<bool>(), It.IsAny<CancellationToken>()))
            .Callback(() => _acks.Add("ack")).Returns(ValueTask.CompletedTask);
        channel.Setup(c => c.BasicNackAsync(It.IsAny<ulong>(), It.IsAny<bool>(), It.IsAny<bool>(), It.IsAny<CancellationToken>()))
            .Callback<ulong, bool, bool, CancellationToken>((_, _, requeue, _) => _acks.Add($"nack requeue={requeue}"))
            .Returns(ValueTask.CompletedTask);
        return AxiamAmqpConsumer.CreateReceivedHandler(
            channel.Object, AmqpEventType.AuthzRequest, configured, "q", _key,
            (_, _) => { _handled++; return Task.CompletedTask; }, new ReasonLogger(_reasons, configured),
            new ReplayGuard());
    }

    private static Task Deliver(AsyncEventHandler<BasicDeliverEventArgs> consumer, byte[] body) =>
        consumer(new object(), new BasicDeliverEventArgs(
            "c", 1, false, "", "q", new BasicProperties(), body, CancellationToken.None));

    [Theory]
    [InlineData("11111111-1111-1111-1111-111111111111")]
    [InlineData("not-a-uuid")]
    public async Task ABodyOfAnotherTenant_IsMalformed_AndSpendsNoNonce(string other)
    {
        AsyncEventHandler<BasicDeliverEventArgs> consumer = Consumer(Tenant);
        string nonce = Guid.NewGuid().ToString();

        await Deliver(consumer, Body(other, nonce));

        Assert.Equal(0, _handled);
        Assert.Equal(new[] { "nack requeue=False" }, _acks);
        Assert.Equal(new[] { "malformed" }, _reasons);

        await Deliver(consumer, Body(Tenant, nonce));

        Assert.Equal(1, _handled); // the refused body left the nonce unspent
        Assert.Equal("ack", _acks[^1]);
    }

    [Fact]
    public async Task TheTenantIsComparedAsAUuid()
    {
        await Deliver(Consumer(Tenant.ToUpperInvariant()), Body(Tenant, Guid.NewGuid().ToString()));

        Assert.Equal(1, _handled);
        Assert.Empty(_reasons);
    }

    [Fact]
    public async Task StartAsync_RefusesATenantThatIsNotAUuid_BeforeItConnects()
    {
        // Nothing listens on the port: a connection attempt would fail with another exception.
        ArgumentException refused = await Assert.ThrowsAsync<ArgumentException>(() => new AxiamAmqpConsumer().StartAsync(
            "amqps://127.0.0.1:1", "q", AmqpEventType.AuthzRequest, "acme", _key, (_, _) => Task.CompletedTask));
        Assert.Equal("tenantId", refused.ParamName);
    }

    private sealed class ReasonLogger(List<string> reasons, string configured) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception,
            Func<TState, Exception?, string> formatter)
        {
            var members = new Dictionary<string, object?>((IEnumerable<KeyValuePair<string, object?>>)state!);
            Assert.Equal(configured, members["tenant_id"]);
            reasons.Add((string)members["reason"]!);
        }
    }
}
