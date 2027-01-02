using System.Text;
using System.Text.Json;
using Axiam.Sdk.Core;
using Axiam.Sdk.Reactor;
using Moq;
using RabbitMQ.Client;
using RabbitMQ.Client.Events;
using Xunit;

namespace Axiam.Sdk.Tests.Conformance;

/// <summary>The <c>reactor_events</c> group (CONTRACT.md &#167;22.2, &#167;22.3) and the survival test of &#167;22.13.</summary>
public sealed class ReactorVectorConformanceTests
{
    private readonly List<string> _settled = new();
    private readonly List<byte[]> _published = new();
    private readonly List<ReactorEvent> _handled = new();

    private static JsonElement Group => Vectors.Group("reactor_events");

    private static byte[] Subkey => Convert.FromHexString(Group.GetProperty("subkey_hex").GetString()!);

    private static DateTimeOffset Now =>
        DateTimeOffset.FromUnixTimeSeconds(Group.GetProperty("now").GetInt64());

    [Fact]
    public async Task EveryEventInOrder()
    {
        await using ReactorServer server = await ServeAsync((e, _) =>
        {
            _handled.Add(e);
            Assert.NotEmpty(e.Payload.ToJsonString());
            return Task.FromResult(ReactorDecision.Allowed());
        });

        ulong tag = 0;
        foreach (JsonElement c in Vectors.Cases("reactor_events"))
        {
            string name = c.GetProperty("name").GetString()!;
            bool handle = c.GetProperty("expect").GetString() switch
            {
                "handle" => true,
                "refuse" => false,
                var other => throw new InvalidOperationException($"unknown expect value '{other}'"),
            };
            _handled.Clear();
            _published.Clear();
            _settled.Clear();

            await Deliver(server, Body(c), ++tag);

            Assert.True(_handled.Count == (handle ? 1 : 0), $"{name}: handler calls {_handled.Count}");
            Assert.True(_published.Count == (handle ? 1 : 0), $"{name}: replies {_published.Count}");
            Assert.Equal(handle ? $"ack:{tag}" : $"nack:{tag}:norequeue", Assert.Single(_settled));
            if (handle)
            {
                Assert.True(ReactorProtocol.VerifyEvent(Subkey, _published[0]), name);
            }
        }
    }

    [Fact]
    public async Task AHandlerThatThrowsOrHangsIsSettledAndTheNextEventIsServed()
    {
        int calls = 0;
        await using ReactorServer server = await ServeAsync((_, _) => ++calls switch
        {
            1 => throw new InvalidOperationException("boom"),
            2 => new TaskCompletionSource<ReactorDecision>().Task,
            _ => Task.FromResult(ReactorDecision.Allowed()),
        });
        byte[] key = Subkey;

        await Deliver(server, Signed(key, 1), 1);
        await Deliver(server, Signed(key, 2), 2).WaitAsync(TimeSpan.FromSeconds(10));
        await Deliver(server, Signed(key, 3), 3);

        Assert.Equal(["nack:1:norequeue", "ack:2", "ack:3"], _settled);
        Assert.Single(_published);
    }

    [Fact]
    public async Task AHandlerThatBlocksItsThreadIsNotWaitedFor()
    {
        using var release = new ManualResetEventSlim();
        await using ReactorServer server = await ServeAsync((_, _) =>
        {
            release.Wait(TimeSpan.FromSeconds(30));
            return Task.FromResult(ReactorDecision.Allowed());
        });

        await Deliver(server, Signed(Subkey, 4), 4).WaitAsync(TimeSpan.FromSeconds(10));
        release.Set();

        Assert.Equal(["ack:4"], _settled);
        Assert.Empty(_published);
    }

    private static byte[] Body(JsonElement c)
    {
        var body = new MemoryStream();
        foreach (JsonElement part in c.GetProperty("body_parts").EnumerateArray())
        {
            byte[] bytes = part.GetProperty("b64").GetBytesFromBase64();
            for (int i = 0; i < part.GetProperty("repeat").GetInt32(); i++)
            {
                body.Write(bytes);
            }
        }

        return body.ToArray();
    }

    private static byte[] Signed(byte[] key, int n)
    {
        string unsigned =
            $$"""{"tenant_id":"{{Group.GetProperty("tenant_id").GetString()}}","event":"grant.pre_assign","correlation_id":"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb","payload":{},"timeout_ms":200,"key_version":2,"nonce":"aaaaaaaa-aaaa-4aaa-8aaa-{{n:D12}}","issued_at":"{{ReactorProtocol.FormatInstant(Now)}}","hmac_signature":null}""";
        string mac = Convert.ToHexStringLower(System.Security.Cryptography.HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(unsigned)));
        return Encoding.UTF8.GetBytes(unsigned.Replace("null}", $"\"{mac}\"}}", StringComparison.Ordinal));
    }

    private Task<ReactorServer> ServeAsync(ReactorHandler handler)
    {
        var channel = new Mock<IChannel>();
        channel.Setup(c => c.BasicAckAsync(It.IsAny<ulong>(), It.IsAny<bool>(), It.IsAny<CancellationToken>()))
            .Callback<ulong, bool, CancellationToken>((tag, _, _) => _settled.Add($"ack:{tag}"))
            .Returns(ValueTask.CompletedTask);
        channel.Setup(c => c.BasicNackAsync(
                It.IsAny<ulong>(), It.IsAny<bool>(), It.IsAny<bool>(), It.IsAny<CancellationToken>()))
            .Callback<ulong, bool, bool, CancellationToken>((tag, _, requeue, _) =>
                _settled.Add($"nack:{tag}:{(requeue ? "requeue" : "norequeue")}"))
            .Returns(ValueTask.CompletedTask);
        channel.Setup(c => c.BasicPublishAsync(
                It.IsAny<string>(), It.IsAny<string>(), It.IsAny<bool>(), It.IsAny<BasicProperties>(),
                It.IsAny<ReadOnlyMemory<byte>>(), It.IsAny<CancellationToken>()))
            .Callback<string, string, bool, BasicProperties, ReadOnlyMemory<byte>, CancellationToken>(
                (_, _, _, _, body, _) => _published.Add(body.ToArray()))
            .Returns(ValueTask.CompletedTask);

        return ReactorServer.ReactorServeAsync(new ReactorServeOptions
        {
            Channel = channel.Object,
            TenantId = Guid.Parse(Group.GetProperty("tenant_id").GetString()!),
            ReactorId = Guid.NewGuid(),
            SigningKey = Sensitive<byte[]>.Wrap(Subkey),
            Handler = handler,
            Clock = () => Now,
        });
    }

    private static Task Deliver(ReactorServer server, byte[] body, ulong tag) =>
        server.CreateReceivedHandler()(new object(), new BasicDeliverEventArgs(
            "consumer", tag, false, ReactorProtocol.Exchange, "routing", new BasicProperties { ReplyTo = "reply" }, body));
}
