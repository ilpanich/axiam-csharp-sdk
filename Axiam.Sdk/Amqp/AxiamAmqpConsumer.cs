using System;
using System.Globalization;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using RabbitMQ.Client;
using RabbitMQ.Client.Events;

namespace Axiam.Sdk.Amqp;

/// <summary>
/// AMQP event consumer: verify-before-handler HMAC gate plus the
/// <c>sdks/CONTRACT.md</c> §8 ack/nack matrix, built on <c>RabbitMQ.Client</c>
/// 7.x's async consumer API with automatic connection/topology recovery
/// enabled (D-11).
///
/// <para>
/// <c>StartAsync</c> NEVER hands an unverified delivery to the
/// caller-supplied handler — <see cref="Hmac.Verify"/> runs first, and the
/// handler call site is structurally unreachable until it returns
/// <c>true</c>. The handler is handed the very bytes
/// the HMAC covered (the delivery body, signature member included), never a re-serialization of them. The remaining outcomes follow the exact §8 decision matrix:
/// </para>
/// <list type="bullet">
/// <item><description>Every discard — <c>nack(requeue: false)</c>, the handler never invoked — is logged as ONE
/// warning-level security event carrying exactly <c>timestamp</c>, <c>exchange</c>, <c>routing_key</c>,
/// <c>tenant_id</c> (the consumer's OWN configured tenant, never one read from the body) and <c>reason</c>, the first
/// that applies in the order of &#167;8 rule 4: <c>malformed</c> (not one JSON object: the first byte is not <c>{</c>,
/// or it does not parse), <c>unsigned</c> (no <c>hmac_signature</c> member), <c>malformed</c> (a duplicate or folded
/// member, a signature that is not a trailing 64-hex member, or a layout that is not the configured
/// <see cref="AmqpEventType"/>'s — before the HMAC is computed), <c>signature</c>, <c>malformed</c> (the verified
/// bytes do not decode, or name another tenant than the consumer's), <c>key_version</c>, <c>stale</c>, <c>replay</c>. The event never contains a signature, a
/// nonce, a key, the body, or any member read from it.</description></item>
/// <item><description>Handler returns normally → <c>BasicAckAsync</c>.</description></item>
/// <item><description>Handler throws <see cref="PoisonMessageException"/> (poison
/// message) → <c>BasicNackAsync(requeue: false)</c>.</description></item>
/// <item><description>Handler throws any other exception (transient/retryable)
/// → <c>BasicNackAsync(requeue: true)</c>, and the nonce is released so that the redelivery is not read as a
/// replay.</description></item>
/// </list>
/// <para>
/// No body escapes the consumer (&#167;8 step 2, contract 1.69): whatever the bytes — empty, not UTF-8, a byte-order mark,
/// deeply nested, truncated, of another type — nothing is thrown out of the delivery loop and the next delivery is
/// handled.
/// </para>
/// </summary>
public sealed class AxiamAmqpConsumer : IAsyncDisposable
{
    /// <summary>Default QoS prefetch count.</summary>
    public const ushort DefaultPrefetchCount = 10;

    /// <summary>Default network-recovery interval applied to the connection factory.</summary>
    public static readonly TimeSpan DefaultNetworkRecoveryInterval = TimeSpan.FromSeconds(5);

    private IConnection? _connection;
    private IChannel? _channel;

    /// <summary>
    /// Connects to <paramref name="amqpUri"/>, opens a channel with automatic
    /// recovery enabled, and registers an <see cref="AsyncEventingBasicConsumer"/>
    /// on <paramref name="queue"/> that verifies every delivery's HMAC-SHA256
    /// signature (§8, via <see cref="Hmac.Verify"/>) BEFORE
    /// <paramref name="handler"/> is invoked, then applies the §8 ack/nack
    /// matrix documented on this class.
    /// </summary>
    /// <param name="amqpUri">The AMQP connection URI.</param>
    /// <param name="queue">The queue name to consume from.</param>
    /// <param name="eventType">The ONE signed type this consumer consumes (§8 step 2c, contract 1.69). A body with
    /// any other layout is refused as <c>malformed</c>, before the HMAC. To consume both types, run two consumers.</param>
    /// <param name="tenantId">The consumer's OWN tenant (a UUID): the tenant whose subkey <paramref name="signingKey"/>
    /// is. It is the <c>tenant_id</c> of every discard event; nothing is read from a body for it. A verified message
    /// naming another tenant, compared as UUIDs, is discarded as <c>malformed</c> (contract 1.76). A value that is
    /// not a UUID throws <see cref="ArgumentException"/> before anything is connected.</param>
    /// <param name="signingKey">The per-tenant AMQP HMAC signing secret (§8.1
    /// — obtain from the AXIAM management API; never hardcode).</param>
    /// <param name="handler">Invoked ONLY after HMAC verification AND the NEW-4
    /// replay-protection gate (<see cref="ReplayGuard"/>) both succeed.
    /// Throw <see cref="PoisonMessageException"/> to drop a message without
    /// requeue; any other exception is treated as transient and requeues.</param>
    /// <param name="logger">Receives the §8.4 security event on HMAC
    /// verification (or NEW-4 replay-protection) failure; the event never
    /// contains the HMAC, nonce, or issued_at value. Defaults to a silent
    /// no-op logger.</param>
    /// <param name="replaySkew">The NEW-4 freshness window applied to each
    /// delivery's <c>issued_at</c> field (also sets the nonce dedup store's TTL,
    /// 2×<paramref name="replaySkew"/>). Defaults to
    /// <see cref="ReplayGuard.DefaultSkew"/> (±5 minutes) when <c>null</c> or
    /// non-positive.</param>
    /// <param name="cancellationToken">Cancellation token for connection/channel
    /// setup and for every ack/nack call issued by the registered consumer.</param>
    public Task StartAsync(
        string amqpUri,
        string queue,
        AmqpEventType eventType,
        string tenantId,
        byte[] signingKey,
        Func<byte[], CancellationToken, Task> handler,
        ILogger? logger = null,
        TimeSpan? replaySkew = null,
        CancellationToken cancellationToken = default) =>
        StartAsync(
            amqpUri, queue, eventType, tenantId, signingKey, handler, logger, replaySkew,
            brokerCaCertificate: null, clientCertificate: null, cancellationToken);

    /// <summary>
    /// <see cref="StartAsync(string, string, AmqpEventType, string, byte[], Func{byte[], CancellationToken, Task}, ILogger, TimeSpan?, CancellationToken)"/>
    /// for a broker with a privately issued certificate or one that asks for a client certificate (&#167;8b rules 2
    /// and 3). The broker is verified as <see cref="AxiamAuthzRequester.ConnectAsync"/> verifies it.
    /// </summary>
    /// <param name="amqpUri">The broker URI; anything but <c>amqps://</c> is refused.</param>
    /// <param name="queue">The queue name to consume from.</param>
    /// <param name="eventType">The one signed type this consumer consumes.</param>
    /// <param name="tenantId">The consumer's own tenant (a UUID).</param>
    /// <param name="signingKey">The per-tenant AMQP HMAC signing secret.</param>
    /// <param name="handler">Invoked only for a verified delivery.</param>
    /// <param name="logger">Receives the security events; <c>null</c> for none.</param>
    /// <param name="replaySkew">The freshness window; <c>null</c> for <see cref="ReplayGuard.DefaultSkew"/>.</param>
    /// <param name="brokerCaCertificate">The CA of a privately-issued broker certificate, or <c>null</c>.</param>
    /// <param name="clientCertificate">A client certificate with its private key for mutual TLS, or <c>null</c>.</param>
    /// <param name="cancellationToken">Cancellation token for the setup and for every ack/nack call.</param>
    /// <exception cref="ArgumentException">The URI is not <c>amqps://</c>, <paramref name="tenantId"/> is not a UUID,
    /// or the client certificate carries no private key.</exception>
    public async Task StartAsync(
        string amqpUri,
        string queue,
        AmqpEventType eventType,
        string tenantId,
        byte[] signingKey,
        Func<byte[], CancellationToken, Task> handler,
        ILogger? logger,
        TimeSpan? replaySkew,
        X509Certificate2? brokerCaCertificate,
        X509Certificate2? clientCertificate,
        CancellationToken cancellationToken = default)
    {
        logger ??= NullLogger.Instance;
        ArgumentException.ThrowIfNullOrWhiteSpace(tenantId);
        if (!Guid.TryParse(tenantId, out _))
        {
            throw new ArgumentException("tenantId is not a UUID", nameof(tenantId));
        }

        Hmac.RequireKey(signingKey, nameof(signingKey));
        ArgumentNullException.ThrowIfNull(handler);

        // §8b: amqps:// or nothing, the broker verified, and half a client identity refused — the one factory
        // every connection this SDK opens comes from, checked before a socket opens. It sets the TLS 1.3 floor
        // (§6.3). A signed AuthzRequest still names its subject, resource and action in cleartext — HMAC proves
        // who wrote the message, it does not keep the message off the wire.
        ConnectionFactory factory = Reactor.ReactorConnections.CreateConnectionFactory(amqpUri, brokerCaCertificate, clientCertificate);
        factory.NetworkRecoveryInterval = DefaultNetworkRecoveryInterval;

        // One ReplayGuard per StartAsync call, shared across every delivery
        // dispatched by this consumer — nonce dedup is meaningless if a fresh
        // guard were created per delivery (NEW-4). Made before connecting, so a skew it
        // refuses opens nothing.
        var replayGuard = new ReplayGuard(replaySkew);

        _connection = await factory.CreateConnectionAsync(cancellationToken).ConfigureAwait(false);
        _channel = await _connection.CreateChannelAsync(cancellationToken: cancellationToken).ConfigureAwait(false);
        await _channel.BasicQosAsync(0, DefaultPrefetchCount, false, cancellationToken).ConfigureAwait(false);

        var consumer = new AsyncEventingBasicConsumer(_channel);
        consumer.ReceivedAsync += CreateReceivedHandler(_channel, eventType, tenantId, queue, signingKey, handler, logger, replayGuard, cancellationToken: cancellationToken);

        await _channel.BasicConsumeAsync(queue, autoAck: false, consumerTag: string.Empty, noLocal: false,
            exclusive: false, arguments: null, consumer, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Builds the §8 verify-before-handler / ack-nack-matrix delegate bound
    /// to <paramref name="channel"/>. Internal so <c>AmqpConsumerTests</c> can
    /// construct and invoke it directly against synthesized
    /// <see cref="BasicDeliverEventArgs"/> and a fake <see cref="IChannel"/>,
    /// proving every matrix branch without a live broker.
    /// </summary>
    /// <param name="channel">The channel the delivery arrived on, acked or nacked per the §8 matrix.</param>
    /// <param name="eventType">The one signed type consumed (§8 step 2c).</param>
    /// <param name="tenantId">The consumer's own tenant, the <c>tenant_id</c> of every discard event.</param>
    /// <param name="queue">The queue consumed from: the routing key reported when the delivery carries none.</param>
    /// <param name="signingKey">The HMAC key every delivery is verified against.</param>
    /// <param name="handler">Invoked with the verified body, only after verification and the replay gate.</param>
    /// <param name="logger">Receives the discard and ack/nack diagnostics; never body content.</param>
    /// <param name="replayGuard">The NEW-4 replay-protection gate, evaluated
    /// immediately after <see cref="Hmac.Verify"/> succeeds and BEFORE
    /// <paramref name="handler"/> is invoked. Callers MUST share one instance
    /// across every delivery on a given consumer — a fresh instance per
    /// delivery makes nonce dedup a no-op.</param>
    /// <param name="clock">The time source for the freshness window; <see cref="TimeProvider.System"/> when <c>null</c>.</param>
    /// <param name="cancellationToken">Cancels in-flight handling of a delivery.</param>
    internal static AsyncEventHandler<BasicDeliverEventArgs> CreateReceivedHandler(
        IChannel channel,
        AmqpEventType eventType,
        string tenantId,
        string queue,
        byte[] signingKey,
        Func<byte[], CancellationToken, Task> handler,
        ILogger logger,
        ReplayGuard replayGuard,
        TimeProvider? clock = null,
        CancellationToken cancellationToken = default)
    {
        clock ??= TimeProvider.System;
        return async (_, ea) =>
        {
            // No body escapes the consumer (§8 step 2, contract 1.69): nothing thrown while handling one delivery
            // leaves this delegate, so the next delivery is always handled. The exception is not logged: its text
            // could carry body content.
            try
            {
                await HandleDeliveryAsync(channel, eventType, tenantId, queue, signingKey, handler, logger, replayGuard, clock, ea, cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (Exception)
            {
                // Deliberately empty.
            }
        };
    }

    private static async Task HandleDeliveryAsync(
        IChannel channel,
        AmqpEventType eventType,
        string tenantId,
        string queue,
        byte[] signingKey,
        Func<byte[], CancellationToken, Task> handler,
        ILogger logger,
        ReplayGuard replayGuard,
        TimeProvider clock,
        BasicDeliverEventArgs ea,
        CancellationToken cancellationToken)
    {
        byte[] body = ea.Body.ToArray(); // MUST copy — library-owned memory is only valid
                                          // for the duration of this event (7.x migration note)

        // The discard (§8 step 2g, rule 4): ONE warning with exactly timestamp, exchange, routing_key, tenant_id and
        // reason, then nack without requeue. The handler is structurally unreachable after it. Nothing from the
        // body, no signature and no nonce is ever logged.
        async Task DiscardAsync(string reason)
        {
            try
            {
                logger.LogWarning(
                    "axiam_sdk_security: AMQP event discarded (timestamp={timestamp}, exchange={exchange}, routing_key={routing_key}, tenant_id={tenant_id}, reason={reason})",
                    clock.GetUtcNow().UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", CultureInfo.InvariantCulture),
                    ea.Exchange ?? string.Empty,
                    ea.RoutingKey ?? queue, // as the broker reported it: "" is a valid routing key
                    tenantId,
                    reason);
            }
            finally
            {
                await channel.BasicNackAsync(ea.DeliveryTag, multiple: false, requeue: false, cancellationToken)
                    .ConfigureAwait(false);
            }
        }

        // (1) one JSON object: the first byte is `{` (a BOM, whitespace or any other prefix is refused, never
        // stripped) and the body parses to the end with nothing after it.
        if (!SignedJson.StartsWithObject(body) || !SignedJson.IsOneJsonObject(body))
        {
            await DiscardAsync(Reason.Malformed).ConfigureAwait(false);
            return;
        }

        // (2) no hmac_signature member at all.
        if (!SignedJson.HasSignatureMember(body))
        {
            await DiscardAsync(Reason.Unsigned).ConfigureAwait(false);
            return;
        }

        // (3) steps 2a-2c: unambiguous keys, a trailing 64-hex signature member, and the layout of the ONE
        // configured type. A body with another signed type's layout stops here, before the HMAC is computed
        // and before anything is decoded (D-9).
        if (SignedJson.HasAmbiguousKeys(body) ||
            !SignedJson.TryCutTrailingSignature(body, 64, out byte[]? canonical, out string? _) ||
            !SignedJson.MatchesLayout(canonical!, eventType))
        {
            await DiscardAsync(Reason.Malformed).ConfigureAwait(false);
            return;
        }

        // (4) the HMAC over the received bytes, constant-time.
        if (!Hmac.Verify(signingKey, body))
        {
            await DiscardAsync(Reason.Signature).ConfigureAwait(false);
            return; // handler is structurally unreachable for an unverified message
        }

        // (5) the verified canonical bytes decode into the configured type.
        if (!SignedJson.DecodesAs(canonical!, eventType) || !ReplayGuard.TryExtractMetadata(canonical!, out ReplayMetadata metadata))
        {
            await DiscardAsync(Reason.Malformed).ConfigureAwait(false);
            return;
        }

        // (5) too (contract 1.76): the body names this consumer's tenant. Every holder of the subkey can sign, so
        // the HMAC does not show it.
        if (!SignedJson.NamesTenant(canonical!, tenantId))
        {
            await DiscardAsync(Reason.Malformed).ConfigureAwait(false);
            return;
        }

        // (6)-(8) the NEW-4 gates over the now-authenticated values, in order. The nonce is recorded only when
        // every gate passes, so a message refused at (1)-(7) leaves none behind.
        switch (replayGuard.Evaluate(metadata))
        {
            case ReplayVerdict.Accepted:
                break;
            case ReplayVerdict.KeyVersion:
                await DiscardAsync(Reason.KeyVersion).ConfigureAwait(false);
                return;
            case ReplayVerdict.Stale:
                await DiscardAsync(Reason.Stale).ConfigureAwait(false);
                return;
            default:
                await DiscardAsync(Reason.Replay).ConfigureAwait(false);
                return;
        }

        bool handled = false;
        try
        {
            await handler(body, cancellationToken).ConfigureAwait(false); // handler NEVER sees an unverified message
            handled = true;
            await channel.BasicAckAsync(ea.DeliveryTag, multiple: false, cancellationToken).ConfigureAwait(false);
        }
        catch (PoisonMessageException)
        {
            await channel.BasicNackAsync(ea.DeliveryTag, multiple: false, requeue: false, cancellationToken)
                .ConfigureAwait(false); // poison message, no requeue
        }
        catch (Exception)
        {
            // The delivery was not processed: give its nonce back, or the redelivery this asks for is discarded
            // as a replay. A handler that succeeded and whose ack then failed keeps it: its work is done.
            if (!handled)
            {
                replayGuard.Forget(metadata.Nonce);
            }

            await channel.BasicNackAsync(ea.DeliveryTag, multiple: false, requeue: true, cancellationToken)
                .ConfigureAwait(false); // transient/retryable, requeue
        }
    }

    /// <summary>The closed vocabulary of the discard event's <c>reason</c> (CONTRACT.md &#167;8 rule 4).</summary>
    private static class Reason
    {
        internal const string Malformed = "malformed";
        internal const string Unsigned = "unsigned";
        internal const string Signature = "signature";
        internal const string KeyVersion = "key_version";
        internal const string Stale = "stale";
        internal const string Replay = "replay";
    }

    /// <inheritdoc />
    public async ValueTask DisposeAsync()
    {
        if (_channel is not null)
        {
            await _channel.CloseAsync().ConfigureAwait(false);
        }

        if (_connection is not null)
        {
            await _connection.CloseAsync().ConfigureAwait(false);
        }
    }
}
