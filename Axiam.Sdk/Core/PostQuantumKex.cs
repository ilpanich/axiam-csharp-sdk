using System.Buffers.Binary;
using System.Net.Security;
using System.Security.Authentication;

namespace Axiam.Sdk.Core;

/// <summary>
/// CONTRACT.md &#167;6.2 (contract 1.70) rule 4: whether each TLS transport the SDK ships offers the hybrid
/// post-quantum key-exchange group <c>X25519MLKEM768</c> as its <b>first</b> preference, in this runtime, as
/// configured.
/// </summary>
/// <param name="Rest">The REST transport (<c>HttpClientHandler</c> / <c>SocketsHttpHandler</c> over <see cref="SslStream"/>).</param>
/// <param name="Grpc">The gRPC transport (<c>Grpc.Net.Client</c> over the same handler, HTTP/2).</param>
/// <param name="Amqp">The AMQP transport (<c>RabbitMQ.Client</c> over <see cref="SslStream"/>).</param>
public sealed record PostQuantumKexAvailability(bool Rest, bool Grpc, bool Amqp);

/// <summary>
/// CONTRACT.md &#167;6.2 (contract 1.70): the post-quantum key-exchange capability of this runtime's TLS stack.
/// </summary>
/// <remarks>
/// <para>
/// <b>Why the SDK configures nothing.</b> .NET's <see cref="SslStream"/> has no API that sets the TLS key-exchange
/// groups of one connection: neither <see cref="SslClientAuthenticationOptions"/> nor <c>SocketsHttpHandler</c>
/// carries one, and the runtime's OpenSSL shim never calls <c>SSL_CTX_set1_groups</c>. Every SDK transport
/// therefore offers exactly what the platform TLS library offers by default. On Linux that is OpenSSL, which from
/// <b>3.5</b> offers <c>X25519MLKEM768</c> first, with an X25519 key share beside it and P-256 in the list. The
/// SDK sets no process-global TLS state to change that (&#167;6.2 rule 3): no <c>ServicePointManager</c>, no
/// <c>OPENSSL_CONF</c>, no <c>AppContext</c> switch.
/// </para>
/// <para>
/// <b>The further hybrid groups (contract 1.75 draft, rules 7 and 8) are declined</b> for the same reason:
/// without a per-connection list the SDK cannot add <c>SecP256r1MLKEM768</c> or <c>SecP384r1MLKEM1024</c>
/// and offers no "prefer the strongest" setting. An operator can name them process-wide in the OpenSSL
/// configuration.
/// </para>
/// <para>
/// <b>How the answer is derived.</b> Not from a version table: the SDK starts a client handshake against an
/// in-memory stream, captures the <c>ClientHello</c> the platform stack writes, and reads its
/// <c>supported_groups</c> extension. A transport offers the hybrid group when TLS 1.3 is offered, the first
/// listed group is <c>X25519MLKEM768</c> (<c>0x11EC</c>) and X25519 (<c>0x001D</c>) is still listed as the
/// fallback. No byte reaches the network, and the result is computed once per process. Anything the probe cannot
/// establish answers <c>false</c>. The same probe therefore reflects a system-wide OpenSSL configuration
/// (for example a crypto policy that removes the group) as well as the library version.
/// </para>
/// </remarks>
public static class PostQuantumKex
{
    /// <summary>The IANA <c>NamedGroup</c> name of the hybrid group, as CONTRACT.md &#167;6.2 spells it.</summary>
    public const string HybridGroupName = "X25519MLKEM768";

    /// <summary>IANA <c>NamedGroup</c> code point of <c>X25519MLKEM768</c>.</summary>
    internal const ushort X25519MLKEM768 = 0x11EC;

    /// <summary>IANA <c>NamedGroup</c> code point of <c>x25519</c>.</summary>
    internal const ushort X25519 = 0x001D;

    private static readonly Lazy<PostQuantumKexAvailability> s_available = new(Probe, LazyThreadSafetyMode.ExecutionAndPublication);

    /// <summary>
    /// CONTRACT.md &#167;6.2 rule 4: per transport, whether a connection the SDK itself builds offers
    /// <c>X25519MLKEM768</c> first in this runtime. Performs no network I/O; computed once per process.
    /// </summary>
    /// <remarks>
    /// This describes the transports the SDK constructs (<c>AxiamClient</c>'s REST handler, the gRPC channel of
    /// <c>AxiamGrpcAuthzClient</c> / <c>TokenGrpcClient</c>, and the AMQP connection factories). A
    /// <c>SocketsHttpHandler</c> a caller composes and registers through <c>IHttpClientFactory</c> is the caller's;
    /// this query does not speak for it.
    /// </remarks>
    public static PostQuantumKexAvailability PostQuantumKexAvailable => s_available.Value;

    private static PostQuantumKexAvailability Probe()
    {
        // The three shapes the SDK's transports hand to SslStream. Groups are not configurable per connection in
        // .NET, so they are expected to agree; each is probed anyway so a runtime where they differ is reported
        // per transport rather than assumed.
        // Every transport is TLS 1.3 only (§6.3), so each probe is too.
        bool rest = OffersHybridFirst(OfferedGroups(new SslClientAuthenticationOptions
        {
            ApplicationProtocols = [SslApplicationProtocol.Http11],
            EnabledSslProtocols = SslProtocols.Tls13,
        }));
        bool grpc = OffersHybridFirst(OfferedGroups(new SslClientAuthenticationOptions
        {
            ApplicationProtocols = [SslApplicationProtocol.Http2],
            EnabledSslProtocols = SslProtocols.Tls13,
        }));
        bool amqp = OffersHybridFirst(OfferedGroups(new SslClientAuthenticationOptions
        {
            EnabledSslProtocols = SslProtocols.Tls13,
        }));
        return new PostQuantumKexAvailability(rest, grpc, amqp);
    }

    /// <summary>
    /// Whether a parsed <c>ClientHello</c> offers the hybrid group first, keeps X25519 as fallback and offers TLS 1.3.
    /// </summary>
    internal static bool OffersHybridFirst(ClientHelloGroups? hello) =>
        hello is { OffersTls13: true } h
        && h.SupportedGroups.Count > 0
        && h.SupportedGroups[0] == X25519MLKEM768
        && h.SupportedGroups.Contains(X25519);

    /// <summary>
    /// Runs the client side of a handshake against an in-memory stream with <paramref name="options"/> and returns the
    /// groups of the <c>ClientHello</c> it wrote, or <c>null</c> when none could be captured.
    /// </summary>
    internal static ClientHelloGroups? OfferedGroups(SslClientAuthenticationOptions options)
    {
        options.TargetHost = "axiam-pq-probe.invalid";
        var capture = new ClientHelloCapture();
        try
        {
            using var ssl = new SslStream(capture, leaveInnerStreamOpen: true);
            ssl.AuthenticateAsClient(options);
        }
        catch (Exception)
        {
            // Expected: the capture stream aborts the handshake as soon as the ClientHello is complete. Any other
            // failure leaves the buffer short and the parser answers null, which reads as `false`.
        }

        return ParseClientHello(capture.Captured);
    }

    /// <summary>
    /// Parses one TLS plaintext record holding a <c>ClientHello</c> and returns its <c>supported_groups</c> list (in
    /// order) and whether <c>supported_versions</c> lists TLS 1.3. Returns <c>null</c> on anything malformed.
    /// </summary>
    internal static ClientHelloGroups? ParseClientHello(ReadOnlySpan<byte> record)
    {
        try
        {
            // TLSPlaintext: type(1)=handshake(22) version(2) length(2)
            if (record.Length < 5 || record[0] != 22)
            {
                return null;
            }

            int recordLength = BinaryPrimitives.ReadUInt16BigEndian(record[3..]);
            ReadOnlySpan<byte> hs = record.Slice(5, recordLength);

            // Handshake: msg_type(1)=client_hello(1) length(3)
            if (hs[0] != 1)
            {
                return null;
            }

            int bodyLength = (hs[1] << 16) | (hs[2] << 8) | hs[3];
            ReadOnlySpan<byte> body = hs.Slice(4, bodyLength);

            int p = 2 + 32; // legacy_version, random
            p += 1 + body[p]; // legacy_session_id
            p += 2 + BinaryPrimitives.ReadUInt16BigEndian(body[p..]); // cipher_suites
            p += 1 + body[p]; // legacy_compression_methods
            int extensionsLength = BinaryPrimitives.ReadUInt16BigEndian(body[p..]);
            ReadOnlySpan<byte> extensions = body.Slice(p + 2, extensionsLength);

            var groups = new List<ushort>();
            bool tls13 = false;
            while (extensions.Length >= 4)
            {
                ushort type = BinaryPrimitives.ReadUInt16BigEndian(extensions);
                int length = BinaryPrimitives.ReadUInt16BigEndian(extensions[2..]);
                ReadOnlySpan<byte> data = extensions.Slice(4, length);
                if (type == 0x000A)
                {
                    // supported_groups: NamedGroupList<2..2^16-1>
                    int listLength = BinaryPrimitives.ReadUInt16BigEndian(data);
                    for (int i = 0; i + 1 < listLength; i += 2)
                    {
                        groups.Add(BinaryPrimitives.ReadUInt16BigEndian(data[(2 + i)..]));
                    }
                }
                else if (type == 0x002B)
                {
                    // supported_versions (ClientHello form): ProtocolVersion versions<2..254>
                    int listLength = data[0];
                    for (int i = 0; i + 1 < listLength; i += 2)
                    {
                        if (BinaryPrimitives.ReadUInt16BigEndian(data[(1 + i)..]) == 0x0304)
                        {
                            tls13 = true;
                        }
                    }
                }

                extensions = extensions[(4 + length)..];
            }

            return new ClientHelloGroups(groups, tls13);
        }
        catch (Exception ex) when (ex is ArgumentOutOfRangeException or IndexOutOfRangeException)
        {
            return null;
        }
    }

    /// <summary>The key-exchange part of a parsed <c>ClientHello</c>.</summary>
    /// <param name="SupportedGroups">The <c>supported_groups</c> code points, in the client's preference order.</param>
    /// <param name="OffersTls13">Whether <c>supported_versions</c> lists TLS 1.3.</param>
    internal sealed record ClientHelloGroups(IReadOnlyList<ushort> SupportedGroups, bool OffersTls13);

    /// <summary>
    /// A write-only in-memory stream that keeps what <see cref="SslStream"/> writes and aborts the handshake once a
    /// full TLS record is held, so nothing is ever read from or sent to a peer.
    /// </summary>
    private sealed class ClientHelloCapture : Stream
    {
        private readonly MemoryStream _buffer = new();

        internal ReadOnlySpan<byte> Captured => _buffer.GetBuffer().AsSpan(0, (int)_buffer.Length);

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => true;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));

        public override void Write(ReadOnlySpan<byte> buffer)
        {
            _buffer.Write(buffer);
            ReadOnlySpan<byte> held = Captured;
            if (held.Length >= 5 && held.Length >= 5 + BinaryPrimitives.ReadUInt16BigEndian(held[3..]))
            {
                throw new ProbeCompleteException();
            }
        }

        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        {
            Write(buffer.AsSpan(offset, count));
            return Task.CompletedTask;
        }

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            Write(buffer.Span);
            return ValueTask.CompletedTask;
        }

        // No peer: a read means the stack wants a ServerHello, which never comes.
        public override int Read(byte[] buffer, int offset, int count) => throw new ProbeCompleteException();

        public override void Flush()
        {
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();
    }

    private sealed class ProbeCompleteException : IOException
    {
        public ProbeCompleteException()
            : base("ClientHello captured")
        {
        }
    }
}
