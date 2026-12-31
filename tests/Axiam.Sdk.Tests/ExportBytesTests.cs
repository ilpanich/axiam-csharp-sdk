using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using Axiam.Sdk.Core;
using Axiam.Sdk.Management;
using Axiam.Sdk.Options;
using Axiam.Sdk.Tests.Fixtures;
using Xunit;

namespace Axiam.Sdk.Tests;

/// <summary>Contract 1.76, &#167;27.8 "Raw bodies": the two exports return their content.</summary>
public class ExportBytesTests
{
    private const string Tenant = "11111111-1111-1111-1111-111111111111";
    private static readonly byte[] Export = Encoding.UTF8.GetBytes("{\"name\":\"Zoë\"}\n{\"n\":2}\n");

    public static TheoryData<bool> Both => new() { true, false };

    private static async Task<byte[]> CallAsync(AxiamClient client, bool personal) =>
        personal
            ? await client.Management.Privacy.DownloadExportAsync(Guid.NewGuid().ToString("N"))
            : await client.Management.Tenants.ExportAuditAsync(Guid.NewGuid());

    /// <summary>A server that answers every request with <paramref name="status"/> and the given bytes.</summary>
    private static async Task WithServerAsync(int status, byte[] body, int declaredLength, Func<AxiamClient, Task> test, List<string>? requests = null)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        Task serving = Task.Run(async () =>
        {
            while (true)
            {
                TcpClient tcp;
                try
                {
                    tcp = await listener.AcceptTcpClientAsync();
                }
                catch (Exception ex) when (ex is SocketException or ObjectDisposedException or InvalidOperationException)
                {
                    return;
                }

                using (tcp)
                {
                    NetworkStream stream = tcp.GetStream();
                    var head = new StringBuilder();
                    var one = new byte[1];
                    while (!head.ToString().EndsWith("\r\n\r\n", StringComparison.Ordinal) && await stream.ReadAsync(one) == 1)
                    {
                        head.Append((char)one[0]);
                    }

                    requests?.Add(head.ToString());
                    await stream.WriteAsync(Encoding.ASCII.GetBytes(
                        $"HTTP/1.1 {status} X\r\nContent-Type: application/x-ndjson\r\nContent-Length: {declaredLength}\r\nConnection: close\r\n\r\n"));
                    await stream.WriteAsync(body);
                }
            }
        });

        var address = new Uri($"http://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}");
        using AxiamClient client = SignedIn(address);
        try
        {
            await test(client);
        }
        finally
        {
            listener.Stop();
            await serving;
        }
    }

    [Theory]
    [MemberData(nameof(Both))]
    public Task TheBodyArrivesByteForByte(bool personal) =>
        WithServerAsync(200, Export, Export.Length, async client => Assert.Equal(Export, await CallAsync(client, personal)));

    [Theory]
    [MemberData(nameof(Both))]
    public Task AnEmptyBodyIsAnEmptyValue(bool personal) =>
        WithServerAsync(200, [], 0, async client => Assert.Empty(await CallAsync(client, personal)));

    [Theory]
    [MemberData(nameof(Both))]
    public Task ATruncatedBodyIsANetworkError(bool personal) =>
        WithServerAsync(200, Export, Export.Length + 50, async client =>
        {
            NetworkError error = await Assert.ThrowsAsync<NetworkError>(() => CallAsync(client, personal));
            Assert.DoesNotContain("Zo", error.ToString(), StringComparison.Ordinal);
        });

    [Theory]
    [MemberData(nameof(Both))]
    public Task A404MapsAsUsual(bool personal)
    {
        byte[] body = Encoding.UTF8.GetBytes("{\"error\":\"not_found\"}");
        return WithServerAsync(404, body, body.Length, async client =>
            await Assert.ThrowsAsync<NotFoundError>(() => CallAsync(client, personal)));
    }

    /// <summary>A read of bytes that spends nothing follows &#167;16 like any GET. No operation of the registry is
    /// one today, so the transport is asked directly.</summary>
    [Fact]
    public async Task AGetForBytesThatMayBeRepeatedIsRetriedAfterA503()
    {
        using var wire = new DroppingServer();
        wire.Responder = _ => wire.Requests.Count == 1 ? new ServerReply(503, "{}") : new ServerReply(200, "raw, not JSON");
        using AxiamClient client = SignedIn(wire.BaseUri);
        var transport = (ManagementTransport)typeof(AxiamClient)
            .GetProperty("ManagementRequests", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(client)!;

        byte[] body = await transport.SendForBytesAsync(
            "test.read_bytes", HttpMethod.Get, "/api/v1/bytes", "/api/v1/bytes", null, null, CancellationToken.None);

        Assert.Equal("raw, not JSON", Encoding.UTF8.GetString(body));
        Assert.Equal(2, wire.Requests.Count);
    }

    /// <summary>The link is spent once the server has answered: a retry would hide the cause behind a 404.</summary>
    [Theory]
    [InlineData(503, 0)]
    [InlineData(200, 50)]
    public async Task TheDownloadIsSentOnce(int status, int missing)
    {
        var requests = new List<string>();
        await WithServerAsync(
            status, Export, Export.Length + missing,
            async client => await Assert.ThrowsAsync<NetworkError>(() => CallAsync(client, personal: true)),
            requests);

        Assert.Single(requests);
    }

    /// <summary>Not by the HTTP stack either, which may repeat a GET when a reused connection turns out closed.</summary>
    [Fact]
    public async Task TheDownloadIsNotRepeatedOnAClosedReusedConnection()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var downloads = new List<string>();
        Task serving = Task.Run(async () =>
        {
            while (true)
            {
                TcpClient tcp;
                try
                {
                    tcp = await listener.AcceptTcpClientAsync();
                }
                catch (Exception ex) when (ex is SocketException or ObjectDisposedException or InvalidOperationException)
                {
                    return;
                }

                _ = Task.Run(async () =>
                {
                    using (tcp)
                    {
                        NetworkStream stream = tcp.GetStream();
                        while (await ReadHeadAsync(stream) is { } head)
                        {
                            if (head.Contains("/account/export/", StringComparison.Ordinal))
                            {
                                lock (downloads)
                                {
                                    downloads.Add(head);
                                }

                                return; // closed without an answer
                            }

                            await stream.WriteAsync(Encoding.ASCII.GetBytes(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n[]"));
                        }
                    }
                });
            }
        });

        var address = new Uri($"http://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}");
        using AxiamClient client = SignedIn(address);
        await client.Management.Privacy.ListConsentsAsync(); // leaves a pooled connection
        await Assert.ThrowsAsync<NetworkError>(() => CallAsync(client, personal: true));
        listener.Stop();
        await serving;

        Assert.Single(downloads);
    }

    public static TheoryData<string, string> SecretInUrl()
    {
        var data = new TheoryData<string, string>();
        foreach (string call in new[] { "reset-context", "cancel-delete", "download" })
        {
            foreach (string how in new[] { "refused", "closed", "truncated", "silent" })
            {
                data.Add(call, how);
            }
        }

        return data;
    }

    /// <summary>An unspent token is a secret: no failure of a call that puts it in the URL quotes it.</summary>
    [Theory]
    [MemberData(nameof(SecretInUrl))]
    public async Task NoFailureQuotesTheTokenInTheUrl(string call, string how)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var held = new List<TcpClient>();
        Task serving = Task.Run(async () =>
        {
            try
            {
                TcpClient tcp = await listener.AcceptTcpClientAsync();
                held.Add(tcp);
                await ReadHeadAsync(tcp.GetStream());
                if (how == "truncated")
                {
                    await tcp.GetStream().WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\nabc"));
                }

                if (how != "silent")
                {
                    tcp.Dispose();
                }
            }
            catch (Exception ex) when (ex is SocketException or ObjectDisposedException or InvalidOperationException)
            {
            }
        });
        var address = new Uri($"http://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}");
        using AxiamClient client = SignedIn(address, TimeSpan.FromSeconds(1));
        if (how == "refused")
        {
            listener.Stop();
        }

        string token = Convert.ToHexString(RandomNumberGenerator.GetBytes(20));
        Exception error = await Assert.ThrowsAnyAsync<Exception>(() => call switch
        {
            "reset-context" => client.PasswordResetContextAsync(Sensitive<string>.Wrap(token)),
            "cancel-delete" => client.Management.Privacy.CancelDeleteAsync(token),
            _ => client.Management.Privacy.DownloadExportAsync(token),
        });

        string shown = error.ToString();
        foreach (System.Collections.DictionaryEntry entry in error.Data)
        {
            shown += $"{entry.Key}={entry.Value}";
        }

        Assert.DoesNotContain(token, shown, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("token=", shown, StringComparison.OrdinalIgnoreCase);
        Assert.IsType<NetworkError>(error);
        listener.Stop();
        await serving;
        held.ForEach(c => c.Dispose());
    }

    /// <summary>The cancel link is spent by the request too: one send, by neither &#167;16 nor the HTTP stack.</summary>
    [Theory]
    [InlineData(503)]
    [InlineData(0)]
    public async Task CancelDeleteIsSentOnce(int status)
    {
        using var server = new DroppingServer
        {
            Drops = path => status == 0 && path.Contains("/delete/cancel", StringComparison.Ordinal),
        };
        server.Responder = r => r.Path.Contains("/delete/cancel", StringComparison.Ordinal)
            ? new ServerReply(503, "{}")
            : new ServerReply(200, "[]");
        using AxiamClient client = SignedIn(server.BaseUri);
        await client.Management.Privacy.ListConsentsAsync(); // leaves a pooled connection

        await Assert.ThrowsAsync<NetworkError>(() => client.Management.Privacy.CancelDeleteAsync(Guid.NewGuid().ToString("N")));

        Assert.Single(server.Requests, r => r.Path.Contains("/delete/cancel", StringComparison.Ordinal));
    }

    /// <summary>A 200 that is not the JSON expected is the SDK's error, not the parser's.</summary>
    [Theory]
    [InlineData("<html>")]
    [InlineData("[1]")]
    public async Task AnUnreadableResetContextIsANetworkError(string body)
    {
        using var server = new DroppingServer { Responder = _ => new ServerReply(200, body) };
        using AxiamClient client = SignedIn(server.BaseUri);

        await Assert.ThrowsAsync<NetworkError>(
            () => client.PasswordResetContextAsync(Sensitive<string>.Wrap(Guid.NewGuid().ToString("N"))));
    }

    private static async Task<string?> ReadHeadAsync(NetworkStream stream)
    {
        var head = new StringBuilder();
        var one = new byte[1];
        while (!head.ToString().EndsWith("\r\n\r\n", StringComparison.Ordinal))
        {
            if (await stream.ReadAsync(one) != 1)
            {
                return null;
            }

            head.Append((char)one[0]);
        }

        return head.ToString();
    }

    private static AxiamClient SignedIn(Uri address, TimeSpan? timeout = null)
    {
        var client = new AxiamClient(address, Tenant, new AxiamClientOptions
        {
            BaseUrl = address,
            TenantId = Tenant,
            OrgId = Guid.NewGuid(),
            RequestTimeout = timeout ?? TimeSpan.FromSeconds(30),
        });
        var jar = (CookieContainer)typeof(AxiamClient)
            .GetField("_cookieContainer", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(client)!;
        jar.Add(address, new Cookie("axiam_access", Convert.ToHexString(RandomNumberGenerator.GetBytes(16))));
        return client;
    }
}
