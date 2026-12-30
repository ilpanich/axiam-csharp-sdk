using Axiam.Sdk.Core;
using Axiam.Sdk.Options;
using Axiam.Sdk.Tests.Fixtures;
using Xunit;

namespace Axiam.Sdk.Tests;

/// <summary>
/// CONTRACT.md &#167;27.4 rule 1: <c>platform.health</c>, <c>platform.ready</c> and
/// <c>privacy.cancel_delete</c> need no session; every other operation still does.
/// </summary>
[Trait("Category", "Fast")]
public sealed class Contract176NoSessionTests
{
    private const string TenantId = "11111111-1111-1111-1111-111111111111";

    private static readonly Dictionary<string, (string Path, Func<AxiamClient, Task> Call)> Open = new()
    {
        ["health"] = ("/health", c => c.Management.Platform.HealthAsync()),
        ["ready"] = ("/ready", c => c.Management.Platform.ReadyAsync()),
        ["cancel-delete"] = ("/api/v1/auth/account/delete/cancel",
            c => c.Management.Privacy.CancelDeleteAsync(Guid.NewGuid().ToString("N"))),
    };

    private static AxiamClient Client(DroppingServer wire) => new(wire.BaseUri, TenantId, new AxiamClientOptions
    {
        BaseUrl = wire.BaseUri,
        TenantId = TenantId,
        MaxRetryAttempts = 1,
    });

    [Theory]
    [InlineData("health")]
    [InlineData("ready")]
    [InlineData("cancel-delete")]
    public async Task IsSentByAClientThatNeverSignedIn_WithoutACredential(string name)
    {
        (string path, Func<AxiamClient, Task> call) = Open[name];
        using var wire = new DroppingServer { Responder = _ => new ServerReply(200, "{}") };
        using AxiamClient client = Client(wire);

        Exception? error = await Record.ExceptionAsync(() => call(client));

        // The empty object is no health report; what matters here is that the request went out.
        Assert.IsNotType<AuthError>(error);
        WireRequest sent = Assert.Single(wire.Requests);
        Assert.Equal(path, sent.Path.Split('?')[0]);
        Assert.False(sent.Headers.ContainsKey("Authorization"));
        Assert.False(sent.Headers.ContainsKey("Cookie"));
    }

    [Theory]
    [InlineData("health")]
    [InlineData("ready")]
    [InlineData("cancel-delete")]
    public async Task A401WithoutASession_StartsNoRefresh(string name)
    {
        (_, Func<AxiamClient, Task> call) = Open[name];
        using var wire = new DroppingServer { Responder = _ => new ServerReply(401, "{}") };
        using AxiamClient client = Client(wire);

        await Assert.ThrowsAsync<AuthError>(() => call(client));

        Assert.Single(wire.Requests);
    }

    [Fact]
    public async Task AnotherOperationWithoutASession_IsRefusedBeforeTheWire()
    {
        using var wire = new DroppingServer { Responder = _ => new ServerReply(200, "{}") };
        using AxiamClient client = Client(wire);

        await Assert.ThrowsAsync<AuthError>(() => client.Management.Privacy.RequestExportAsync());

        Assert.Empty(wire.Requests);
    }

    [Fact]
    public async Task TheAnswerToAnAnonymousCallIsNotAdopted()
    {
        using var wire = new DroppingServer
        {
            Responder = _ => new ServerReply(
                200,
                "{}",
                "Set-Cookie: axiam_access=planted; Path=/",
                "Set-Cookie: axiam_refresh=planted; Path=/api/v1/auth/refresh",
                "Set-Cookie: axiam_csrf=planted; Path=/",
                "X-CSRF-Token: planted"),
        };
        using AxiamClient client = Client(wire);

        await Record.ExceptionAsync(() => client.Management.Platform.HealthAsync());
        await Record.ExceptionAsync(() => client.Management.Platform.HealthAsync());
        await Assert.ThrowsAsync<AuthError>(() => client.Management.Privacy.ListConsentsAsync());

        Assert.Equal(2, wire.Requests.Count);
        Assert.All(wire.Requests, sent =>
        {
            Assert.False(sent.Headers.ContainsKey("Authorization"));
            Assert.False(sent.Headers.ContainsKey("Cookie"));
            Assert.False(sent.Headers.ContainsKey("X-CSRF-Token"));
        });
    }

    [Theory]
    [InlineData("health")]
    [InlineData("cancel-delete")]
    public async Task AClosedClientStillRefuses(string name)
    {
        using var wire = new DroppingServer { Responder = _ => new ServerReply(200, "{}") };
        AxiamClient client = Client(wire);
        client.Dispose();

        await Assert.ThrowsAnyAsync<Exception>(() => Open[name].Call(client));

        Assert.Empty(wire.Requests);
    }
}
