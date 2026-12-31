using System.Reflection;
using System.Text;
using System.Text.Json;
using Axiam.Sdk.Core;
using Axiam.Sdk.Options;
using Axiam.Sdk.Tests.Fixtures;
using Xunit;

namespace Axiam.Sdk.Tests;

/// <summary>CONTRACT.md &#167;12.1 (contract 1.76): a kept service-account token is dropped when the client
/// rotates that account's secret.</summary>
public sealed class Contract176RotateSecretTests
{
    private const string Tenant = "11111111-1111-1111-1111-111111111111";

    private static string Token(Guid subject)
    {
        static string Part(object value) =>
            Convert.ToBase64String(JsonSerializer.SerializeToUtf8Bytes(value)).TrimEnd('=').Replace('+', '-').Replace('/', '_');

        return $"{Part(new { alg = "none" })}.{Part(new { sub = subject, jti = Guid.NewGuid() })}.unsigned";
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task RotatingASecretDropsTheHeldTokenOfThatAccountOnly(bool own)
    {
        Guid account = Guid.NewGuid();
        Guid rotated = own ? account : Guid.NewGuid();
        string token = Token(account);
        using var server = new DroppingServer
        {
            Responder = r => r.Path == "/api/v1/auth/device"
                ? new ServerReply(200, JsonSerializer.Serialize(new { access_token = token, token_type = "Bearer", expires_in = 900 }))
                : r.Path.EndsWith("/rotate-secret", StringComparison.Ordinal)
                    ? new ServerReply(200, JsonSerializer.Serialize(new { client_id = "sa_x", client_secret = Guid.NewGuid().ToString("N") }))
                    : new ServerReply(200, "{\"allowed\":true}"),
        };
        (byte[] cert, byte[] key) = Contract175ClearCredentialsTests.Identity();
        using var client = new AxiamClient(server.BaseUri, Tenant, new AxiamClientOptions
        {
            BaseUrl = server.BaseUri,
            TenantId = Tenant,
            ClientCertificatePem = cert,
            ClientKeyPem = key,
        });
        using AxiamClient device = (await client.AuthenticateDeviceAsync()).Client;
        AxiamClient view = device.ActingTenant(Guid.NewGuid());

        await view.ServiceAccounts.RotateSecretAsync(rotated);
        await device.Authz.CheckAccessAsync("read", Guid.NewGuid());

        WireRequest check = server.Requests[^1];
        Assert.Equal(!own, check.Headers.ContainsKey("authorization"));
        Assert.Equal(own ? null : token, device.CurrentAccessToken);
    }

    /// <summary>The comparison and the release are one step under the guard a sign-in commits under.</summary>
    [Fact]
    public void TheDroppedTokenIsComparedAndReleasedUnderTheSignInGuard()
    {
        var account = Guid.NewGuid();
        using var client = new AxiamClient(new Uri("https://iam.example.test"), Tenant, new AxiamClientOptions
        {
            BaseUrl = new Uri("https://iam.example.test"),
            TenantId = Tenant,
        });
        const BindingFlags Private = BindingFlags.Instance | BindingFlags.NonPublic;
        object handler = typeof(AxiamClient).GetField("_authHandler", Private)!.GetValue(client)!;
        FieldInfo bearer = handler.GetType().GetField("_staticBearerToken", Private)!;
        string payload = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{{\"sub\":\"{account}\"}}")).TrimEnd('=')
            .Replace('+', '-').Replace('/', '_');
        bearer.SetValue(handler, $"e30.{payload}.{Guid.NewGuid():N}");
        var guard = (Auth.RefreshGuard)typeof(AxiamClient).GetField("_refreshGuard", Private)!.GetValue(client)!;
        MethodInfo drop = typeof(AxiamClient).GetMethod("DropTokenOf", Private)!;

        var dropping = new Thread(() => drop.Invoke(client, new object[] { account }));
        lock (guard.CommitGate)
        {
            dropping.Start();
            Assert.False(dropping.Join(TimeSpan.FromMilliseconds(300)), "it waits for the guard");
            Assert.NotNull(bearer.GetValue(handler));
        }

        Assert.True(dropping.Join(TimeSpan.FromSeconds(30)));
        Assert.Null(bearer.GetValue(handler));
    }
}
