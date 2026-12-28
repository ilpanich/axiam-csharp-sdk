using Axiam.Sdk.Core;
using Axiam.Sdk.Options;
using Axiam.Sdk.Tests.Fixtures;
using Xunit;

namespace Axiam.Sdk.Tests;

/// <summary>The &#167;17 memo across a login in flight and across handles, and a device handle that signs in.</summary>
[Trait("Category", "Fast")]
public class MemoAndDeviceHandleTests
{
    private const string Tenant = "11111111-1111-1111-1111-111111111111";
    private const string CheckPath = "/api/v1/authz/check";

    private static AxiamClient Client(Uri baseUri, byte[]? cert = null, byte[]? key = null) =>
        new(baseUri, Tenant, new AxiamClientOptions
        {
            BaseUrl = baseUri,
            TenantId = Tenant,
            DecisionMemoTtl = TimeSpan.FromSeconds(5),
            ClientCertificatePem = cert,
            ClientKeyPem = key,
        });

    /// <summary>&#167;17.1 rule 9: an answer to a check sent for one user is not kept for the next.</summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ACheckInFlightAcrossALogin_IsNotMemoized(bool sentBeforeTheLogin)
    {
        using var checkReceived = new ManualResetEventSlim();
        using var checkMayAnswer = new ManualResetEventSlim();
        using var loginReceived = new ManualResetEventSlim();
        using var loginMayAnswer = new ManualResetEventSlim();
        int logins = 0;
        int checks = 0;
        using var server = new DroppingServer
        {
            Responder = request =>
            {
                if (request.Path == "/api/v1/auth/login")
                {
                    if (Interlocked.Increment(ref logins) == 2)
                    {
                        loginReceived.Set();
                        loginMayAnswer.Wait(TimeSpan.FromSeconds(20));
                    }

                    return Contract175ClearCredentialsTests.LoginReply();
                }

                if (Interlocked.Increment(ref checks) == 1)
                {
                    checkReceived.Set();
                    checkMayAnswer.Wait(TimeSpan.FromSeconds(20));
                }

                return new ServerReply(200, "{\"allowed\":true}");
            },
        };
        using AxiamClient client = Client(server.BaseUri);
        await client.LoginAsync("alice@example.com", "pw");
        Guid resource = Guid.NewGuid();
        Task<AccessDecision> Check() => client.Authz.CheckAccessDecisionAsync("read", resource);

        Task? login = null;
        if (!sentBeforeTheLogin)
        {
            login = Task.Run(() => client.LoginAsync("bob@example.com", "pw"));
            Assert.True(loginReceived.Wait(TimeSpan.FromSeconds(10)));
        }

        Task<AccessDecision> first = Task.Run(Check);
        Assert.True(checkReceived.Wait(TimeSpan.FromSeconds(10)));
        login ??= Task.Run(() => client.LoginAsync("bob@example.com", "pw"));
        loginMayAnswer.Set();
        await login;
        checkMayAnswer.Set();
        await first;

        await Check();

        Assert.Equal(2, server.For(CheckPath).Count);
    }

    [Fact]
    public async Task ADeviceHandlesMemoIsKeyedByItsActingTenant()
    {
        using var server = new DroppingServer
        {
            Responder = r => r.Path == "/api/v1/auth/device"
                ? new ServerReply(200, "{\"access_token\":\"device-token\",\"token_type\":\"Bearer\",\"expires_in\":900}")
                : new ServerReply(200, "{\"allowed\":true}"),
        };
        (byte[] cert, byte[] key) = Contract175ClearCredentialsTests.Identity();
        using AxiamClient client = Client(server.BaseUri, cert, key);
        using AxiamClient acting = client.ActingTenant(Guid.NewGuid());
        using AxiamClient device = (await acting.AuthenticateDeviceAsync()).Client;
        Guid resource = Guid.NewGuid();

        await device.Authz.CheckAccessDecisionAsync("read", resource);
        using AxiamClient own = device.ClearActingTenant();
        await own.Authz.CheckAccessDecisionAsync("read", resource);

        Assert.Equal(2, server.For(CheckPath).Count);
    }

    /// <summary>Once a login has replaced the device credential, the session refreshes like any other.</summary>
    [Fact]
    public async Task ADeviceHandleThatSignsIn_CanRefresh()
    {
        using var server = new DroppingServer
        {
            Responder = r => r.Path switch
            {
                "/api/v1/auth/device" => new ServerReply(200, "{\"access_token\":\"device-token\",\"token_type\":\"Bearer\",\"expires_in\":900}"),
                "/api/v1/auth/login" or "/api/v1/auth/refresh" => Contract175ClearCredentialsTests.LoginReply(),
                _ => null,
            },
        };
        (byte[] cert, byte[] key) = Contract175ClearCredentialsTests.Identity();
        using AxiamClient client = Client(server.BaseUri, cert, key);
        using AxiamClient device = (await client.AuthenticateDeviceAsync()).Client;
        await device.LoginAsync("alice@example.com", "pw");

        await device.RefreshAsync();

        Assert.Single(server.For("/api/v1/auth/refresh"));
    }
}
