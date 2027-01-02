using System.Text;
using System.Text.Json;
using Axiam.Sdk.Core;
using Axiam.Sdk.Opaque;
using Axiam.Sdk.Options;
using Axiam.Sdk.Rest;
using Axiam.Sdk.Tests.Fixtures;
using Xunit;

namespace Axiam.Sdk.Tests;

/// <summary>
/// CONTRACT.md &#167;27.4 rule 3: an organization or tenant id taken from the session goes out only under that
/// session's credentials.
/// </summary>
[Trait("Category", "Fast")]
[Collection("Opaque")]
public sealed class SessionScopeTests : IDisposable
{
    private const string LoginPath = "/api/v1/auth/login";
    private const string RefreshPath = "/api/v1/auth/refresh";
    private const string LogoutPath = "/api/v1/auth/logout";
    private const string EnrollPath = "/api/v1/auth/opaque/register/start";

    private static readonly Guid AliceOrg = Guid.Parse("a0000000-0000-4000-8000-000000000001");
    private static readonly Guid AliceTenant = Guid.Parse("a0000000-0000-4000-8000-000000000002");
    private static readonly Guid BobOrg = Guid.Parse("b0000000-0000-4000-8000-000000000001");
    private static readonly Guid BobTenant = Guid.Parse("b0000000-0000-4000-8000-000000000002");

    private static readonly TimeSpan Wait = TimeSpan.FromSeconds(10);

    private readonly DroppingServer _server = new() { Responder = Answer };

    // Run once, by the first request of a management call, where the test has placed it.
    private Action? _beforeTheRequest;

    public void Dispose() => _server.Dispose();

    private static string Jwt(Guid org, Guid tenant, string user)
    {
        static string B64(byte[] bytes) => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(new
        {
            jti = user,
            sub = "33333333-3333-3333-3333-333333333333",
            tenant_id = tenant,
            org_id = org,
            exp = DateTimeOffset.UtcNow.AddMinutes(15).ToUnixTimeSeconds(),
        });
        return $"{B64(Encoding.UTF8.GetBytes("{}"))}.{B64(payload)}.{user}";
    }

    private static ServerReply Session(Guid org, Guid tenant, string user) => new(
        200,
        $"{{\"user\":{{\"tenant_id\":\"{tenant}\",\"principal_tenant_id\":\"{tenant}\"}}}}",
        $"Set-Cookie: axiam_access={Jwt(org, tenant, user)}; Path=/; HttpOnly",
        $"Set-Cookie: axiam_refresh=refresh-{user}; Path={RefreshPath}; HttpOnly",
        $"Set-Cookie: axiam_csrf=csrf-{user}; Path=/");

    private static ServerReply Answer(WireRequest request) => request.Path switch
    {
        LoginPath when request.Body.Contains("bob", StringComparison.Ordinal) => Session(BobOrg, BobTenant, "bob"),
        LoginPath => Session(AliceOrg, AliceTenant, "alice"),
        RefreshPath => Session(AliceOrg, AliceTenant, "alice-renewed"),
        LogoutPath => new ServerReply(204, string.Empty),
        EnrollPath => new ServerReply(
            200,
            "{\"opaque_session\":\"reg-handle\",\"registration_response\":\"726573703a\"," +
            "\"ksf\":\"argon2id\",\"memory_kib\":19456,\"iterations\":2,\"parallelism\":1}"),
        _ when request.Method == "DELETE" => new ServerReply(204, string.Empty),
        _ => new ServerReply(200, "{\"items\":[],\"total\":0,\"offset\":0,\"limit\":50}"),
    };

    private async Task<AxiamClient> AliceAsync(string seam, Guid? configuredOrg = null)
    {
        var client = new AxiamClient(_server.BaseUri, "acme", new AxiamClientOptions
        {
            BaseUrl = _server.BaseUri,
            TenantId = "acme",
            OrgId = configuredOrg,
            OrgSlug = configuredOrg is null ? "acme-org" : null,
            MaxRetryAttempts = 1,
            TelemetryHook = e =>
            {
                if (seam == "before the send" && e is RequestStartEvent { PathTemplate: var path } && IsManaged(path))
                {
                    RunOnce();
                }
            },
        });
        await client.LoginAsync("alice@example.com", "pw").WaitAsync(Wait);
        SessionMatrixTests.Field<AxiamHttpMessageHandler>(client, "_authHandler").BeforeAttachForTesting = path =>
        {
            if (seam == "at the attachment" && (IsManaged(path!) || path == EnrollPath))
            {
                RunOnce();
            }
        };
        return client;
    }

    private static bool IsManaged(string path) =>
        path.StartsWith("/api/v1/organizations/", StringComparison.Ordinal)
        || path.StartsWith("/api/v1/tenants/", StringComparison.Ordinal);

    private void RunOnce() => Interlocked.Exchange(ref _beforeTheRequest, null)?.Invoke();

    // Another thread of the application: nothing of the call's own flow reaches it.
    private static void Elsewhere(Func<Task> change)
    {
        Task task;
        using (ExecutionContext.SuppressFlow())
        {
            task = Task.Run(change);
        }

        Assert.True(task.Wait(Wait));
    }

    private static Task ChangeAsync(AxiamClient client, string change) => change switch
    {
        "sign-in" => client.LoginAsync("bob@example.com", "pw"),
        "logout" => client.LogoutAsync(),
        _ => LogoutAndSignInAsync(client),
    };

    private static async Task LogoutAndSignInAsync(AxiamClient client)
    {
        await client.LogoutAsync();
        await client.LoginAsync("bob@example.com", "pw");
    }

    private static Task CallAsync(AxiamClient client, string call) => call switch
    {
        "organization read" => client.EmailConfig.GetOrgAsync(),
        "organization write" => client.EmailConfig.DeleteOrgAsync(),
        "tenant read" => client.EmailConfig.GetTenantAsync(),
        "tenant write" => client.EmailConfig.DeleteTenantAsync(),
        "tenant page" => client.Ssf.ListStreamsAsync(),
        _ => client.Ssf.ListStreamsAllAsync(),
    };

    private IEnumerable<WireRequest> Managed => _server.Requests.Where(r => IsManaged(r.Path));

    public static TheoryData<string, string, string> Changes()
    {
        var data = new TheoryData<string, string, string>();
        foreach (string call in new[]
                 {
                     "organization read", "organization write", "tenant read", "tenant write", "tenant page",
                     "tenant all pages",
                 })
        {
            foreach (string change in new[] { "sign-in", "logout", "logout and sign-in" })
            {
                data.Add(call, change, "before the send");
                data.Add(call, change, "at the attachment");
            }
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(Changes))]
    public async Task AnIdOfTheSessionIsNotSentAfterItChanged(string call, string change, string seam)
    {
        using AxiamClient client = await AliceAsync(seam);
        _beforeTheRequest = () => Elsewhere(() => ChangeAsync(client, change));

        await Assert.ThrowsAsync<AuthError>(() => CallAsync(client, call).WaitAsync(Wait));

        Assert.Null(_beforeTheRequest);
        Assert.Empty(Managed);

        if (change != "logout")
        {
            await CallAsync(client, "organization write").WaitAsync(Wait); // the next call is the new session's
            Assert.Contains(BobOrg.ToString(), Assert.Single(Managed).Path, StringComparison.Ordinal);
        }
    }

    [Theory]
    [InlineData("before the send")]
    [InlineData("at the attachment")]
    public async Task AnIdTheCallerNamedIsSentAfterASignIn(string seam)
    {
        using AxiamClient client = await AliceAsync(seam, configuredOrg: AliceOrg);

        _beforeTheRequest = () => Elsewhere(() => ChangeAsync(client, "sign-in"));
        await client.EmailConfig.DeleteOrgAsync().WaitAsync(Wait); // the configured one
        _beforeTheRequest = () => Elsewhere(() => ChangeAsync(client, "sign-in"));
        await client.EmailConfig.InOrg(AliceOrg).DeleteOrgAsync().WaitAsync(Wait);
        _beforeTheRequest = () => Elsewhere(() => ChangeAsync(client, "sign-in"));
        await client.EmailConfig.ForTenant(AliceTenant).DeleteTenantAsync().WaitAsync(Wait);

        Assert.Null(_beforeTheRequest);
        Assert.Equal(3, Managed.Count());
    }

    [Theory]
    [InlineData("before the send")]
    [InlineData("at the attachment")]
    public async Task ARefreshInBetweenIsNoChangeOfTheSession(string seam)
    {
        using AxiamClient client = await AliceAsync(seam);
        foreach (string call in new[] { "organization write", "tenant read", "tenant all pages" })
        {
            _beforeTheRequest = () => Elsewhere(() => client.RefreshAsync());
            await CallAsync(client, call).WaitAsync(Wait);
            Assert.Null(_beforeTheRequest);
        }

        Assert.Equal(3, Managed.Count());
        Assert.All(Managed, r => Assert.EndsWith(".alice-renewed", r.Headers["authorization"], StringComparison.Ordinal));
    }

    [Fact]
    public async Task ACallDoesNotHoldTheNextOneToItsSession()
    {
        using AxiamClient client = await AliceAsync("none");
        await client.EmailConfig.DeleteOrgAsync();
        await client.LoginAsync("bob@example.com", "pw");
        await client.EmailConfig.DeleteOrgAsync();

        Assert.Equal(
            [$"/api/v1/organizations/{AliceOrg}", $"/api/v1/organizations/{BobOrg}"],
            Managed.Select(r => r.Path[..r.Path.LastIndexOf('/')]));
    }

    [Fact]
    public async Task TheOwnEnrolmentNamesTheTenantOfItsOwnSession()
    {
        using var library = new FakeOpaqueNative();
        OpaqueLibrary.SetForTests(library);
        try
        {
            using AxiamClient client = await AliceAsync("at the attachment");
            _beforeTheRequest = () => Elsewhere(() => ChangeAsync(client, "sign-in"));

            await Assert.ThrowsAsync<AuthError>(
                () => client.OpaqueEnrollmentForSelfAsync("new password".ToCharArray()).WaitAsync(Wait));

            Assert.Null(_beforeTheRequest);
            Assert.Empty(_server.For(EnrollPath));

            // The plain one takes nothing from the session, and the next own one is the new session's.
            _beforeTheRequest = () => Elsewhere(() => ChangeAsync(client, "sign-in"));
            await client.OpaqueEnrollmentAsync("new password".ToCharArray()).WaitAsync(Wait);
            await client.OpaqueEnrollmentForSelfAsync("new password".ToCharArray()).WaitAsync(Wait);
            Assert.Contains(BobTenant.ToString(), _server.For(EnrollPath)[^1].Body, StringComparison.Ordinal);
        }
        finally
        {
            OpaqueLibrary.ResetForTests();
        }
    }
}
