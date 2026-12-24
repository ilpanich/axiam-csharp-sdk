using System.Net;
using Axiam.Sdk.Core;
using Axiam.Sdk.Tests.Fixtures;
using Xunit;

namespace Axiam.Sdk.Tests;

/// <summary>
/// CONTRACT.md &#167;18.1 rule 4: a call on a closed client raises the SDK's own error, with a message naming the
/// cause. It stays an <see cref="ObjectDisposedException"/>, so handlers written for that keep working.
/// </summary>
[Trait("Category", "Fast")]
public sealed class Contract175UseAfterCloseTests
{
    private static readonly Uri BaseUrl = new("https://axiam.use-after-close.test");
    private const string Tenant = "11111111-1111-1111-1111-111111111111";

    private static readonly Dictionary<string, Func<AxiamClient, Task>> Calls = new()
    {
        ["login"] = c => c.LoginAsync("u@example.com", "pw"),
        ["refresh"] = c => c.RefreshAsync(),
        ["logout"] = c => c.LogoutAsync(),
        ["check"] = c => c.Authz.CheckAccessAsync("read", Guid.NewGuid()),
        ["batch"] = c => c.Authz.BatchCheckAsync([new Axiam.Sdk.Rest.AuthzRestClient.AccessCheck("read", Guid.NewGuid())]),
        ["management"] = c => c.Management.Users.ListAsync(),
        ["discovery"] = c => c.OidcDiscoverAsync(),
        ["sso"] = c => c.SsoProvidersAsync(),
        ["links"] = c => c.ListMyProviderLinksAsync(),
        ["uma"] = c => c.UmaListResourcesAsync(Sensitive.Of("pat")),
        ["enrollment"] = c => c.OpaqueEnrollmentForSelfAsync("password-123".ToCharArray()),
    };

    public static TheoryData<string> Operations => new(Calls.Keys);

    private static async Task AssertClosedAsync(Func<Task> call, FakeHandler handler)
    {
        ClientClosedError error = await Assert.ThrowsAsync<ClientClosedError>(call);
        Assert.IsAssignableFrom<ObjectDisposedException>(error);
        Assert.Contains("closed", error.Message, StringComparison.Ordinal);
        Assert.Equal(0, handler.Calls);
    }

    private sealed class FakeHandler : HttpMessageHandler
    {
        public int Calls { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Calls++;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK));
        }
    }

    [Theory]
    [MemberData(nameof(Operations))]
    public async Task ACallOnAClosedClientRaisesTheSdksOwnError(string operation)
    {
        var handler = new FakeHandler();
        AxiamClient client = AxiamClient.CreateForTesting(BaseUrl, Tenant, null, handler);
        client.Dispose();

        await AssertClosedAsync(() => Calls[operation](client), handler);
    }

    [Theory]
    [MemberData(nameof(Operations))]
    public async Task ACallOnAViewOfAClosedClientRaisesItToo(string operation)
    {
        var handler = new FakeHandler();
        AxiamClient client = AxiamClient.CreateForTesting(BaseUrl, Tenant, null, handler);
        AxiamClient view = client.ActingTenant(Guid.NewGuid());
        client.Dispose();

        await AssertClosedAsync(() => Calls[operation](view), handler);
    }
}
