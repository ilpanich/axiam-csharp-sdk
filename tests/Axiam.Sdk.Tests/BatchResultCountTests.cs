using System.Net;
using System.Net.Http;
using System.Text;
using Axiam.Sdk.Core;
using Axiam.Sdk.Options;
using Axiam.Sdk.Rest;
using Axiam.Sdk.Tests.Fixtures;
using Xunit;

namespace Axiam.Sdk.Tests;

/// <summary>A batch answer that does not hold one result per check is no answer.</summary>
public sealed class BatchResultCountTests
{
    [Theory]
    [InlineData("""{"results":[]}""")]
    [InlineData("""{"results":[{"allowed":true}]}""")]
    [InlineData("""{"results":[{"allowed":true},{"allowed":true},{"allowed":true}]}""")]
    [InlineData("null")]
    public async Task AShortOrLongAnswerFails(string body)
    {
        var handler = new Handler(body);
        var url = new Uri("https://axiam.test");
        using AxiamClient client = AxiamClient.CreateForTesting(
            url, "acme", new AxiamClientOptions { BaseUrl = url, TenantId = "acme" }, handler).SignedIn();
        AuthzRestClient.AccessCheck[] checks = [new("read", Guid.NewGuid()), new("write", Guid.NewGuid())];

        await Assert.ThrowsAsync<NetworkError>(() => client.Authz.BatchCheckAsync(checks));
    }

    private sealed class Handler(string body) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(body, Encoding.UTF8, "application/json"),
            });
    }
}
