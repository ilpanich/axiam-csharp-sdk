using System.Net;
using System.Net.Http;
using System.Text;
using Axiam.Sdk.Core;
using Axiam.Sdk.Options;
using Axiam.Sdk.Tests.Fixtures;
using Xunit;

namespace Axiam.Sdk.Tests;

/// <summary>CONTRACT.md &#167;20.2 rule 1: the PAT is the only credential of a Protection API call.</summary>
public sealed class UmaPatOnlyCredentialTests
{
    [Fact]
    public async Task ASignedInClientSendsThePatAlone_AndA401IsNotRefreshed()
    {
        var url = new Uri("https://axiam.test");
        var handler = new Handler();
        using AxiamClient client = AxiamClient.CreateForTesting(
            url, "acme", new AxiamClientOptions { BaseUrl = url, TenantId = "acme" }, handler).SignedIn();

        await Assert.ThrowsAnyAsync<Exception>(() => client.UmaListResourcesAsync(Sensitive.Of("the-pat")));

        HttpRequestMessage request = Assert.Single(handler.Requests);
        Assert.Equal("Bearer the-pat", request.Headers.Authorization?.ToString());
        Assert.False(request.Headers.Contains("Cookie"));
        Assert.False(request.Headers.Contains("X-CSRF-Token"));
        Assert.True(request.Headers.Contains("X-Tenant-Id"));
    }

    private sealed class Handler : HttpMessageHandler
    {
        public List<HttpRequestMessage> Requests { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests.Add(request);
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Unauthorized)
            {
                Content = new StringContent("""{"error":"invalid_token"}""", Encoding.UTF8, "application/json"),
            });
        }
    }
}
