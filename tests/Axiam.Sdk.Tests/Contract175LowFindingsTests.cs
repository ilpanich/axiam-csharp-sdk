using System.Net;
using Axiam.Sdk.Amqp;
using Axiam.Sdk.Auth;
using Axiam.Sdk.Auth.Oidc;
using Axiam.Sdk.Core;
using Axiam.Sdk.Management;
using Axiam.Sdk.Options;
using Axiam.Sdk.Tests.Fixtures;
using Xunit;

namespace Axiam.Sdk.Tests;

[Trait("Category", "Fast")]
public class Contract175LowFindingsTests
{
    private const string Tenant = "11111111-1111-1111-1111-111111111111";
    private const string Marker = "marker-that-must-not-print";

    [Fact]
    public void ToString_PrintsNoSecret()
    {
        Assert.DoesNotContain(Marker, new AxiamClientOptions
        {
            BaseUrl = new Uri("https://axiam.example.test"),
            TenantId = Tenant,
            OidcClientSecret = Marker,
        }.ToString());
        Assert.DoesNotContain(Marker, new DpopVerifier.DpopRequest("POST", "https://api.example.test/x", Marker).ToString());
        Assert.DoesNotContain(Marker, CibaUserHint.IdTokenHint(Marker).ToString());
        Assert.DoesNotContain(Marker, CibaUserHint.LoginHint(Marker).ToString());
    }
}
