using Axiam.Sdk.Opaque;
using Xunit;

namespace Axiam.Sdk.Tests;

public sealed class OpaqueEnrollmentConversionTests
{
    [Fact]
    public void AnEnrolmentConvertsForTheManagementRequests()
    {
        Axiam.Sdk.Management.Models.OpaqueEnrollment model = new OpaqueEnrollment("session", "0a1b").ToManagementModel();

        Assert.Equal("session", model.OpaqueSession);
        Assert.Equal("0a1b", model.RegistrationRecord);
    }
}
