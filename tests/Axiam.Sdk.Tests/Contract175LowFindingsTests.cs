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

    [Fact]
    public void AToleranceThatCouldOverflowADate_IsRefused()
    {
        TimeSpan millennia = TimeSpan.FromDays(3_000_000);

        Assert.Throws<ArgumentOutOfRangeException>(() => new ReplayGuard(millennia));
        Assert.Throws<ArgumentOutOfRangeException>(
            () => DpopVerifier.VerifyProof("a.b.c", new DpopVerifier.DpopRequest("GET", "https://a.test/", "t", Leeway: millennia), new DpopVerifier.InMemoryJtiStore()));
    }

    [Fact]
    public async Task ADisposedRefreshGuard_AnswersWithTheSdkError_AlsoToACallerAlreadyQueued()
    {
        var release = new TaskCompletionSource<TokenPair>(TaskCreationOptions.RunContinuationsAsynchronously);
        var guard = new RefreshGuard(_ => release.Task);
        Task<TokenPair> first = guard.RefreshIfNeededAsync();

        guard.Dispose();
        release.SetException(new AuthError("aborted"));

        await Assert.ThrowsAsync<AuthError>(() => first);
        await Assert.ThrowsAsync<AuthError>(() => guard.RefreshIfNeededAsync());
    }

    [Fact]
    public async Task ALoginThatChangesNothing_LeavesAWaitingRefreshAlone()
    {
        using var handler = new RoutingHandler();
        using AxiamClient client = AxiamClient.CreateForTesting(
            new Uri("https://axiam.example.test"),
            Tenant,
            new AxiamClientOptions { BaseUrl = new Uri("https://axiam.example.test"), TenantId = Tenant },
            handler);
        int generation = client.RefreshGuard.Generation;
        var cancelled = new CancellationToken(canceled: true);

        await Assert.ThrowsAsync<ArgumentException>(() => client.LoginAsync(" ", "pw"));
        await Assert.ThrowsAsync<ArgumentException>(() => client.VerifyMfaAsync(default, " "));
        await Assert.ThrowsAsync<ArgumentException>(() => client.LoginOpaqueAsync(" ", "pw".ToCharArray()));
        await Assert.ThrowsAsync<ArgumentException>(() => client.MfaSetupConfirmAsync(default, " "));
        await Assert.ThrowsAsync<ArgumentException>(
            () => client.WebauthnSetupRegisterFinishAsync(default, default, " ", "{}"));
        await Assert.ThrowsAsync<AuthError>(() => client.WebauthnAuthenticateFinishAsync(default, "not json"));
        await Assert.ThrowsAsync<ArgumentNullException>(() => client.SsoCompleteAsync(null!));
        await Assert.ThrowsAsync<ArgumentNullException>(() => client.SsoCompleteOauth2Async(null!));
        await Assert.ThrowsAsync<ArgumentNullException>(() => client.SsoCompleteHandoffAsync(null!));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => client.LoginAsync("a@example.test", "pw", cancelled));

        Assert.Equal(generation, client.RefreshGuard.Generation);
        Assert.Empty(handler.Requests);
    }

    [Fact]
    public void ADuplicateNaturalName_IsReportedWithTheNameAndBothKeys()
    {
        var manifest = new ManagementManifest
        {
            Roles = [new("first", "Editors", ""), new("second", "Editors", "")],
        };

        Exception error = Assert.ThrowsAny<Exception>(() => ManifestValidation.Validate(manifest));

        Assert.Contains("'first'", error.Message);
        Assert.Contains("'second'", error.Message);
        Assert.Contains("'Editors'", error.Message);
    }
}
