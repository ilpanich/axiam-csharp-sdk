using Axiam.Sdk;
using Axiam.Sdk.Options;

namespace Examples.Shared;

/// <summary>
/// The application's own identity towards AXIAM, for the authorization checks it asks about its callers:
/// a service account that signs in with its client certificate (CONTRACT.md §6.1) and holds a role granting
/// <c>authz:check_as</c>. A client that never signs in gets <c>401</c> for every check, and the token an OAuth2
/// client-credentials grant returns is not adopted by this SDK.
/// </summary>
/// <remarks>
/// The token is renewed before it expires. If renewing fails the old token runs out, every check is refused
/// and the guarded routes answer <c>503</c>: fail closed.
/// </remarks>
public sealed class ServiceAccountSession : BackgroundService
{
    private readonly AxiamClient _identity;
    private AxiamClient _current;
    private TimeSpan _renewIn;

    private ServiceAccountSession(AxiamClient identity, AxiamClient current, TimeSpan renewIn)
    {
        _identity = identity;
        _current = current;
        _renewIn = renewIn;
    }

    /// <summary>The signed-in client. Read it per request; renewing replaces it.</summary>
    public AxiamClient Current => Volatile.Read(ref _current);

    /// <summary>Signs in with the certificate in <c>AXIAM_SA_CERT</c> / <c>AXIAM_SA_KEY</c> (PEM file paths). Throws
    /// when it cannot, so the application never starts listening without a session.</summary>
    public static async Task<ServiceAccountSession> SignInAsync(Uri baseUrl, string tenantId)
    {
        var identity = new AxiamClient(baseUrl, tenantId, new AxiamClientOptions
        {
            BaseUrl = baseUrl,
            TenantId = tenantId,
            ClientCertificatePem = await File.ReadAllBytesAsync(Required("AXIAM_SA_CERT")).ConfigureAwait(false),
            ClientKeyPem = await File.ReadAllBytesAsync(Required("AXIAM_SA_KEY")).ConfigureAwait(false),
        });
        (AxiamClient client, var token) = await identity.AuthenticateDeviceAsync().ConfigureAwait(false);
        return new ServiceAccountSession(identity, client, RenewIn(token.ExpiresIn));
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        AxiamClient? previous = null;
        while (!stoppingToken.IsCancellationRequested)
        {
            await Task.Delay(_renewIn, stoppingToken).ConfigureAwait(false);
            try
            {
                (AxiamClient client, var token) = await _identity.AuthenticateDeviceAsync(stoppingToken).ConfigureAwait(false);
                previous?.Dispose(); // the one before last: no request still holds it
                previous = Interlocked.Exchange(ref _current, client);
                _renewIn = RenewIn(token.ExpiresIn);
            }
            catch (Exception ex) when (ex is Axiam.Sdk.Core.AuthError or Axiam.Sdk.Core.AuthzError or Axiam.Sdk.Core.NetworkError)
            {
                Console.Error.WriteLine($"service-account sign-in failed, retrying: {ex.GetType().Name}");
                _renewIn = TimeSpan.FromSeconds(10);
            }
        }
    }

    private static TimeSpan RenewIn(int expiresInSeconds) => TimeSpan.FromSeconds(Math.Max(10, expiresInSeconds - 60));

    private static string Required(string name) =>
        Environment.GetEnvironmentVariable(name) is { Length: > 0 } value
            ? value
            : throw new InvalidOperationException($"{name} must be set");
}
