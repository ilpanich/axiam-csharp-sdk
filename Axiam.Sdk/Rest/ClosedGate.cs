using Axiam.Sdk.Core;

namespace Axiam.Sdk.Rest;

/// <summary>
/// The outermost handler of one client handle: after that handle, or the client it came from, is closed, a call
/// fails with the SDK's own <see cref="ClientClosedError"/> (CONTRACT.md &#167;18.1 rule 4). The handle's
/// <see cref="HttpClient"/> is left undisposed so that the call gets this far.
/// </summary>
internal sealed class ClosedGate : DelegatingHandler
{
    private readonly Func<bool> _isClosed;

    internal ClosedGate(HttpMessageHandler inner, Func<bool> isClosed)
        : base(inner) => _isClosed = isClosed;

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
        _isClosed() ? throw new ClientClosedError() : base.SendAsync(request, cancellationToken);
}
