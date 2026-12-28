namespace Axiam.Sdk.Core;

/// <summary>
/// A call was made on a client after <see cref="AxiamClient.Dispose"/> (CONTRACT.md &#167;18.1 rule 4). It is an
/// <see cref="ObjectDisposedException"/>, so handlers written for that type keep working.
/// </summary>
public sealed class ClientClosedError : ObjectDisposedException
{
    /// <summary>Creates the error.</summary>
    public ClientClosedError()
        : base(nameof(AxiamClient), "the AXIAM client is closed (disposed); no request was sent")
    {
    }
}
