namespace Axiam.Sdk.Core;

/// <summary>
/// A change on the caller's own account needs a proof of a second factor (CONTRACT.md &#167;2,
/// contract 1.77): <c>403</c> with <c>error</c> <c>step_up_required</c> and <c>reason_code</c>
/// <c>second_factor</c>. The sign-in is kept. Ask the person, then repeat the operation with an
/// <see cref="Account.SecondFactorProof"/> <b>and</b> the first proof: neither was checked or spent.
/// </summary>
public sealed class SecondFactorRequired : AuthzError
{
    /// <summary>Creates the error.</summary>
    /// <param name="message">Describes the refusal.</param>
    public SecondFactorRequired(string message) : base(message)
    {
    }
}
