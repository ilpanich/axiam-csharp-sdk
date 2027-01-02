using System.Text.Json;
using Axiam.Sdk.Core;

namespace Axiam.Sdk.Account;

/// <summary>
/// Proof of a second factor the account already has (CONTRACT.md &#167;5.2 rule 4, contract 1.77),
/// sent as <c>factor_proof</c> beside the first proof: see <see cref="LinkProof.WithSecondFactor"/>.
/// It is a code of the authenticator app or a signed passkey challenge, never both, and shows
/// neither. Every proof works once.
/// </summary>
public sealed class SecondFactorProof
{
    private SecondFactorProof(Func<object> wire) => Wire = wire;

    internal Func<object> Wire { get; }

    /// <summary>A code of the authenticator app the account already has.</summary>
    /// <param name="totpCode">The code.</param>
    /// <returns>The proof.</returns>
    public static SecondFactorProof Totp(Sensitive<string> totpCode) =>
        new(() => new Dictionary<string, object> { ["totp_code"] = totpCode.Reveal() });

    /// <summary>
    /// The answer of <c>WebauthnStepUpStartAsync</c>, signed by the passkey or security key.
    /// </summary>
    /// <param name="stateToken">The <c>state_token</c> of that challenge.</param>
    /// <param name="response">The authenticator's response JSON, as the platform gave it.</param>
    /// <returns>The proof.</returns>
    /// <exception cref="ArgumentException"><paramref name="response"/> is not a JSON object.</exception>
    public static SecondFactorProof Webauthn(Sensitive<string> stateToken, string response)
    {
        ArgumentNullException.ThrowIfNull(response);
        JsonElement parsed;
        try
        {
            using JsonDocument document = JsonDocument.Parse(response);
            parsed = document.RootElement.Clone();
        }
        catch (JsonException ex)
        {
            throw new ArgumentException("the authenticator response is not valid JSON", nameof(response), ex);
        }

        if (parsed.ValueKind != JsonValueKind.Object)
        {
            throw new ArgumentException("the authenticator response must be a JSON object", nameof(response));
        }

        return new(() => new Dictionary<string, object> { ["state_token"] = stateToken.Reveal(), ["response"] = parsed });
    }

    /// <inheritdoc />
    public override string ToString() => "SecondFactorProof[SENSITIVE]";
}
