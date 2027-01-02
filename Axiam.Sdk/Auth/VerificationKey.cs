using System.Security.Cryptography;
using System.Text.Json;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace Axiam.Sdk.Auth;

/// <summary>
/// A JWKS entry this SDK can verify with, and the one algorithm its key type binds it to
/// (CONTRACT.md &#167;12.4 rule 1): <c>EdDSA</c> for an Ed25519 key, <c>ES384</c> for a P-384 key.
/// </summary>
internal sealed class VerificationKey
{
    private readonly byte[]? _ed25519;
    private readonly ECParameters _p384;

    private VerificationKey(string algorithm, byte[]? ed25519, ECParameters p384)
    {
        Algorithm = algorithm;
        _ed25519 = ed25519;
        _p384 = p384;
    }

    /// <summary>The key's algorithm, which a token's header has to name.</summary>
    internal string Algorithm { get; }

    /// <summary>The list of &#167;12.4 rule 1, fixed at compile time.</summary>
    internal static bool IsAccepted(string? algorithm) => algorithm is "EdDSA" or "ES384";

    /// <summary>
    /// The key in <paramref name="jwk"/>, or <c>null</c> when it is not one this SDK uses: another
    /// key type, an <c>alg</c> member that is present and is not that type's own (<c>""</c>,
    /// <c>null</c> and a non-string included), or key material that is unusable.
    /// </summary>
    internal static VerificationKey? TryRead(JsonElement jwk)
    {
        string? algorithm = (Member(jwk, "kty"), Member(jwk, "crv")) switch
        {
            ("OKP", "Ed25519") => "EdDSA",
            ("EC", "P-384") => "ES384",
            _ => null,
        };
        if (algorithm is null || (jwk.TryGetProperty("alg", out _) && Member(jwk, "alg") != algorithm))
        {
            return null;
        }

        try
        {
            if (algorithm == "EdDSA")
            {
                byte[] x = Decode(Member(jwk, "x"));
                return x.Length == Ed25519PublicKeyParameters.KeySize ? new VerificationKey(algorithm, x, default) : null;
            }

            var parameters = new ECParameters
            {
                Curve = ECCurve.NamedCurves.nistP384,
                Q = new ECPoint { X = Decode(Member(jwk, "x")), Y = Decode(Member(jwk, "y")) },
            };

            // Importing checks the lengths and that the point is on the curve.
            using ECDsa imported = ECDsa.Create(parameters);
            return new VerificationKey(algorithm, null, parameters);
        }
        catch (Exception e) when (e is FormatException or CryptographicException or ArgumentException)
        {
            return null;
        }
    }

    /// <summary>Verifies <paramref name="signature"/> with this key's own algorithm.</summary>
    internal bool Verify(byte[] signingInput, byte[] signature)
    {
        if (_ed25519 is not null)
        {
            var verifier = new Ed25519Signer();
            verifier.Init(forSigning: false, new Ed25519PublicKeyParameters(_ed25519));
            verifier.BlockUpdate(signingInput, 0, signingInput.Length);
            return verifier.VerifySignature(signature);
        }

        // RFC 7518 §3.4: r || s, 48 bytes each. The DER form is refused by its length.
        if (signature.Length != 96)
        {
            return false;
        }

        using ECDsa ecdsa = ECDsa.Create(_p384);
        return ecdsa.VerifyData(
            signingInput, signature, HashAlgorithmName.SHA384, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
    }

    private static string? Member(JsonElement jwk, string name) =>
        jwk.TryGetProperty(name, out JsonElement value) && value.ValueKind == JsonValueKind.String
            ? value.GetString()
            : null;

    private static byte[] Decode(string? text)
    {
        if (string.IsNullOrEmpty(text))
        {
            throw new FormatException("missing key member");
        }

        string padded = text.Replace('-', '+').Replace('_', '/');
        padded += (padded.Length % 4) switch { 2 => "==", 3 => "=", _ => string.Empty };
        return Convert.FromBase64String(padded);
    }
}
