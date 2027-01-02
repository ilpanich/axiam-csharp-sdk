using System.Text.Json;
using Axiam.Sdk.Auth;
using Axiam.Sdk.Core;
using Xunit;

namespace Axiam.Sdk.Tests.Conformance;

/// <summary>The <c>dpop_algorithms</c> group, through <see cref="DpopVerifier.VerifyProof"/>.</summary>
public sealed class DpopAlgorithmVectorTests
{
    public static TheoryData<string> CaseNames => Vectors.Names("dpop_algorithms");

    [Theory]
    [MemberData(nameof(CaseNames))]
    public void Vector(string name)
    {
        JsonElement group = Vectors.Group("dpop_algorithms");
        JsonElement c = Vectors.Case("dpop_algorithms", name);
        var request = new DpopVerifier.DpopRequest(
            group.GetProperty("method").GetString()!,
            group.GetProperty("url").GetString()!,
            group.GetProperty("access_token").GetString()!,
            c.GetProperty("jkt").GetString(),
            Now: DateTimeOffset.FromUnixTimeSeconds(group.GetProperty("now").GetInt64()));
        string Verify() => DpopVerifier.VerifyProof(
            c.GetProperty("proof").GetString()!, request, new DpopVerifier.InMemoryJtiStore());

        if (Vectors.Accepts(c))
        {
            Assert.Equal(request.ExpectedJkt, Verify());
        }
        else
        {
            Assert.Throws<AuthError>(() => Verify());
        }
    }

    /// <summary>&#167;21.7.2 check 8 (contract 1.77): the record outlives the proof's last valid instant.</summary>
    [Fact]
    public void TheReplayRecordOutlivesTheFreshnessWindow()
    {
        JsonElement group = Vectors.Group("dpop_algorithms");
        JsonElement c = Vectors.Case("dpop_algorithms", "proof_eddsa");
        string proof = c.GetProperty("proof").GetString()!;
        string[] parts = proof.Split('.');
        using JsonDocument claims = JsonDocument.Parse(Decode(parts[1]));
        DateTimeOffset iat = DateTimeOffset.FromUnixTimeSeconds(claims.RootElement.GetProperty("iat").GetInt64());
        var store = new RecordingStore();

        DpopVerifier.VerifyProof(
            proof,
            new DpopVerifier.DpopRequest(
                group.GetProperty("method").GetString()!,
                group.GetProperty("url").GetString()!,
                group.GetProperty("access_token").GetString()!,
                Now: iat),
            store);

        Assert.Equal(iat + DpopVerifier.IatLeeway + TimeSpan.FromSeconds(5), store.ExpiresAt);
    }

    private static byte[] Decode(string text) => Convert.FromBase64String(
        text.Replace('-', '+').Replace('_', '/') + new string('=', (4 - (text.Length % 4)) % 4));

    private sealed class RecordingStore : DpopVerifier.IJtiStore
    {
        public DateTimeOffset ExpiresAt { get; private set; }

        public bool Claim(string jti, DateTimeOffset expiresAt)
        {
            ExpiresAt = expiresAt;
            return true;
        }
    }
}
