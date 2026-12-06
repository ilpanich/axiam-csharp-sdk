using System.Text.Json.Nodes;
using Axiam.Sdk.Management;
using Axiam.Sdk.Management.Models;
using Xunit;

namespace Axiam.Sdk.Tests.Management;

/// <summary>
/// CONTRACT.md contract 1.71 (&#167;34.15): <c>KeyAlgorithm</c> gains <c>EcdsaP384</c> and <c>EcdsaP521</c>,
/// is decoded as an <b>open</b> enum on every certificate response and list (clause (b), &#167;27.13 rule 2),
/// is accepted by the request builders (clause (c)), and an unknown decoded value is never re-sent as a
/// spelling the server did not use (&#167;34.4 R-22). Clause (f)'s decoding tests.
/// </summary>
[Trait("Category", "Fast")]
public sealed class Contract171KeyAlgorithmTests : ManagementTestBase
{
    private static JsonObject CertBody(string keyAlgorithm, bool generated = false)
    {
        var body = new JsonObject
        {
            ["cert_type"] = "Device", ["created_at"] = "2026-12-06T00:00:00Z", ["fingerprint"] = "example",
            ["id"] = Guid.NewGuid().ToString(), ["issuer_ca_id"] = ExampleId.ToString(), ["key_algorithm"] = keyAlgorithm,
            ["metadata"] = new JsonObject(), ["not_after"] = "2027-12-06T00:00:00Z", ["not_before"] = "2026-12-06T00:00:00Z",
            ["public_cert_pem"] = "example", ["status"] = "Active", ["subject"] = "example",
            ["tenant_id"] = TenantId.ToString(),
        };
        if (generated)
        {
            body["private_key_pem"] = "example";
        }

        return body;
    }

    private static JsonObject CaBody(string keyAlgorithm) => new()
    {
        ["created_at"] = "2026-12-06T00:00:00Z", ["fingerprint"] = "example", ["id"] = Guid.NewGuid().ToString(),
        ["key_algorithm"] = keyAlgorithm, ["not_after"] = "2036-12-06T00:00:00Z", ["not_before"] = "2026-12-06T00:00:00Z",
        ["organization_id"] = OrgId.ToString(), ["public_cert_pem"] = "example", ["status"] = "Active",
        ["subject"] = "example",
    };

    private static string Page(params JsonObject[] items) =>
        $$"""{"items":[{{string.Join(",", items.Select(i => i.ToJsonString()))}}],"total":{{items.Length}},"offset":0,"limit":200}""";

    /// <summary>Clause (a): the generated type carries both new members with the server's spelling.</summary>
    [Theory]
    [InlineData(KeyAlgorithm.EcdsaP384, "EcdsaP384")]
    [InlineData(KeyAlgorithm.EcdsaP521, "EcdsaP521")]
    [InlineData(KeyAlgorithm.Rsa4096, "Rsa4096")]
    [InlineData(KeyAlgorithm.Ed25519, "Ed25519")]
    public void EveryKeyAlgorithmHasTheServersWireSpelling(KeyAlgorithm value, string wire)
    {
        string json = ManagementSupport.EncodeBody("certificates.generate", new CreateCertificateRequest
        {
            CertType = CertificateType.Device, IssuerCaId = ExampleId, KeyAlgorithm = value,
            Subject = "example", ValidityDays = 365,
        });
        Assert.Equal(wire, System.Text.Json.JsonDocument.Parse(json).RootElement.GetProperty("key_algorithm").GetString());
    }

    /// <summary>Clause (f): a single <c>Certificate</c> with each new value, and an unknown one, decodes.</summary>
    [Theory]
    [InlineData("EcdsaP384", KeyAlgorithm.EcdsaP384)]
    [InlineData("EcdsaP521", KeyAlgorithm.EcdsaP521)]
    [InlineData("MlDsa65", KeyAlgorithm.Unknown)]
    public async Task ACertificateDecodesEachKeyAlgorithmAndAnUnknownOneDoesNotFailTheResponse(string wire, KeyAlgorithm expected)
    {
        JsonObject body = CertBody(wire);
        Guid id = Guid.Parse(body["id"]!.GetValue<string>());
        Mount("GET", $"/api/v1/certificates/{id}", 200, body.ToJsonString());

        Certificate cert = await Client.Certificates.GetAsync(id);

        Assert.Equal(expected, cert.KeyAlgorithm);
        Assert.Equal(id, cert.Id);
        Assert.Equal(CertificateType.Device, cert.CertType);
    }

    /// <summary>Clause (f): a list mixing both new values and an unknown one decodes whole — no record is lost.</summary>
    [Fact]
    public async Task ACertificateListWithBothNewValuesAndAnUnknownOneDecodesEveryRecord()
    {
        Mount("GET", "/api/v1/certificates", 200,
            Page(CertBody("EcdsaP384"), CertBody("EcdsaP521"), CertBody("SomethingNewer"), CertBody("Ed25519")));

        Page<Certificate> page = await Client.Certificates.ListAsync();

        Assert.Equal(
            new[] { KeyAlgorithm.EcdsaP384, KeyAlgorithm.EcdsaP521, KeyAlgorithm.Unknown, KeyAlgorithm.Ed25519 },
            page.Items.Select(c => c.KeyAlgorithm).ToArray());
        Assert.Equal(4, page.Total);
    }

    /// <summary>Clause (b): the same on <c>CaCertificate</c> lists.</summary>
    [Fact]
    public async Task ACaCertificateListWithBothNewValuesAndAnUnknownOneDecodesEveryRecord()
    {
        Mount("GET", $"/api/v1/organizations/{OrgId}/ca-certificates", 200,
            Page(CaBody("EcdsaP384"), CaBody("EcdsaP521"), CaBody("SomethingNewer")));

        Page<CaCertificate> page = await Client.CaCertificates.ListAsync();

        Assert.Equal(
            new[] { KeyAlgorithm.EcdsaP384, KeyAlgorithm.EcdsaP521, KeyAlgorithm.Unknown },
            page.Items.Select(c => c.KeyAlgorithm).ToArray());
    }

    /// <summary>
    /// Clause (c): the request builder accepts both new values and sends them as given (no client-side refusal),
    /// and the <c>GeneratedCertificate</c> response decodes the value back.
    /// </summary>
    [Theory]
    [InlineData(KeyAlgorithm.EcdsaP384, "EcdsaP384")]
    [InlineData(KeyAlgorithm.EcdsaP521, "EcdsaP521")]
    public async Task GenerateSendsTheNewValuesAndDecodesThemBack(KeyAlgorithm value, string wire)
    {
        Route generate = Mount("POST", "/api/v1/certificates", 201, CertBody(wire, generated: true).ToJsonString());

        GeneratedCertificate generated = await Client.Certificates.GenerateAsync(new CreateCertificateRequest
        {
            CertType = CertificateType.Server, IssuerCaId = ExampleId, KeyAlgorithm = value,
            Subject = "CN=api.example", ValidityDays = 365,
        });

        Assert.Equal(wire, generate.Last.Json().GetProperty("key_algorithm").GetString());
        Assert.Equal(value, generated.KeyAlgorithm);
    }

    /// <summary>
    /// &#167;34.4 R-22: an unknown value decoded from a response is never re-sent as a spelling the server used —
    /// <c>Unknown</c> encodes as the empty string, which the server refuses rather than storing.
    /// </summary>
    [Fact]
    public void AnUnknownDecodedValueIsNeverReSentAsAServerSpelling()
    {
        string json = ManagementSupport.EncodeBody("certificates.generate", new CreateCertificateRequest
        {
            CertType = CertificateType.Device, IssuerCaId = ExampleId, KeyAlgorithm = KeyAlgorithm.Unknown,
            Subject = "example", ValidityDays = 365,
        });
        string? sent = System.Text.Json.JsonDocument.Parse(json).RootElement.GetProperty("key_algorithm").GetString();
        Assert.Equal(string.Empty, sent);
        Assert.DoesNotContain("SomethingNewer", json, StringComparison.Ordinal);
    }
}
