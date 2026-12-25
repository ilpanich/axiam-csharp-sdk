using System.Text.Json;
using Axiam.Sdk.Core;
using Axiam.Sdk.Webhooks;
using Xunit;

namespace Axiam.Sdk.Tests;

/// <summary>&#167;13.3 rules 9 to 11 (contract 1.75): every case of <c>webhook-signature-vectors.json</c>.</summary>
[Trait("Category", "Fast")]
public class WebhookV2Tests
{
    private sealed class Clock(long now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => DateTimeOffset.FromUnixTimeSeconds(now);
    }

    private sealed record Vector(
        string Name, string Secret, long Now, bool RequireV2, string Header, string? Delivery, string? Event,
        byte[] Body, bool Accept, string? SignedBy)
    {
        public WebhookEvent Verify(string? header = null, string? delivery = null, string? eventType = null) =>
            AxiamWebhooks.Verify(
                Sensitive<string>.Wrap(Secret), header ?? Header, Body,
                new WebhookVerifyOptions
                {
                    DeliveryId = delivery ?? Delivery,
                    EventType = eventType ?? Event,
                    RequireV2 = RequireV2,
                },
                new Clock(Now));
    }

    private static readonly IReadOnlyList<Vector> Vectors = Load();

    private static List<Vector> Load()
    {
        using var doc = JsonDocument.Parse(File.ReadAllText(
            Path.Combine(AppContext.BaseDirectory, "Fixtures", "webhook-signature-vectors.json")));
        return doc.RootElement.GetProperty("cases").EnumerateArray().Select(c => new Vector(
            c.GetProperty("name").GetString()!,
            c.GetProperty("secret").GetString()!,
            c.GetProperty("now").GetInt64(),
            c.GetProperty("require_v2").GetBoolean(),
            c.GetProperty("signature_header").GetString()!,
            c.GetProperty("delivery_header").GetString(),
            c.GetProperty("event_header").GetString(),
            Convert.FromHexString(c.GetProperty("body_hex").GetString()!),
            c.GetProperty("expect").GetString() == "accept",
            c.GetProperty("signed_by").GetString())).ToList();
    }

    private static Vector Named(string name) => Vectors.Single(v => v.Name == name);

    public static TheoryData<string> Names => new(Vectors.Select(v => v.Name));

    [Fact]
    public void AllSeventeenCasesAreThere() => Assert.Equal(17, Vectors.Count);

    [Theory]
    [MemberData(nameof(Names))]
    public void Vector_IsDecidedAsStated_AndReturnsOnlySignedValues(string name)
    {
        Vector v = Named(name);
        if (!v.Accept)
        {
            Assert.Throws<WebhookVerificationException>(() => v.Verify());
            return;
        }

        WebhookEvent evt = v.Verify();

        Assert.Equal(v.SignedBy, evt.SignatureVersion == WebhookSignatureVersion.V2 ? "v2" : "v1");
        Assert.Equal(v.Body, evt.Body);
        if (evt.SignatureVersion == WebhookSignatureVersion.V2)
        {
            Assert.Equal(v.Delivery, evt.DeliveryId);
            Assert.Equal(v.Event, evt.EventType);
        }
        else
        {
            Assert.Null(evt.DeliveryId);
            using var body = JsonDocument.Parse(v.Body);
            Assert.Equal(body.RootElement.GetProperty("event").GetString(), evt.EventType);
        }
    }

    [Fact]
    public void AValueOutsideVisibleAsciiOrTooLongIsRefused()
    {
        Vector mixed = Named("mixed");
        foreach (string bad in new[] { "", " ", "a b", "a\nb", "é", new string('a', 129) })
        {
            Assert.Throws<WebhookVerificationException>(() => mixed.Verify(delivery: bad));
        }

        foreach (string bad in new[] { "", "a\tb", new string('a', 256) })
        {
            Assert.Throws<WebhookVerificationException>(() => mixed.Verify(eventType: bad));
        }
    }

    [Theory]
    [InlineData("v2=")]
    [InlineData("v2=zz")]
    [InlineData("v2=00")]
    public void AnUnusableV2IsNotFallenBackFrom(string bad)
    {
        Vector v1Only = Named("v1_only_default");
        Assert.Throws<WebhookVerificationException>(() => v1Only.Verify(header: $"{v1Only.Header},{bad}"));
    }

    [Fact]
    public void TheSecondOfTwoSignaturesMayMatch_AndABadOneStopsNothing()
    {
        Vector mixed = Named("mixed");
        string header = mixed.Header
            .Replace(",v1=", $",v1=zz,v1={new string('0', 64)},v1=", StringComparison.Ordinal)
            .Replace(",v2=", $",v2=zz,v2={new string('0', 128)},v2=", StringComparison.Ordinal);

        Assert.Equal(WebhookSignatureVersion.V2, mixed.Verify(header: header).SignatureVersion);
    }

    [Fact]
    public void AFailureNamesNeitherTheSecretNorAnExpectedValue()
    {
        Vector wrong = Named("wrong_v2_good_v1");
        string expected = Named("mixed").Header.Split("v2=")[1];

        var error = Assert.Throws<WebhookVerificationException>(() => wrong.Verify());

        Assert.DoesNotContain(expected, error.ToString(), StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(wrong.Secret, error.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void TheOldFormStillBindsALiteralNull_AndAcceptsAMixedHeaderByV1()
    {
        Vector mixed = Named("mixed");
        WebhookEvent evt = AxiamWebhooks.Verify(
            Sensitive<string>.Wrap(mixed.Secret), mixed.Header, mixed.Body, null, new Clock(mixed.Now));

        Assert.Equal(WebhookSignatureVersion.V1, evt.SignatureVersion);
    }
}
