using System.Text.Json;
using Xunit;

namespace Axiam.Sdk.Tests.Conformance;

/// <summary>
/// The vendored <c>conformance-vectors.json</c> (CONTRACT.md &#167;34.21). Every group binds this SDK;
/// a group or an <c>expect</c> value these tests do not know fails the suite.
/// </summary>
internal static class Vectors
{
    private static readonly JsonElement Root = JsonElement.Parse(
        File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Fixtures", "conformance-vectors.json")));

    public static JsonElement Groups => Root.GetProperty("groups");

    public static JsonElement Keys => Root.GetProperty("keys");

    public static JsonElement Group(string name) => Groups.GetProperty(name);

    public static IEnumerable<JsonElement> Cases(string group) => Group(group).GetProperty("cases").EnumerateArray();

    public static JsonElement Case(string group, string name) =>
        Cases(group).Single(c => c.GetProperty("name").GetString() == name);

    public static TheoryData<string> Names(string group)
    {
        var names = new TheoryData<string>();
        foreach (JsonElement c in Cases(group))
        {
            names.Add(c.GetProperty("name").GetString()!);
        }

        return names;
    }

    /// <summary><c>expect</c> as a yes or no; any other value fails.</summary>
    public static bool Accepts(JsonElement c) => c.GetProperty("expect").GetString() switch
    {
        "accept" => true,
        "refuse" => false,
        var other => throw new InvalidOperationException($"unknown expect value '{other}'"),
    };
}
