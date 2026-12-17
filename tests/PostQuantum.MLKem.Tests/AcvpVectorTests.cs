using System.Security.Cryptography;
using System.Text.Json;

namespace PostQuantum.MLKem.Tests;

/// <summary>
/// The official NIST ACVP test vectors for ML-KEM (FIPS 203): key generation, encapsulation, decapsulation, and the
/// encapsulation-key (§7.2) and decapsulation-key (§7.3) input checks. Provenance and checksums are recorded in
/// <c>TestVectors/acvp/README.md</c>.
/// </summary>
public sealed class AcvpVectorTests
{
    private const string KeyGen = "ML-KEM-keyGen-FIPS203";
    private const string EncapDecap = "ML-KEM-encapDecap-FIPS203";

    private static readonly Lazy<Dictionary<(string File, int TcId), AcvpCase>> Cases = new(LoadAll);

    /// <summary>Every test case of one ACVP function, as (vector file, test case ID) pairs.</summary>
    public static TheoryData<string, int> CasesOf(string function)
    {
        var data = new TheoryData<string, int>();
        foreach (var ((file, tcId), c) in Cases.Value.OrderBy(e => e.Key.TcId))
        {
            if (c.Function == function)
            {
                data.Add(file, tcId);
            }
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(CasesOf), "keyGen")]
    public void KeyGen_FromSeed_MatchesNist(string file, int tcId)
    {
        var c = Cases.Value[(file, tcId)];
        byte[] seed = [.. c.Hex("d"), .. c.Hex("z")];

        using var pair = MLKemOneShot.GenerateKeyPairFromSeed(c.Parameters, seed);

        Assert.Equal(c.ExpectedHex("ek"), Convert.ToHexString(pair.EncapsulationKey.Span));
        Assert.Equal(c.ExpectedHex("dk"), Convert.ToHexString(pair.ExportDecapsulationKey()));
    }

    [Theory]
    [MemberData(nameof(CasesOf), "encapsulation")]
    public void Encapsulation_Deterministic_MatchesNist(string file, int tcId)
    {
        var c = Cases.Value[(file, tcId)];
        byte[] sharedSecret = new byte[c.Parameters.SharedSecretSize];
        byte[] ciphertext = new byte[c.Parameters.CiphertextSize];

        MLKemOneShot.EncapsInternal(c.Parameters, c.Hex("ek"), c.Hex("m"), sharedSecret, ciphertext);

        Assert.Equal(c.ExpectedHex("c"), Convert.ToHexString(ciphertext));
        Assert.Equal(c.ExpectedHex("k"), Convert.ToHexString(sharedSecret));
    }

    [Theory]
    [MemberData(nameof(CasesOf), "decapsulation")]
    public void Decapsulation_MatchesNist(string file, int tcId)
    {
        var c = Cases.Value[(file, tcId)];
        byte[] sharedSecret = new byte[c.Parameters.SharedSecretSize];

        MLKemOneShot.Decapsulate(c.Parameters, c.Hex("dk"), c.Hex("c"), sharedSecret);

        Assert.Equal(c.ExpectedHex("k"), Convert.ToHexString(sharedSecret));
    }

    [Theory]
    [MemberData(nameof(CasesOf), "decapsulation")]
    public void Decapsulation_WithKeyObject_MatchesNist(string file, int tcId)
    {
        var c = Cases.Value[(file, tcId)];
        byte[] sharedSecret = new byte[c.Parameters.SharedSecretSize];

        using var key = MLKemDecapsulationKey.ImportDecapsulationKey(c.Parameters, c.Hex("dk"));
        key.Decapsulate(c.Hex("c"), sharedSecret);

        Assert.Equal(c.ExpectedHex("k"), Convert.ToHexString(sharedSecret));
    }

    [Theory]
    [MemberData(nameof(CasesOf), "encapsulationKeyCheck")]
    public void EncapsulationKeyCheck_MatchesNist(string file, int tcId)
    {
        var c = Cases.Value[(file, tcId)];
        bool expected = c.ExpectedResult.GetProperty("testPassed").GetBoolean();
        byte[] ek = c.Hex("ek");

        Assert.Equal(expected, MLKemOneShot.IsValidEncapsulationKey(c.Parameters, ek));
        Assert.Equal(expected, Accepts(() => _ = MLKemEncapsulationKey.Import(c.Parameters, ek)));
    }

    [Theory]
    [MemberData(nameof(CasesOf), "decapsulationKeyCheck")]
    public void DecapsulationKeyCheck_MatchesNist(string file, int tcId)
    {
        var c = Cases.Value[(file, tcId)];
        bool expected = c.ExpectedResult.GetProperty("testPassed").GetBoolean();
        byte[] dk = c.Hex("dk");

        Assert.Equal(expected, MLKemOneShot.IsValidDecapsulationKey(c.Parameters, dk));
        Assert.Equal(expected, Accepts(() =>
            MLKemOneShot.Decapsulate(c.Parameters, dk, new byte[c.Parameters.CiphertextSize], new byte[c.Parameters.SharedSecretSize])));
        Assert.Equal(expected, Accepts(() => MLKemDecapsulationKey.ImportDecapsulationKey(c.Parameters, dk).Dispose()));
    }

    [Fact]
    public void VectorFiles_ContainEveryExpectedCase()
    {
        // 75 key generations; 75 encapsulations, 30 decapsulations, 30 + 30 key checks. A truncated or replaced
        // file must fail loudly instead of silently running fewer cases.
        var counts = Cases.Value.Values.GroupBy(c => c.Function).ToDictionary(g => g.Key, g => g.Count());

        Assert.Equal(75, counts["keyGen"]);
        Assert.Equal(75, counts["encapsulation"]);
        Assert.Equal(30, counts["decapsulation"]);
        Assert.Equal(30, counts["encapsulationKeyCheck"]);
        Assert.Equal(30, counts["decapsulationKeyCheck"]);
        Assert.Contains(Cases.Value.Values, c => c.Function == "encapsulationKeyCheck" && !c.ExpectedResult.GetProperty("testPassed").GetBoolean());
        Assert.Contains(Cases.Value.Values, c => c.Function == "decapsulationKeyCheck" && !c.ExpectedResult.GetProperty("testPassed").GetBoolean());
    }

    private static bool Accepts(Action action)
    {
        try
        {
            action();
            return true;
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    private static Dictionary<(string File, int TcId), AcvpCase> LoadAll()
    {
        var all = new Dictionary<(string, int), AcvpCase>();
        foreach (string file in new[] { KeyGen, EncapDecap })
        {
            string folder = Path.Combine(AppContext.BaseDirectory, "TestVectors", "acvp", file);
            using var prompt = JsonDocument.Parse(File.ReadAllText(Path.Combine(folder, "prompt.json")));
            using var expected = JsonDocument.Parse(File.ReadAllText(Path.Combine(folder, "expectedResults.json")));

            var results = expected.RootElement.GetProperty("testGroups").EnumerateArray()
                .SelectMany(g => g.GetProperty("tests").EnumerateArray())
                .ToDictionary(t => t.GetProperty("tcId").GetInt32(), t => t.Clone());

            foreach (var group in prompt.RootElement.GetProperty("testGroups").EnumerateArray())
            {
                var parameters = ParameterSet(group.GetProperty("parameterSet").GetString()!);
                string function = group.TryGetProperty("function", out var f) ? f.GetString()! : "keyGen";
                foreach (var test in group.GetProperty("tests").EnumerateArray())
                {
                    int tcId = test.GetProperty("tcId").GetInt32();
                    all.Add((file, tcId), new AcvpCase(function, parameters, test.Clone(), results[tcId]));
                }
            }
        }

        return all;
    }

    private static MLKemParameters ParameterSet(string name) => name switch
    {
        "ML-KEM-512" => MLKemParameters.MLKem512,
        "ML-KEM-768" => MLKemParameters.MLKem768,
        "ML-KEM-1024" => MLKemParameters.MLKem1024,
        _ => throw new InvalidDataException($"Unknown ACVP parameter set '{name}'."),
    };

    /// <summary>One ACVP test case: its function, parameter set, prompt fields and expected result.</summary>
    private sealed record AcvpCase(string Function, MLKemParameters Parameters, JsonElement Prompt, JsonElement ExpectedResult)
    {
        public byte[] Hex(string field) => Convert.FromHexString(Prompt.GetProperty(field).GetString()!);

        public string ExpectedHex(string field) => ExpectedResult.GetProperty(field).GetString()!.ToUpperInvariant();
    }
}
