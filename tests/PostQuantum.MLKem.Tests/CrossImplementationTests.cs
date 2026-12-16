using System.Text.Json;

namespace PostQuantum.MLKem.Tests;

/// <summary>
/// Byte-exact comparison with an independent ML-KEM implementation (kyber-py, see TestVectors/generate_vectors.py)
/// on the deterministic internal interfaces of FIPS 203 Section 6 — the same interfaces CAVP uses.
/// </summary>
public sealed class CrossImplementationTests
{
    private static readonly Lazy<Dictionary<string, Vector[]>> Vectors = new(() =>
    {
        string path = Path.Combine(AppContext.BaseDirectory, "TestVectors", "mlkem-vectors.json");
        return JsonSerializer.Deserialize<Dictionary<string, Vector[]>>(File.ReadAllText(path))!;
    });

    public static TheoryData<string, int> Cases()
    {
        var data = new TheoryData<string, int>();
        foreach (string set in new[] { "MLKem512", "MLKem768", "MLKem1024" })
        {
            for (int i = 0; i < 10; i++)
            {
                data.Add(set, i);
            }
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(Cases))]
    public void KeyGenInternal_ProducesIdenticalKeys(string set, int index)
    {
        var (p, v) = Load(set, index);
        byte[] ek = new byte[p.EncapsulationKeySize];
        byte[] dk = new byte[p.DecapsulationKeySize];

        MLKemReference.KeyGenInternal(p, Hex(v.d), Hex(v.z), ek, dk);

        Assert.Equal(v.ek, Convert.ToHexStringLower(ek));
        Assert.Equal(v.dk, Convert.ToHexStringLower(dk));
    }

    [Theory]
    [MemberData(nameof(Cases))]
    public void EncapsInternal_ProducesIdenticalCiphertextAndKey(string set, int index)
    {
        var (p, v) = Load(set, index);
        byte[] c = new byte[p.CiphertextSize];
        byte[] k = new byte[32];

        MLKemReference.EncapsInternal(p, Hex(v.ek), Hex(v.m), k, c);

        Assert.Equal(v.c, Convert.ToHexStringLower(c));
        Assert.Equal(v.k, Convert.ToHexStringLower(k));
    }

    [Theory]
    [MemberData(nameof(Cases))]
    public void Decapsulate_RecoversKey_AndImplicitlyRejectsTamperedCiphertext(string set, int index)
    {
        var (p, v) = Load(set, index);
        byte[] k = new byte[32];

        MLKemReference.Decapsulate(p, Hex(v.dk), Hex(v.c), k);
        Assert.Equal(v.k, Convert.ToHexStringLower(k));

        MLKemReference.Decapsulate(p, Hex(v.dk), Hex(v.cBad), k);
        Assert.Equal(v.kBad, Convert.ToHexStringLower(k)); // K̄ = J(z ‖ c) must match bit-for-bit
        Assert.NotEqual(v.k, v.kBad);
    }

    [Theory]
    [MemberData(nameof(Cases))]
    public void KeyObjects_FromSeed_MatchVectors_AndDecapsulate(string set, int index)
    {
        var (p, v) = Load(set, index);
        byte[] seed = [.. Hex(v.d), .. Hex(v.z)];

        using var key = MLKemDecapsulationKey.ImportPrivateSeed(p, seed);
        byte[] dk = new byte[p.DecapsulationKeySize];
        key.ExportDecapsulationKey(dk);

        Assert.Equal(v.ek, Convert.ToHexStringLower(key.EncapsulationKey.ExportEncapsulationKey()));
        Assert.Equal(v.dk, Convert.ToHexStringLower(dk));
        Assert.Equal(v.k, Convert.ToHexStringLower(key.Decapsulate(Hex(v.c))));
        Assert.Equal(v.kBad, Convert.ToHexStringLower(key.Decapsulate(Hex(v.cBad))));
    }

    [Theory]
    [MemberData(nameof(Cases))]
    public void KeyObjects_ImportedDecapsulationKey_MatchesVectors(string set, int index)
    {
        var (p, v) = Load(set, index);
        using var key = MLKemDecapsulationKey.ImportDecapsulationKey(p, Hex(v.dk));

        Assert.Equal(v.k, Convert.ToHexStringLower(key.Decapsulate(Hex(v.c))));
        Assert.Equal(v.kBad, Convert.ToHexStringLower(key.Decapsulate(Hex(v.cBad))));
        Assert.False(key.TryExportPrivateSeed(new byte[64]));
    }

    private static (MLKemParameters Parameters, Vector Vector) Load(string set, int index)
    {
        MLKemParameters p = set switch
        {
            "MLKem512" => MLKemParameters.MLKem512,
            "MLKem768" => MLKemParameters.MLKem768,
            _ => MLKemParameters.MLKem1024,
        };
        return (p, Vectors.Value[set][index]);
    }

    private static byte[] Hex(string value) => Convert.FromHexString(value);

#pragma warning disable IDE1006 // JSON property names mirror the FIPS 203 symbols
    private sealed record Vector(string d, string z, string m, string ek, string dk, string c, string k, string cBad, string kBad);
#pragma warning restore IDE1006
}
