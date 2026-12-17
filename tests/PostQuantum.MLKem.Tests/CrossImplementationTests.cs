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

        MLKemOneShot.KeyGenInternal(p, Hex(v.d), Hex(v.z), ek, dk);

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

        MLKemOneShot.EncapsInternal(p, Hex(v.ek), Hex(v.m), k, c);

        Assert.Equal(v.c, Convert.ToHexStringLower(c));
        Assert.Equal(v.k, Convert.ToHexStringLower(k));
    }

    [Theory]
    [MemberData(nameof(Cases))]
    public void Decapsulate_RecoversKey_AndImplicitlyRejectsTamperedCiphertext(string set, int index)
    {
        var (p, v) = Load(set, index);
        byte[] k = new byte[32];

        MLKemOneShot.Decapsulate(p, Hex(v.dk), Hex(v.c), k);
        Assert.Equal(v.k, Convert.ToHexStringLower(k));

        // Implicit rejection, with the tampered bit in the u region (c1) and in the v region (c2).
        foreach ((string tampered, string expected) in new[] { (v.cBad, v.kBad), (v.cBadV, v.kBadV) })
        {
            MLKemOneShot.Decapsulate(p, Hex(v.dk), Hex(tampered), k);
            Assert.Equal(expected, Convert.ToHexStringLower(k)); // must match kyber-py bit for bit
            Assert.NotEqual(v.k, expected);

            // ...and equal K̄ = J(z ‖ c') = SHAKE256(z ‖ c', 32), computed directly from the spec's definition.
            byte[] j = new byte[32];
            Internal.KeccakSponge.Shake256(Hex(v.z), Hex(tampered), j);
            Assert.Equal(expected, Convert.ToHexStringLower(j));
        }
    }

    [Theory]
    [MemberData(nameof(Cases))]
    public void Vectors_TamperBothCiphertextRegions(string set, int index)
    {
        // Guards the vector file itself: cBad must differ from c inside u = c1, cBadV inside v = c2.
        var (p, v) = Load(set, index);
        int uLength = 32 * p.Du * p.K;
        int[] DiffPositions(string tampered) =>
            Enumerable.Range(0, p.CiphertextSize).Where(i => Hex(v.c)[i] != Hex(tampered)[i]).ToArray();

        Assert.All(DiffPositions(v.cBad), i => Assert.True(i < uLength));
        Assert.All(DiffPositions(v.cBadV), i => Assert.True(i >= uLength));
        Assert.Single(DiffPositions(v.cBad));
        Assert.Single(DiffPositions(v.cBadV));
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
        Assert.Equal(v.kBadV, Convert.ToHexStringLower(key.Decapsulate(Hex(v.cBadV))));
    }

    [Theory]
    [MemberData(nameof(Cases))]
    public void KeyObjects_ImportedDecapsulationKey_MatchesVectors(string set, int index)
    {
        var (p, v) = Load(set, index);
        using var key = MLKemDecapsulationKey.ImportDecapsulationKey(p, Hex(v.dk));

        Assert.Equal(v.k, Convert.ToHexStringLower(key.Decapsulate(Hex(v.c))));
        Assert.Equal(v.kBad, Convert.ToHexStringLower(key.Decapsulate(Hex(v.cBad))));
        Assert.Equal(v.kBadV, Convert.ToHexStringLower(key.Decapsulate(Hex(v.cBadV))));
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
    private sealed record Vector(
        string d, string z, string m, string ek, string dk, string c, string k, string cBad, string kBad, string cBadV, string kBadV);
#pragma warning restore IDE1006
}
