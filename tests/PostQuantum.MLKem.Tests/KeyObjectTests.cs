using System.Security.Cryptography;

namespace PostQuantum.MLKem.Tests;

/// <summary>Behaviour of the cached key objects and of the hardened key pair.</summary>
public sealed class KeyObjectTests
{
    public static TheoryData<string> ParameterSets => new() { "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024" };

    [Theory]
    [MemberData(nameof(ParameterSets))]
    public void RoundTrip_ThroughKeyObjects(string name)
    {
        MLKemParameters p = Resolve(name);
        using var recipient = MLKemDecapsulationKey.Generate(p);
        var sender = MLKemEncapsulationKey.Import(p, recipient.EncapsulationKey.ExportEncapsulationKey());

        for (int i = 0; i < 25; i++)
        {
            sender.Encapsulate(out byte[] ct, out byte[] k1);
            Assert.Equal(k1, recipient.Decapsulate(ct));
        }
    }

    [Theory]
    [MemberData(nameof(ParameterSets))]
    public void KeyObjects_InteroperateWithStaticApi(string name)
    {
        MLKemParameters p = Resolve(name);
        using MLKemKeyPair pair = MLKemOneShot.GenerateKeyPair(p);
        using var imported = MLKemDecapsulationKey.ImportDecapsulationKey(p, pair.ExportDecapsulationKey());

        // static encaps → object decaps
        byte[] ct = new byte[p.CiphertextSize];
        byte[] k1 = new byte[32];
        MLKemOneShot.Encapsulate(p, pair.EncapsulationKey.Span, ct, k1);
        Assert.Equal(k1, imported.Decapsulate(ct));

        // object encaps → static decaps
        imported.EncapsulationKey.Encapsulate(out byte[] ct2, out byte[] k2);
        byte[] k3 = new byte[32];
        MLKemOneShot.Decapsulate(p, pair.ExportDecapsulationKey(), ct2, k3);
        Assert.Equal(k2, k3);
    }

    [Fact]
    public void Seed_RoundTrips_AndReproducesTheKey()
    {
        using var original = MLKemDecapsulationKey.Generate(MLKemParameters.MLKem768);
        byte[] seed = new byte[64];
        Assert.True(original.TryExportPrivateSeed(seed));

        using var restored = MLKemDecapsulationKey.ImportPrivateSeed(MLKemParameters.MLKem768, seed);
        byte[] a = new byte[2400], b = new byte[2400];
        original.ExportDecapsulationKey(a);
        restored.ExportDecapsulationKey(b);
        Assert.Equal(a, b);
    }

    [Theory]
    [MemberData(nameof(ParameterSets))]
    public void ImportThenExport_ReproducesTheExactDecapsulationKey(string name)
    {
        MLKemParameters p = Resolve(name);
        using MLKemKeyPair pair = MLKemOneShot.GenerateKeyPair(p);
        using var imported = MLKemDecapsulationKey.ImportDecapsulationKey(p, pair.ExportDecapsulationKey());

        byte[] exported = new byte[p.DecapsulationKeySize];
        imported.ExportDecapsulationKey(exported);

        Assert.Equal(pair.ExportDecapsulationKey(), exported);
        Assert.Equal(pair.EncapsulationKey.ToArray(), imported.EncapsulationKey.ExportEncapsulationKey());
    }

    [Fact]
    public void Decapsulate_IsSafeUnderConcurrentUse()
    {
        MLKemParameters p = MLKemParameters.MLKem768;
        using var key = MLKemDecapsulationKey.Generate(p);
        var pairs = Enumerable.Range(0, 64).Select(_ =>
        {
            key.EncapsulationKey.Encapsulate(out byte[] ct, out byte[] ss);
            return (ct, ss);
        }).ToArray();

        Parallel.For(0, 2000, new ParallelOptions { MaxDegreeOfParallelism = 8 }, i =>
        {
            var (ct, ss) = pairs[i % pairs.Length];
            Assert.Equal(ss, key.Decapsulate(ct));
        });
    }

    [Fact]
    public void Dispose_IsIdempotent_AndBlocksFurtherUse()
    {
        var key = MLKemDecapsulationKey.Generate(MLKemParameters.MLKem512);
        key.EncapsulationKey.Encapsulate(out byte[] ct, out _);
        key.Dispose();
        key.Dispose(); // idempotent

        Assert.Throws<ObjectDisposedException>(() => key.Decapsulate(ct));
        Assert.Throws<ObjectDisposedException>(() => key.ExportDecapsulationKey(new byte[1632]));
        Assert.Throws<ObjectDisposedException>(() => key.TryExportPrivateSeed(new byte[64]));
    }

    [Fact]
    public void ImportDecapsulationKey_RejectsBadHash()
    {
        MLKemParameters p = MLKemParameters.MLKem768;
        using MLKemKeyPair pair = MLKemOneShot.GenerateKeyPair(p);
        byte[] dk = pair.ExportDecapsulationKey();
        dk[^40] ^= 1; // inside H(ek)

        Assert.Throws<CryptographicException>(() => MLKemDecapsulationKey.ImportDecapsulationKey(p, dk));
    }

    [Fact]
    public void EncapsulationKeyImport_RejectsOutOfRangeCoefficient()
    {
        MLKemParameters p = MLKemParameters.MLKem1024;
        using var key = MLKemDecapsulationKey.Generate(p);
        byte[] ek = key.EncapsulationKey.ExportEncapsulationKey();
        ek[^33] = 0xFF;
        ek[^34] |= 0xF0; // last 12-bit coefficient of t̂ = 4095

        Assert.Throws<CryptographicException>(() => MLKemEncapsulationKey.Import(p, ek));
    }

    [Fact]
    public void Ciphertext_WrongLength_IsRejected_EveryCall()
    {
        using var key = MLKemDecapsulationKey.Generate(MLKemParameters.MLKem768);
        Assert.Throws<CryptographicException>(() => key.Decapsulate(new byte[1087]));
        Assert.Throws<CryptographicException>(() => key.Decapsulate(new byte[1089]));
    }

    [Fact]
    public void OverlappingBuffers_AreRejected()
    {
        MLKemParameters p = MLKemParameters.MLKem512;
        using var key = MLKemDecapsulationKey.Generate(p);
        byte[] buffer = new byte[p.CiphertextSize + 32];

        Assert.Throws<ArgumentException>(() => key.EncapsulationKey.Encapsulate(buffer.AsSpan(0, p.CiphertextSize), buffer.AsSpan(p.CiphertextSize - 1, 32)));
        Assert.Throws<ArgumentException>(() => key.Decapsulate(buffer.AsSpan(0, p.CiphertextSize), buffer.AsSpan(10, 32)));
    }

    [Theory]
    [MemberData(nameof(ParameterSets))]
    public void KeyPairCheck_AcceptsGenuinePairs_AndRejectsMismatches(string name)
    {
        MLKemParameters p = Resolve(name);
        using MLKemKeyPair a = MLKemOneShot.GenerateKeyPair(p);
        using MLKemKeyPair b = MLKemOneShot.GenerateKeyPair(p);

        Assert.True(MLKemOneShot.IsConsistentKeyPair(p, a.EncapsulationKey.Span, a.ExportDecapsulationKey()));
        Assert.False(MLKemOneShot.IsConsistentKeyPair(p, a.EncapsulationKey.Span, b.ExportDecapsulationKey()));
    }

    [Fact]
    public void Finalizer_WipesUndisposedKeyPair()
    {
        // Grab the internal pinned dk buffer, abandon the owner without Dispose, force finalization,
        // then check the buffer (kept alive by this test) was zeroed by the finalizer.
        byte[] buffer = CreateAndAbandon(out WeakReference owner);
        GC.Collect();
        GC.WaitForPendingFinalizers();
        GC.Collect();

        Assert.False(owner.IsAlive);
        Assert.All(buffer, b => Assert.Equal(0, b));

        [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
        static byte[] CreateAndAbandon(out WeakReference owner)
        {
            var pair = MLKemOneShot.GenerateKeyPair(MLKemParameters.MLKem512);
            var field = typeof(MLKemKeyPair).GetField("_decapsulationKey", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!;
            byte[] internalBuffer = (byte[])field.GetValue(pair)!;
            Assert.Contains(internalBuffer, b => b != 0);
            owner = new WeakReference(pair);
            return internalBuffer;
        }
    }

    /// <summary>
    /// FIPS 203 §7.3 does not check ŝ, so a decapsulation key whose ŝ encodes a coefficient as c + q (still 12 bits) is
    /// valid. It behaves exactly like the canonical key, and export re-encodes ŝ canonically (audit finding F-09).
    /// </summary>
    [Theory]
    [MemberData(nameof(ParameterSets))]
    public void ImportDecapsulationKey_NonCanonicalSecretVector_BehavesIdentically_AndExportsCanonically(string name)
    {
        MLKemParameters p = Resolve(name);
        using MLKemKeyPair pair = MLKemOneShot.GenerateKeyPair(p);
        byte[] canonical = pair.ExportDecapsulationKey();

        // ŝ is the first 384·k bytes: 256·k 12-bit coefficients. Re-encode one with c < 4096 − q as c + q.
        int index = Enumerable.Range(0, 256 * p.K).First(i => Coefficient(canonical, i) < 4096 - 3329);
        byte[] nonCanonical = (byte[])canonical.Clone();
        SetCoefficient(nonCanonical, index, Coefficient(canonical, index) + 3329);
        Assert.NotEqual(canonical, nonCanonical);

        Assert.True(MLKemOneShot.IsValidDecapsulationKey(p, nonCanonical));
        using var imported = MLKemDecapsulationKey.ImportDecapsulationKey(p, nonCanonical);
        Assert.Equal(canonical, ExportDecapsulationKey(imported));

        byte[] ciphertext = new byte[p.CiphertextSize];
        byte[] expected = new byte[p.SharedSecretSize];
        MLKemOneShot.Encapsulate(p, pair.EncapsulationKey.Span, ciphertext, expected);
        byte[] tampered = (byte[])ciphertext.Clone();
        tampered[0] ^= 1;

        foreach (byte[] c in new[] { ciphertext, tampered })
        {
            byte[] fromCanonical = new byte[p.SharedSecretSize];
            byte[] fromNonCanonical = new byte[p.SharedSecretSize];
            MLKemOneShot.Decapsulate(p, canonical, c, fromCanonical);
            MLKemOneShot.Decapsulate(p, nonCanonical, c, fromNonCanonical);
            Assert.Equal(fromCanonical, fromNonCanonical);
            Assert.Equal(fromCanonical, imported.Decapsulate(c));
        }

        static byte[] ExportDecapsulationKey(MLKemDecapsulationKey key)
        {
            byte[] dk = new byte[key.Parameters.DecapsulationKeySize];
            key.ExportDecapsulationKey(dk);
            return dk;
        }
    }

    // ByteEncode12 packs two coefficients into three bytes, little-endian.
    private static int Coefficient(byte[] encoded, int i)
    {
        int b = 3 * (i / 2);
        return i % 2 == 0
            ? encoded[b] | ((encoded[b + 1] & 0x0F) << 8)
            : (encoded[b + 1] >> 4) | (encoded[b + 2] << 4);
    }

    private static void SetCoefficient(byte[] encoded, int i, int value)
    {
        int b = 3 * (i / 2);
        if (i % 2 == 0)
        {
            encoded[b] = (byte)value;
            encoded[b + 1] = (byte)((encoded[b + 1] & 0xF0) | (value >> 8));
        }
        else
        {
            encoded[b + 1] = (byte)((encoded[b + 1] & 0x0F) | ((value & 0x0F) << 4));
            encoded[b + 2] = (byte)(value >> 4);
        }
    }

    private static MLKemParameters Resolve(string name) => name switch
    {
        "ML-KEM-512" => MLKemParameters.MLKem512,
        "ML-KEM-768" => MLKemParameters.MLKem768,
        _ => MLKemParameters.MLKem1024,
    };
}
