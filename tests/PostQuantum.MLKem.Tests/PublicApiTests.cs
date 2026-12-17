using System.Security.Cryptography;

namespace PostQuantum.MLKem.Tests;

/// <summary>Behavioural tests of the public API and of the FIPS 203 Section 7 input checks.</summary>
public sealed class PublicApiTests
{
    public static TheoryData<string> ParameterSets => new() { "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024" };

    [Theory]
    [MemberData(nameof(ParameterSets))]
    public void Sizes_MatchFips203Table3(string name)
    {
        MLKemParameters p = Resolve(name);
        (int ek, int dk, int ct) = name switch
        {
            "ML-KEM-512" => (800, 1632, 768),
            "ML-KEM-768" => (1184, 2400, 1088),
            _ => (1568, 3168, 1568),
        };

        Assert.Equal(ek, p.EncapsulationKeySize);
        Assert.Equal(dk, p.DecapsulationKeySize);
        Assert.Equal(ct, p.CiphertextSize);
        Assert.Equal(32, p.SharedSecretSize);
    }

    [Theory]
    [MemberData(nameof(ParameterSets))]
    public void RoundTrip_ProducesSameSharedSecret(string name)
    {
        MLKemParameters p = Resolve(name);
        using MLKemKeyPair keys = MLKemOneShot.GenerateKeyPair(p);

        for (int i = 0; i < 25; i++)
        {
            byte[] ciphertext = new byte[p.CiphertextSize];
            byte[] senderSecret = new byte[32];
            byte[] recipientSecret = new byte[32];

            MLKemOneShot.Encapsulate(p, keys.EncapsulationKey.Span, ciphertext, senderSecret);
            MLKemOneShot.Decapsulate(p, keys.ExportDecapsulationKey(), ciphertext, recipientSecret);

            Assert.Equal(senderSecret, recipientSecret);
        }
    }

    [Fact]
    public void GenerateKeyPairFromSeed_IsDeterministic()
    {
        byte[] d = RandomNumberGenerator.GetBytes(32);
        byte[] z = RandomNumberGenerator.GetBytes(32);

        using var a = MLKemOneShot.GenerateKeyPairFromSeed(MLKemParameters.MLKem768, [.. d, .. z]);
        using var b = MLKemOneShot.GenerateKeyPairFromSeed(MLKemParameters.MLKem768, [.. d, .. z]);

        Assert.Equal(a.EncapsulationKey.ToArray(), b.EncapsulationKey.ToArray());
        Assert.Equal(a.ExportDecapsulationKey(), b.ExportDecapsulationKey());
    }

    [Fact]
    public void SameSeed_DifferentParameterSets_GiveUnrelatedKeys()
    {
        // G(d ‖ k) domain separation (FIPS 203, Algorithm 13 footnote).
        byte[] d = RandomNumberGenerator.GetBytes(32);
        byte[] z = RandomNumberGenerator.GetBytes(32);

        using var k512 = MLKemOneShot.GenerateKeyPairFromSeed(MLKemParameters.MLKem512, [.. d, .. z]);
        using var k768 = MLKemOneShot.GenerateKeyPairFromSeed(MLKemParameters.MLKem768, [.. d, .. z]);

        Assert.NotEqual(k512.EncapsulationKey.Span[^32..].ToArray(), k768.EncapsulationKey.Span[^32..].ToArray());
    }

    [Fact]
    public void Encapsulate_RejectsKeyWithCoefficientOutOfRange()
    {
        MLKemParameters p = MLKemParameters.MLKem768;
        using MLKemKeyPair keys = MLKemOneShot.GenerateKeyPair(p);
        byte[] ek = keys.EncapsulationKey.ToArray();
        ek[0] = 0xFF;
        ek[1] |= 0x0F; // first 12-bit coefficient = 4095 ≥ q → modulus check fails

        Assert.False(MLKemOneShot.IsValidEncapsulationKey(p, ek));
        Assert.Throws<CryptographicException>(() =>
            MLKemOneShot.Encapsulate(p, ek, new byte[p.CiphertextSize], new byte[32]));
    }

    [Fact]
    public void Encapsulate_RejectsWrongLengthKey()
    {
        MLKemParameters p = MLKemParameters.MLKem768;
        Assert.Throws<CryptographicException>(() =>
            MLKemOneShot.Encapsulate(p, new byte[p.EncapsulationKeySize - 1], new byte[p.CiphertextSize], new byte[32]));
    }

    [Fact]
    public void Decapsulate_RejectsDecapsulationKeyWithBadHash()
    {
        MLKemParameters p = MLKemParameters.MLKem512;
        using MLKemKeyPair keys = MLKemOneShot.GenerateKeyPair(p);
        byte[] dk = keys.ExportDecapsulationKey();
        dk[384 * p.K] ^= 1; // corrupt the embedded ek → H(ek) no longer matches

        Assert.False(MLKemOneShot.IsValidDecapsulationKey(p, dk));
        Assert.Throws<CryptographicException>(() =>
            MLKemOneShot.Decapsulate(p, dk, new byte[p.CiphertextSize], new byte[32]));
    }

    [Fact]
    public void Decapsulate_RejectsWrongLengthCiphertext()
    {
        MLKemParameters p = MLKemParameters.MLKem1024;
        using MLKemKeyPair keys = MLKemOneShot.GenerateKeyPair(p);

        Assert.Throws<CryptographicException>(() =>
            MLKemOneShot.Decapsulate(p, keys.ExportDecapsulationKey(), new byte[p.CiphertextSize + 1], new byte[32]));
    }

    [Fact]
    public void Dispose_BlocksAccessToDecapsulationKey()
    {
        var keys = MLKemOneShot.GenerateKeyPair(MLKemParameters.MLKem512);
        keys.Dispose();

        Assert.Throws<ObjectDisposedException>(() => keys.ExportDecapsulationKey().Length);
    }

    private static MLKemParameters Resolve(string name) => name switch
    {
        "ML-KEM-512" => MLKemParameters.MLKem512,
        "ML-KEM-768" => MLKemParameters.MLKem768,
        _ => MLKemParameters.MLKem1024,
    };
}
