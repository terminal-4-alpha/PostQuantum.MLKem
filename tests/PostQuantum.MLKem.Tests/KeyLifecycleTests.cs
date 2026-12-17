using System.Reflection;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using PostQuantum.MLKem.Internal;

namespace PostQuantum.MLKem.Tests;

/// <summary>
/// Secret lifetime: exports are independent copies, the private seed round-trips across both key types, and every
/// wipe path (dispose, deferred dispose, exceptions, finalizers) leaves no usable key material behind.
/// </summary>
public sealed class KeyLifecycleTests
{
    private const BindingFlags Private = BindingFlags.NonPublic | BindingFlags.Instance;

    public static TheoryData<string> ParameterSets => new() { "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024" };

    [Theory]
    [MemberData(nameof(ParameterSets))]
    public void PrivateSeed_RegeneratesTheSameKeys_InBothKeyTypes(string name)
    {
        MLKemParameters p = Resolve(name);
        using MLKemKeyPair pair = MLKemOneShot.GenerateKeyPair(p);
        byte[] seed = new byte[MLKemKeyPair.PrivateSeedSize];
        pair.ExportPrivateSeed(seed);

        using MLKemKeyPair again = MLKemOneShot.GenerateKeyPairFromSeed(p, seed);
        using MLKemDecapsulationKey key = MLKemDecapsulationKey.ImportPrivateSeed(p, seed);
        byte[] fromObject = new byte[p.DecapsulationKeySize];
        key.ExportDecapsulationKey(fromObject);

        Assert.Equal(pair.ExportDecapsulationKey(), again.ExportDecapsulationKey());
        Assert.Equal(pair.ExportDecapsulationKey(), fromObject);
        Assert.Equal(pair.EncapsulationKey.ToArray(), key.EncapsulationKey.ExportEncapsulationKey());

        byte[] seedFromObject = new byte[64];
        Assert.True(key.TryExportPrivateSeed(seedFromObject));
        Assert.Equal(seed, seedFromObject);
    }

    [Fact]
    public void ExportedDecapsulationKey_IsAnIndependentCopy_ThatOutlivesThePair()
    {
        MLKemParameters p = MLKemParameters.MLKem768;
        byte[] dk;
        byte[] ek;
        using (MLKemKeyPair pair = MLKemOneShot.GenerateKeyPair(p))
        {
            dk = pair.ExportDecapsulationKey();
            ek = pair.EncapsulationKey.ToArray();
        }

        GC.Collect();
        GC.WaitForPendingFinalizers();

        byte[] ct = new byte[p.CiphertextSize];
        byte[] sent = new byte[32];
        byte[] received = new byte[32];
        MLKemOneShot.Encapsulate(p, ek, ct, sent);
        MLKemOneShot.Decapsulate(p, dk, ct, received);
        Assert.Equal(sent, received);
    }

    [Fact]
    public void KeyPairExports_RejectWrongSizes_AndThrowAfterDispose()
    {
        MLKemParameters p = MLKemParameters.MLKem512;
        var pair = MLKemOneShot.GenerateKeyPair(p);
        Assert.Throws<ArgumentException>(() => pair.ExportDecapsulationKey(new byte[p.DecapsulationKeySize - 1]));
        Assert.Throws<ArgumentException>(() => pair.ExportPrivateSeed(new byte[63]));
        Assert.Throws<ArgumentException>(() => MLKemOneShot.GenerateKeyPairFromSeed(p, new byte[32]));

        pair.Dispose();
        Assert.Throws<ObjectDisposedException>(() => pair.ExportDecapsulationKey());
        Assert.Throws<ObjectDisposedException>(() => pair.ExportPrivateSeed(new byte[64]));
    }

    [Fact]
    public void KeyPairFinalizer_WipesTheSeedAsWellAsTheKey()
    {
        (byte[] dk, byte[] seed) = CreateAndAbandon(out WeakReference owner);
        GC.Collect();
        GC.WaitForPendingFinalizers();
        GC.Collect();

        Assert.False(owner.IsAlive);
        Assert.All(dk, b => Assert.Equal(0, b));
        Assert.All(seed, b => Assert.Equal(0, b));

        [MethodImpl(MethodImplOptions.NoInlining)]
        static (byte[], byte[]) CreateAndAbandon(out WeakReference owner)
        {
            var pair = MLKemOneShot.GenerateKeyPair(MLKemParameters.MLKem512);
            byte[] dk = (byte[])typeof(MLKemKeyPair).GetField("_decapsulationKey", Private)!.GetValue(pair)!;
            byte[] seed = (byte[])typeof(MLKemKeyPair).GetField("_seed", Private)!.GetValue(pair)!;
            Assert.Contains(seed, b => b != 0);
            owner = new WeakReference(pair);
            return (dk, seed);
        }
    }

    [Fact]
    public void TryExportPrivateSeed_FollowsTheTryPattern()
    {
        MLKemParameters p = MLKemParameters.MLKem768;
        using var key = MLKemDecapsulationKey.Generate(p);

        byte[] tooShort = new byte[63];
        Assert.False(key.TryExportPrivateSeed(tooShort));
        Assert.All(tooShort, b => Assert.Equal(0, b));

        byte[] larger = new byte[80];
        Assert.True(key.TryExportPrivateSeed(larger));
        Assert.Contains(larger[..64], b => b != 0);
        Assert.All(larger[64..], b => Assert.Equal(0, b));

        byte[] dk = new byte[p.DecapsulationKeySize];
        key.ExportDecapsulationKey(dk);
        using var imported = MLKemDecapsulationKey.ImportDecapsulationKey(p, dk);
        Assert.False(imported.TryExportPrivateSeed(new byte[64])); // no seed to export
    }

    [Fact]
    public void DecapsulationKeyFinalizer_WipesSecrets_AndMarksTheKeyDisposed()
    {
        MLKemParameters p = MLKemParameters.MLKem512;
        var key = MLKemDecapsulationKey.Generate(p);
        (short[] sHat, byte[] z, byte[] seed) = Secrets(key);

        // Run the finalizer body directly: models use after finalization (resurrection, or a finalizable owner that
        // still references the key). The key must refuse to work rather than compute with zeroed secrets.
        typeof(MLKemDecapsulationKey).GetMethod("Finalize", Private)!.Invoke(key, null);

        Assert.All(sHat, c => Assert.Equal(0, c));
        Assert.All(z, b => Assert.Equal(0, b));
        Assert.All(seed, b => Assert.Equal(0, b));
        Assert.Throws<ObjectDisposedException>(() => key.Decapsulate(new byte[p.CiphertextSize]));
        Assert.Throws<ObjectDisposedException>(() => key.ExportDecapsulationKey(new byte[p.DecapsulationKeySize]));
        GC.SuppressFinalize(key);
    }

    [Fact]
    public void DecapsulationKeyFinalizer_RunsForAnAbandonedKey()
    {
        (short[] sHat, byte[] z) = CreateAndAbandon(out WeakReference owner);
        GC.Collect();
        GC.WaitForPendingFinalizers();
        GC.Collect();

        Assert.False(owner.IsAlive);
        Assert.All(sHat, c => Assert.Equal(0, c));
        Assert.All(z, b => Assert.Equal(0, b));

        [MethodImpl(MethodImplOptions.NoInlining)]
        static (short[], byte[]) CreateAndAbandon(out WeakReference owner)
        {
            var key = MLKemDecapsulationKey.Generate(MLKemParameters.MLKem768);
            (short[] sHat, byte[] z, _) = Secrets(key);
            Assert.Contains(z, b => b != 0);
            owner = new WeakReference(key);
            return (sHat, z);
        }
    }

    [Fact]
    public void DisposeDuringAnOperation_DefersTheWipe_UntilTheOperationEnds()
    {
        var key = MLKemDecapsulationKey.Generate(MLKemParameters.MLKem768);
        (short[] sHat, byte[] z, _) = Secrets(key);
        MethodInfo acquire = typeof(MLKemDecapsulationKey).GetMethod("AcquireLease", Private)!;
        MethodInfo release = typeof(MLKemDecapsulationKey).GetMethod("ReleaseLease", Private)!;

        acquire.Invoke(key, null); // an operation is in flight
        key.Dispose();
        Assert.Contains(z, b => b != 0); // still intact for the running operation
        Assert.Throws<ObjectDisposedException>(() => key.Decapsulate(new byte[MLKemParameters.MLKem768.CiphertextSize]));

        release.Invoke(key, null); // the operation ends → the deferred wipe runs
        Assert.All(sHat, c => Assert.Equal(0, c));
        Assert.All(z, b => Assert.Equal(0, b));
    }

    [Fact]
    public void FailedOperations_ReleaseTheirLease_SoDisposeStillWipes()
    {
        MLKemParameters p = MLKemParameters.MLKem768;
        var key = MLKemDecapsulationKey.Generate(p);
        (short[] sHat, byte[] z, byte[] seed) = Secrets(key);

        Assert.Throws<CryptographicException>(() => key.Decapsulate(new byte[p.CiphertextSize - 1]));
        Assert.Throws<ArgumentException>(() => key.Decapsulate(new byte[p.CiphertextSize], new byte[31]));
        Assert.Throws<ArgumentException>(() => key.ExportDecapsulationKey(new byte[1]));

        key.Dispose();
        Assert.All(sHat, c => Assert.Equal(0, c));
        Assert.All(z, b => Assert.Equal(0, b));
        Assert.All(seed, b => Assert.Equal(0, b));
    }

    [Fact]
    public void IsValidDecapsulationKey_AgreesWithImport_OnABadEmbeddedEncapsulationKey()
    {
        // A dk whose hash is consistent but whose embedded ek fails the §7.2 modulus check: §7.3 alone accepts it,
        // ImportDecapsulationKey (deliberately stricter) rejects it, and IsValidDecapsulationKey must say the same.
        MLKemParameters p = MLKemParameters.MLKem768;
        int k = p.K;
        using MLKemKeyPair pair = MLKemOneShot.GenerateKeyPair(p);
        byte[] dk = pair.ExportDecapsulationKey();
        Span<byte> embeddedEk = dk.AsSpan(384 * k, 384 * k + 32);
        embeddedEk[0] = 0xFF;
        embeddedEk[1] |= 0x0F; // first coefficient = 4095 ≥ q
        KeccakSponge.Sha3_256(embeddedEk, dk.AsSpan(768 * k + 32, 32));

        Assert.False(MLKemOneShot.IsValidDecapsulationKey(p, dk));
        Assert.Throws<CryptographicException>(() => MLKemDecapsulationKey.ImportDecapsulationKey(p, dk));
        MLKemOneShot.Decapsulate(p, dk, new byte[p.CiphertextSize], new byte[32]); // §7.3 one-shot path: accepted
    }

    private static (short[] SHat, byte[] Z, byte[] Seed) Secrets(MLKemDecapsulationKey key) =>
        ((short[])typeof(MLKemDecapsulationKey).GetField("_sHat", Private)!.GetValue(key)!,
         (byte[])typeof(MLKemDecapsulationKey).GetField("_z", Private)!.GetValue(key)!,
         (byte[])typeof(MLKemDecapsulationKey).GetField("_seed", Private)!.GetValue(key)!);

    private static MLKemParameters Resolve(string name) => name switch
    {
        "ML-KEM-512" => MLKemParameters.MLKem512,
        "ML-KEM-768" => MLKemParameters.MLKem768,
        _ => MLKemParameters.MLKem1024,
    };
}
