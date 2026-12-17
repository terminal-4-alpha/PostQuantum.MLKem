using System;
using System.Security.Cryptography;
using PostQuantum.MLKem.Internal;

namespace PostQuantum.MLKem;

/// <summary>
/// One-shot (stateless) ML-KEM (FIPS 203) operations on encoded keys: key generation, encapsulation and
/// decapsulation with the input checks of Section 7, plus the §7.1 key-pair check. Allocation-free except for the
/// returned key pair.
/// </summary>
/// <remarks>
/// <para>
/// <b>Prefer the key objects for repeated use.</b> Every call here re-validates and re-expands the key (k² SHAKE128
/// expansions plus a SHA3-256 over the key). <see cref="MLKemEncapsulationKey"/> and <see cref="MLKemDecapsulationKey"/>
/// do that once.
/// </para>
/// <para>
/// <b>Scope.</b> A managed implementation for portability, interoperability testing and platforms where
/// <see cref="System.Security.Cryptography.MLKem"/> is unavailable. Not a CMVP-validated module; the JIT gives no
/// formal constant-time guarantee.
/// </para>
/// </remarks>
public static class MLKemOneShot
{
    private const int SeedSize = 32;

    /// <summary>ML-KEM.KeyGen (Algorithm 19): a fresh key pair from 64 bytes of OS CSPRNG output.</summary>
    /// <exception cref="ArgumentNullException"><paramref name="parameters"/> is null.</exception>
    public static MLKemKeyPair GenerateKeyPair(MLKemParameters parameters)
    {
        ArgumentNullException.ThrowIfNull(parameters);
        Span<byte> seed = stackalloc byte[MLKemKeyPair.PrivateSeedSize];
        try
        {
            RandomNumberGenerator.Fill(seed);
            return GenerateKeyPairFromSeed(parameters, seed);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
        }
    }

    /// <summary>
    /// Regenerates a key pair from its stored 64-byte private seed d ‖ z, as produced by
    /// <see cref="MLKemKeyPair.ExportPrivateSeed(Span{byte})"/> or
    /// <see cref="MLKemDecapsulationKey.TryExportPrivateSeed(Span{byte})"/>.
    /// </summary>
    /// <remarks>
    /// This is the seed-expansion path FIPS 203 permits in §3.3 (item 1) and §7.1: the seed must originally come from
    /// an approved random bit generator, as <see cref="GenerateKeyPair"/> does. Never derive the seed from a password,
    /// a counter or any other low-entropy or attacker-influenced value.
    /// </remarks>
    /// <exception cref="ArgumentNullException"><paramref name="parameters"/> is null.</exception>
    /// <exception cref="ArgumentException"><paramref name="privateSeed"/> is not exactly 64 bytes long.</exception>
    public static MLKemKeyPair GenerateKeyPairFromSeed(MLKemParameters parameters, ReadOnlySpan<byte> privateSeed)
    {
        ArgumentNullException.ThrowIfNull(parameters);
        Guard.Length(privateSeed, MLKemKeyPair.PrivateSeedSize, nameof(privateSeed));

        byte[] ek = new byte[parameters.EncapsulationKeySize];
        byte[] dk = GC.AllocateArray<byte>(parameters.DecapsulationKeySize, pinned: true);
        byte[] seed = GC.AllocateArray<byte>(MLKemKeyPair.PrivateSeedSize, pinned: true);
        try
        {
            KeyGenInternal(parameters, privateSeed[..SeedSize], privateSeed[SeedSize..], ek, dk);
            privateSeed.CopyTo(seed);
            return new MLKemKeyPair(parameters, ek, dk, seed);
        }
        catch
        {
            CryptographicOperations.ZeroMemory(dk);
            CryptographicOperations.ZeroMemory(seed);
            throw;
        }
    }

    /// <summary>ML-KEM.Encaps (Algorithm 20) for an encoded encapsulation key.</summary>
    /// <exception cref="ArgumentNullException"><paramref name="parameters"/> is null.</exception>
    /// <exception cref="ArgumentException">Wrong destination sizes or overlapping buffers.</exception>
    /// <exception cref="CryptographicException">The key fails the type or modulus check (§7.2).</exception>
    public static void Encapsulate(MLKemParameters parameters, ReadOnlySpan<byte> encapsulationKey, Span<byte> ciphertext, Span<byte> sharedSecret)
    {
        ArgumentNullException.ThrowIfNull(parameters);
        Guard.Length(ciphertext, parameters.CiphertextSize, nameof(ciphertext));
        Guard.Length(sharedSecret, parameters.SharedSecretSize, nameof(sharedSecret));
        Guard.NoOverlap(ciphertext, sharedSecret, nameof(sharedSecret));
        Guard.NoOverlap(encapsulationKey, ciphertext, nameof(ciphertext));
        Guard.NoOverlap(encapsulationKey, sharedSecret, nameof(sharedSecret));

        Span<byte> m = stackalloc byte[SeedSize];
        try
        {
            RandomNumberGenerator.Fill(m);
            if (!TryEncapsInternal(parameters, encapsulationKey, m, sharedSecret, ciphertext))
            {
                throw new CryptographicException("The encapsulation key failed the FIPS 203 input check (Section 7.2).");
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(m);
        }
    }

    /// <summary>ML-KEM.Decaps (Algorithm 21) for an encoded decapsulation key.</summary>
    /// <remarks>A malformed but correctly sized ciphertext yields a pseudorandom key (implicit rejection), not an error.</remarks>
    /// <exception cref="ArgumentNullException"><paramref name="parameters"/> is null.</exception>
    /// <exception cref="ArgumentException">Wrong destination size or overlapping buffers.</exception>
    /// <exception cref="CryptographicException">The ciphertext or decapsulation key fails the §7.3 checks.</exception>
    public static void Decapsulate(MLKemParameters parameters, ReadOnlySpan<byte> decapsulationKey, ReadOnlySpan<byte> ciphertext, Span<byte> sharedSecret)
    {
        ArgumentNullException.ThrowIfNull(parameters);
        Guard.Length(sharedSecret, parameters.SharedSecretSize, nameof(sharedSecret));
        Guard.NoOverlap(decapsulationKey, sharedSecret, nameof(sharedSecret));
        Guard.NoOverlap(ciphertext, sharedSecret, nameof(sharedSecret));

        if (ciphertext.Length != parameters.CiphertextSize)
        {
            throw new CryptographicException("The ciphertext failed the FIPS 203 type check (Section 7.3).");
        }

        if (!MLKemCore.HasValidHash(parameters, decapsulationKey))
        {
            throw new CryptographicException("The decapsulation key failed the FIPS 203 input check (Section 7.3).");
        }

        DecapsInternal(parameters, decapsulationKey, ciphertext, sharedSecret);
    }

    /// <summary>Encapsulation key check (FIPS 203 §7.2): type (length) and modulus check.</summary>
    /// <exception cref="ArgumentNullException"><paramref name="parameters"/> is null.</exception>
    public static bool IsValidEncapsulationKey(MLKemParameters parameters, ReadOnlySpan<byte> encapsulationKey)
    {
        ArgumentNullException.ThrowIfNull(parameters);
        Span<short> tHat = stackalloc short[MLKemCore.MaxVectorLength];
        return MLKemCore.TryDecodeEncapsulationKey(parameters, encapsulationKey, tHat);
    }

    /// <summary>
    /// Decapsulation key check (FIPS 203 §7.3: type and hash check), plus the §7.2 modulus check on the embedded
    /// encapsulation key. Returns true exactly when <see cref="MLKemDecapsulationKey.ImportDecapsulationKey"/> would
    /// accept the key, so the two never disagree.
    /// </summary>
    /// <exception cref="ArgumentNullException"><paramref name="parameters"/> is null.</exception>
    public static bool IsValidDecapsulationKey(MLKemParameters parameters, ReadOnlySpan<byte> decapsulationKey)
    {
        ArgumentNullException.ThrowIfNull(parameters);
        if (!MLKemCore.HasValidHash(parameters, decapsulationKey))
        {
            return false;
        }

        int k = parameters.K;
        Span<short> tHat = stackalloc short[MLKemCore.MaxVectorLength];
        return MLKemCore.TryDecodeEncapsulationKey(parameters, decapsulationKey.Slice(384 * k, 384 * k + 32), tHat);
    }

    /// <summary>
    /// Key pair check (FIPS 203 §7.1, checks 2–4): ek check, dk check, and a pair-wise consistency test
    /// (encapsulate with a fresh m, decapsulate, compare). Use it on keys received from a third party or as a
    /// post-generation self-test.
    /// </summary>
    /// <exception cref="ArgumentNullException"><paramref name="parameters"/> is null.</exception>
    public static bool IsConsistentKeyPair(MLKemParameters parameters, ReadOnlySpan<byte> encapsulationKey, ReadOnlySpan<byte> decapsulationKey)
    {
        ArgumentNullException.ThrowIfNull(parameters);
        if (!MLKemCore.HasValidHash(parameters, decapsulationKey))
        {
            return false;
        }

        Span<byte> m = stackalloc byte[SeedSize];
        Span<byte> k1 = stackalloc byte[32];
        Span<byte> k2 = stackalloc byte[32];
        Span<byte> c = stackalloc byte[MLKemCore.MaxCiphertextSize];
        c = c[..parameters.CiphertextSize];
        try
        {
            RandomNumberGenerator.Fill(m);
            if (!TryEncapsInternal(parameters, encapsulationKey, m, k1, c))
            {
                return false;
            }

            DecapsInternal(parameters, decapsulationKey, c, k2);
            return CryptographicOperations.FixedTimeEquals(k1, k2);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(m);
            CryptographicOperations.ZeroMemory(k1);
            CryptographicOperations.ZeroMemory(k2);
        }
    }

    /// <summary>ML-KEM.KeyGen_internal (Algorithm 16). Reached by applications only through stored-seed expansion (§3.3).</summary>
    internal static void KeyGenInternal(MLKemParameters p, ReadOnlySpan<byte> d, ReadOnlySpan<byte> z, Span<byte> ek, Span<byte> dk)
    {
        Span<short> matrixT = stackalloc short[MLKemCore.MaxMatrixLength];
        Span<short> tHat = stackalloc short[MLKemCore.MaxVectorLength];
        Span<short> sHat = stackalloc short[MLKemCore.MaxVectorLength];
        int k = p.K;
        try
        {
            MLKemCore.KeyGen(p, d, z, ek, dk, matrixT[..(k * k * Field.N)], tHat[..(k * Field.N)], sHat[..(k * Field.N)]);
        }
        finally
        {
            MLKemCore.Wipe(sHat);
        }
    }

    /// <summary>ML-KEM.Encaps_internal (Algorithm 17) for an unchecked key; throws if the §7.2 check fails. Test-only.</summary>
    internal static void EncapsInternal(MLKemParameters p, ReadOnlySpan<byte> ek, ReadOnlySpan<byte> m, Span<byte> sharedSecret, Span<byte> ciphertext)
    {
        if (!TryEncapsInternal(p, ek, m, sharedSecret, ciphertext))
        {
            throw new CryptographicException("The encapsulation key failed the FIPS 203 input check (Section 7.2).");
        }
    }

    private static bool TryEncapsInternal(MLKemParameters p, ReadOnlySpan<byte> ek, ReadOnlySpan<byte> m, Span<byte> sharedSecret, Span<byte> ciphertext)
    {
        int k = p.K;
        Span<short> tHat = stackalloc short[MLKemCore.MaxVectorLength];
        tHat = tHat[..(k * Field.N)];
        if (!MLKemCore.TryDecodeEncapsulationKey(p, ek, tHat))
        {
            return false;
        }

        Span<short> matrixT = stackalloc short[MLKemCore.MaxMatrixLength];
        matrixT = matrixT[..(k * k * Field.N)];
        Span<byte> hash = stackalloc byte[32];
        KPke.ExpandMatrix(ek.Slice(384 * k, 32), k, matrixT);
        KeccakSponge.Sha3_256(ek, hash);
        MLKemCore.Encaps(p, tHat, matrixT, hash, m, sharedSecret, ciphertext);
        return true;
    }

    /// <summary>ML-KEM.Decaps_internal (Algorithm 18) over an encoded dk (caller has run the §7.3 checks).</summary>
    internal static void DecapsInternal(MLKemParameters p, ReadOnlySpan<byte> dk, ReadOnlySpan<byte> c, Span<byte> sharedSecret)
    {
        int k = p.K;
        Span<short> sHat = stackalloc short[MLKemCore.MaxVectorLength];
        Span<short> tHat = stackalloc short[MLKemCore.MaxVectorLength];
        Span<short> matrixT = stackalloc short[MLKemCore.MaxMatrixLength];
        sHat = sHat[..(k * Field.N)];
        tHat = tHat[..(k * Field.N)];
        matrixT = matrixT[..(k * k * Field.N)];

        try
        {
            ReadOnlySpan<byte> ekPke = dk.Slice(384 * k, 384 * k + 32);
            Encoding.ByteDecode12Vector(dk[..(384 * k)], k, sHat);
            Encoding.ByteDecode12Vector(ekPke, k, tHat);
            KPke.ExpandMatrix(ekPke.Slice(384 * k, 32), k, matrixT);
            MLKemCore.Decaps(p, sHat, tHat, matrixT, dk.Slice(768 * k + 32, 32), dk.Slice(768 * k + 64, 32), c, sharedSecret);
        }
        finally
        {
            MLKemCore.Wipe(sHat);
        }
    }
}
