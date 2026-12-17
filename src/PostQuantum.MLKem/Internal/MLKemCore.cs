using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace PostQuantum.MLKem.Internal;

/// <summary>
/// ML-KEM internal algorithms (FIPS 203 §6) over expanded key material. Allocation-free.
/// </summary>
internal static class MLKemCore
{
    /// <summary>Largest k·k·256 matrix (ML-KEM-1024), in coefficients.</summary>
    public const int MaxMatrixLength = 4 * 4 * Field.N;

    /// <summary>Largest k·256 vector, in coefficients.</summary>
    public const int MaxVectorLength = 4 * Field.N;

    /// <summary>Largest ciphertext (ML-KEM-1024), in bytes.</summary>
    public const int MaxCiphertextSize = 1568;

    /// <summary>ML-KEM.KeyGen_internal (Algorithm 16); also returns expanded matrix, t̂ and ŝ.</summary>
    public static void KeyGen(
        MLKemParameters p,
        ReadOnlySpan<byte> d,
        ReadOnlySpan<byte> z,
        Span<byte> ek,
        Span<byte> dk,
        Span<short> matrixT,
        Span<short> tHat,
        Span<short> sHat)
    {
        int k = p.K;
        KPke.KeyGen(p, d, ek, dk[..(384 * k)], matrixT, tHat, sHat);

        // dk ← dkPKE ‖ ek ‖ H(ek) ‖ z
        ek.CopyTo(dk.Slice(384 * k, ek.Length));
        KeccakSponge.Sha3_256(ek, dk.Slice(768 * k + 32, 32));
        z[..32].CopyTo(dk.Slice(768 * k + 64, 32));
    }

    /// <summary>ML-KEM.Encaps_internal (Algorithm 17) with pre-validated, pre-expanded ek.</summary>
    public static void Encaps(
        MLKemParameters p,
        ReadOnlySpan<short> tHat,
        ReadOnlySpan<short> matrixT,
        ReadOnlySpan<byte> hashOfEk,
        ReadOnlySpan<byte> m,
        Span<byte> sharedSecret,
        Span<byte> ciphertext)
    {
        Span<byte> kr = stackalloc byte[64];
        try
        {
            KeccakSponge.Sha3_512(m[..32], hashOfEk, kr);        // (K, r) ← G(m ‖ H(ek))
            KPke.Encrypt(p, tHat, matrixT, m, kr[32..], ciphertext);
            kr[..32].CopyTo(sharedSecret);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kr);
        }
    }

    /// <summary>
    /// ML-KEM.Decaps_internal (Algorithm 18) with implicit rejection, over expanded key material.
    /// The reject flag never leaves this method and is never branched on.
    /// </summary>
    [MethodImpl(MethodImplOptions.NoInlining)]
    public static void Decaps(
        MLKemParameters p,
        ReadOnlySpan<short> sHat,
        ReadOnlySpan<short> tHat,
        ReadOnlySpan<short> matrixT,
        ReadOnlySpan<byte> hashOfEk,
        ReadOnlySpan<byte> z,
        ReadOnlySpan<byte> c,
        Span<byte> sharedSecret)
    {
        Span<byte> mPrime = stackalloc byte[32];
        Span<byte> kr = stackalloc byte[64];      // K′ ‖ r′
        Span<byte> kBar = stackalloc byte[32];
        Span<byte> cPrime = stackalloc byte[MaxCiphertextSize];
        cPrime = cPrime[..c.Length];

        try
        {
            KPke.Decrypt(p, sHat, c, mPrime);                         // m′
            KeccakSponge.Sha3_512(mPrime, hashOfEk, kr);              // (K′, r′) ← G(m′ ‖ h)
            KeccakSponge.Shake256(z[..32], c, kBar);                  // K̄ ← J(z ‖ c)
            KPke.Encrypt(p, tHat, matrixT, mPrime, kr[32..], cPrime); // c′

            ConstantTimeSelect(CryptographicOperations.FixedTimeEquals(c, cPrime), kr[..32], kBar, sharedSecret);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(mPrime);
            CryptographicOperations.ZeroMemory(kr);
            CryptographicOperations.ZeroMemory(kBar);
            CryptographicOperations.ZeroMemory(cPrime);
        }
    }

    /// <summary>
    /// The FIPS 203 §7.2 modulus check fused with decoding: decodes t̂ from ek and returns whether
    /// ByteEncode12(ByteDecode12(ek[0:384k])) == ek[0:384k]. Public data, so early exit is fine.
    /// </summary>
    public static bool TryDecodeEncapsulationKey(MLKemParameters p, ReadOnlySpan<byte> ek, Span<short> tHat)
    {
        if (ek.Length != p.EncapsulationKeySize)
        {
            return false;
        }

        Span<byte> reencoded = stackalloc byte[384];
        for (int i = 0; i < p.K; i++)
        {
            ReadOnlySpan<byte> chunk = ek.Slice(384 * i, 384);
            Span<short> poly = tHat.Slice(i * Field.N, Field.N);
            Encoding.ByteDecode(chunk, 12, poly);
            Encoding.ByteEncode(poly, 12, reencoded);
            if (!chunk.SequenceEqual(reencoded))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>The FIPS 203 §7.3 hash check: H(dk[384k : 768k+32]) == dk[768k+32 : 768k+64].</summary>
    public static bool HasValidHash(MLKemParameters p, ReadOnlySpan<byte> dk)
    {
        if (dk.Length != p.DecapsulationKeySize)
        {
            return false;
        }

        int k = p.K;
        Span<byte> hash = stackalloc byte[32];
        KeccakSponge.Sha3_256(dk.Slice(384 * k, 384 * k + 32), hash);
        return CryptographicOperations.FixedTimeEquals(hash, dk.Slice(768 * k + 32, 32));
    }

    /// <summary>destination ← condition ? whenTrue : whenFalse, without a data-dependent branch.</summary>
    [MethodImpl(MethodImplOptions.NoInlining)]
    internal static void ConstantTimeSelect(bool condition, ReadOnlySpan<byte> whenTrue, ReadOnlySpan<byte> whenFalse, Span<byte> destination)
    {
        // bool → 0/1 by bit-cast (no compare/jump), then 0/1 → 0x00/0xFF by negation.
        byte mask = (byte)-Unsafe.BitCast<bool, byte>(condition);
        for (int i = 0; i < destination.Length; i++)
        {
            destination[i] = (byte)((whenTrue[i] & mask) | (whenFalse[i] & ~mask));
        }
    }

    /// <summary>Wipes a coefficient buffer.</summary>
    public static void Wipe(Span<short> buffer) => CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(buffer));
}
