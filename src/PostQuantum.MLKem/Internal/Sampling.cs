using System;
using System.Buffers.Binary;
using System.Security.Cryptography;

namespace PostQuantum.MLKem.Internal;

/// <summary>Sampling (FIPS 203 §4.2.2) and the PRF of eq. 4.3.</summary>
internal static class Sampling
{
    /// <summary>
    /// SampleNTT (Algorithm 7): rejection-samples Â[i, j] ∈ Tq from SHAKE128(ρ ‖ j ‖ i) into [0, q).
    /// </summary>
    /// <remarks>
    /// Variable-time by design, but it only touches the public seed ρ. Squeezing a whole 168-byte block at a time
    /// is equivalent to the 3-byte squeezes of the pseudocode (FIPS 203 §4.1). The loop is unbounded, as
    /// Appendix B recommends.
    /// </remarks>
    public static void SampleNtt(ReadOnlySpan<byte> rho, byte j, byte i, Span<short> aHat)
    {
        var xof = KeccakSponge.Shake128();
        xof.Absorb(rho[..32]);
        ReadOnlySpan<byte> indices = [j, i];
        xof.Absorb(indices);

        Span<byte> block = stackalloc byte[KeccakSponge.Shake128Rate];
        int count = 0;
        while (count < Field.N)
        {
            xof.Squeeze(block);
            for (int offset = 0; offset < block.Length && count < Field.N; offset += 3)
            {
                int d1 = block[offset] | ((block[offset + 1] & 0x0F) << 8);
                int d2 = (block[offset + 1] >> 4) | (block[offset + 2] << 4);

                if (d1 < Field.Q)
                {
                    aHat[count++] = (short)d1;
                }

                if (d2 < Field.Q && count < Field.N)
                {
                    aHat[count++] = (short)d2;
                }
            }
        }
    }

    /// <summary>
    /// Fills <paramref name="f"/> with SamplePolyCBD_η(PRF_η(<paramref name="seed"/>, <paramref name="nonce"/>))
    /// (Algorithm 8 + eq. 4.3). Output coefficients are centered in [−η, η]. Branch-free, word-parallel bit counting.
    /// </summary>
    public static void SampleCbd(ReadOnlySpan<byte> seed, byte nonce, int eta, Span<short> f)
    {
        Span<byte> buffer = stackalloc byte[64 * 3];
        try
        {
            Span<byte> prf = buffer[..(64 * eta)];
            ReadOnlySpan<byte> nonceBytes = [nonce];
            KeccakSponge.Shake256(seed[..32], nonceBytes, prf);

            if (eta == 2)
            {
                Cbd2(prf, f);
            }
            else
            {
                Cbd3(prf, f);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
        }
    }

    /// <summary>η = 2: each 32-bit word yields 8 coefficients (4 bits each: a₀+a₁ − (b₀+b₁)).</summary>
    private static void Cbd2(ReadOnlySpan<byte> bytes, Span<short> f)
    {
        for (int i = 0; i < Field.N / 8; i++)
        {
            uint t = BinaryPrimitives.ReadUInt32LittleEndian(bytes.Slice(4 * i, 4));
            uint d = (t & 0x55555555u) + ((t >> 1) & 0x55555555u);
            for (int j = 0; j < 8; j++)
            {
                int a = (int)((d >> (4 * j)) & 0x3);
                int b = (int)((d >> (4 * j + 2)) & 0x3);
                f[8 * i + j] = (short)(a - b);
            }
        }
    }

    /// <summary>η = 3: each 24-bit group yields 4 coefficients (6 bits each).</summary>
    private static void Cbd3(ReadOnlySpan<byte> bytes, Span<short> f)
    {
        for (int i = 0; i < Field.N / 4; i++)
        {
            uint t = bytes[3 * i] | ((uint)bytes[3 * i + 1] << 8) | ((uint)bytes[3 * i + 2] << 16);
            uint d = (t & 0x00249249u) + ((t >> 1) & 0x00249249u) + ((t >> 2) & 0x00249249u);
            for (int j = 0; j < 4; j++)
            {
                int a = (int)((d >> (6 * j)) & 0x7);
                int b = (int)((d >> (6 * j + 3)) & 0x7);
                f[4 * i + j] = (short)(a - b);
            }
        }
    }
}
