using System;
using System.Runtime.CompilerServices;

namespace PostQuantum.MLKem.Internal;

/// <summary>
/// ByteEncode/ByteDecode (Algorithms 5–6) and Compress/Decompress (eq. 4.7–4.8) on 16-bit coefficients.
/// </summary>
/// <remarks>
/// Bit packing uses a 64-bit accumulator. Loop trip counts depend only on the public width d, never on
/// coefficient values, so packing secret data (e.g. the re-encrypted c′ during decapsulation) is constant-time.
/// </remarks>
internal static class Encoding
{
    /// <summary>ByteEncode_d: 256 values of d bits (already in range) → 32·d bytes, LSB first.</summary>
    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    public static void ByteEncode(ReadOnlySpan<short> f, int d, Span<byte> output)
    {
        output = output[..(32 * d)];
        ulong accumulator = 0;
        int bits = 0, o = 0;
        uint mask = (1u << d) - 1;
        for (int i = 0; i < Field.N; i++)
        {
            accumulator |= (ulong)((uint)f[i] & mask) << bits;
            bits += d;
            while (bits >= 8)
            {
                output[o++] = (byte)accumulator;
                accumulator >>= 8;
                bits -= 8;
            }
        }
    }

    /// <summary>
    /// ByteDecode_d: 32·d bytes → 256 values of d bits. For d = 12 the result is reduced mod q, exactly as
    /// FIPS 203 Algorithm 6 specifies (values 3329…4095 wrap around).
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    public static void ByteDecode(ReadOnlySpan<byte> input, int d, Span<short> f)
    {
        input = input[..(32 * d)];
        ulong accumulator = 0;
        int bits = 0, o = 0;
        uint mask = (1u << d) - 1;
        for (int i = 0; i < Field.N; i++)
        {
            while (bits < d)
            {
                accumulator |= (ulong)input[o++] << bits;
                bits += 8;
            }

            int value = (int)(accumulator & mask);
            accumulator >>= d;
            bits -= d;
            f[i] = (short)(d == 12 ? Field.SubtractQIfNeeded(value) : value); // d is public
        }
    }

    /// <summary>ByteEncode12 of a vector of canonical polynomials (ek / dk serialization).</summary>
    public static void ByteEncode12Vector(ReadOnlySpan<short> vector, int k, Span<byte> output)
    {
        for (int i = 0; i < k; i++)
        {
            ByteEncode(vector.Slice(i * Field.N, Field.N), 12, output.Slice(384 * i, 384));
        }
    }

    /// <summary>ByteDecode12 of a vector (each coefficient reduced mod q).</summary>
    public static void ByteDecode12Vector(ReadOnlySpan<byte> input, int k, Span<short> vector)
    {
        for (int i = 0; i < k; i++)
        {
            ByteDecode(input.Slice(384 * i, 384), 12, vector.Slice(i * Field.N, Field.N));
        }
    }

    /// <summary>
    /// Compress_d (eq. 4.7) in place: x ↦ ⌈(2^d/q)·x⌋ mod 2^d. Accepts any 16-bit input (canonicalized first);
    /// uses a constant-time division (no KyberSlash leak).
    /// </summary>
    public static void Compress(Span<short> f, int d)
    {
        int mask = (1 << d) - 1;
        for (int i = 0; i < Field.N; i++)
        {
            int x = Field.Canonical(f[i]);
            f[i] = (short)(Field.DivQ((x << d) + Field.Q / 2) & mask);
        }
    }

    /// <summary>Decompress_d (eq. 4.8) in place: y ↦ ⌈(q/2^d)·y⌋ = ⌊(q·y + 2^(d−1)) / 2^d⌋.</summary>
    public static void Decompress(Span<short> f, int d)
    {
        int half = 1 << (d - 1);
        for (int i = 0; i < Field.N; i++)
        {
            f[i] = (short)((Field.Q * f[i] + half) >> d);
        }
    }

    /// <summary>μ ← Decompress1(ByteDecode1(m)): bit b ↦ b·⌈q/2⌋ = b·1665, branch-free.</summary>
    public static void MessageToPolynomial(ReadOnlySpan<byte> m, Span<short> mu)
    {
        for (int i = 0; i < 32; i++)
        {
            for (int j = 0; j < 8; j++)
            {
                int mask = -((m[i] >> j) & 1);
                mu[8 * i + j] = (short)(mask & ((Field.Q + 1) / 2));
            }
        }
    }

    /// <summary>m ← ByteEncode1(Compress1(w)), branch-free.</summary>
    public static void PolynomialToMessage(ReadOnlySpan<short> w, Span<byte> m)
    {
        for (int i = 0; i < 32; i++)
        {
            int b = 0;
            for (int j = 0; j < 8; j++)
            {
                int x = Field.Canonical(w[8 * i + j]);
                b |= (Field.DivQ((x << 1) + Field.Q / 2) & 1) << j;
            }

            m[i] = (byte)b;
        }
    }
}
