using System;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;

namespace PostQuantum.MLKem.Internal;

/// <summary>
/// NTT over Rq = ℤq[X]/(X²⁵⁶ + 1), ζ = 17 (FIPS 203 §4.3), with Montgomery-form twiddles and lazy reduction.
/// </summary>
/// <remarks>
/// Domain bookkeeping (identical to the CRYSTALS-Kyber reference code, which is FIPS 203 compatible):
/// <list type="bullet">
///   <item><see cref="Forward"/>: normal → NTT domain (normal scaling), output Barrett-reduced.</item>
///   <item><see cref="MultiplyAccumulate"/>: output carries a factor R⁻¹.</item>
///   <item><see cref="InverseToMont"/>: output carries a factor R, cancelling the R⁻¹ of the products.</item>
/// </list>
/// </remarks>
internal static class Ntt
{
    /// <summary>ζ^BitRev7(i)·R mod q, centered (twiddles for Algorithms 9 and 10).</summary>
    internal static readonly short[] ZetasMont = BuildTable(i => BitRev7(i));

    /// <summary>ζ^(2·BitRev7(i)+1)·R mod q, centered (moduli γ for Algorithms 11 and 12).</summary>
    internal static readonly short[] GammasMont = BuildTable(i => 2 * BitRev7(i) + 1);

    /// <summary>ζ·q⁻¹ mod 2¹⁶ for each Montgomery twiddle: lets SIMD do Montgomery with two 16-bit multiplies.</summary>
    private static readonly short[] ZetasMontQInv = Array.ConvertAll(ZetasMont, z => (short)(z * -3327));

    private const short InverseScaleQInv = unchecked((short)(Field.InverseNttScale * -3327));

    /// <summary>Forward NTT; dispatches to AVX2 when available. Bit-identical to <see cref="ForwardScalar"/>.</summary>
    public static void Forward(Span<short> r)
    {
        if (Avx2.IsSupported)
        {
            ForwardAvx2(r);
        }
        else
        {
            ForwardScalar(r);
        }
    }

    /// <summary>Inverse NTT (×R); dispatches to AVX2 when available. Bit-identical to <see cref="InverseToMontScalar"/>.</summary>
    public static void InverseToMont(Span<short> r)
    {
        if (Avx2.IsSupported)
        {
            InverseToMontAvx2(r);
        }
        else
        {
            InverseToMontScalar(r);
        }
    }

    /// <summary>
    /// AVX2 forward NTT: layers len ≥ 16 use 16-lane vectors, len = 8 uses 8-lane vectors, len 4 and 2 stay scalar.
    /// </summary>
    /// <remarks>
    /// Montgomery product per lane: lo = mullo(a, ζ·q⁻¹), hi = mulhi(a, ζ), result = hi − mulhi(lo, q). The low halves of
    /// a·ζ and lo·q are equal by construction, so this equals the scalar (a·ζ − t·q) &gt;&gt; 16 exactly.
    /// </remarks>
    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    internal static void ForwardAvx2(Span<short> r)
    {
        r = r[..Field.N]; // bounds guarantee for the unchecked vector loads below
        ref short r0 = ref MemoryMarshal.GetReference(r);
        ReadOnlySpan<short> zetas = ZetasMont;
        ReadOnlySpan<short> zetasQInv = ZetasMontQInv;
        int k = 1;

        for (int len = 128; len >= 16; len >>= 1)
        {
            for (int start = 0; start < Field.N; start += 2 * len)
            {
                Vector256<short> z = Vector256.Create(zetas[k]);
                Vector256<short> zq = Vector256.Create(zetasQInv[k]);
                k++;
                for (int j = start; j < start + len; j += 16)
                {
                    Vector256<short> lo = Vector256.LoadUnsafe(ref r0, (nuint)j);
                    Vector256<short> hi = Vector256.LoadUnsafe(ref r0, (nuint)(j + len));
                    Vector256<short> t = FqMul(hi, z, zq);
                    Avx2.Subtract(lo, t).StoreUnsafe(ref r0, (nuint)(j + len));
                    Avx2.Add(lo, t).StoreUnsafe(ref r0, (nuint)j);
                }
            }
        }

        for (int start = 0; start < Field.N; start += 16) // len = 8
        {
            Vector128<short> z = Vector128.Create(zetas[k]);
            Vector128<short> zq = Vector128.Create(zetasQInv[k]);
            k++;
            Vector128<short> lo = Vector128.LoadUnsafe(ref r0, (nuint)start);
            Vector128<short> hi = Vector128.LoadUnsafe(ref r0, (nuint)(start + 8));
            Vector128<short> t = FqMul(hi, z, zq);
            Sse2.Subtract(lo, t).StoreUnsafe(ref r0, (nuint)(start + 8));
            Sse2.Add(lo, t).StoreUnsafe(ref r0, (nuint)start);
        }

        for (int len = 4; len >= 2; len >>= 1)
        {
            for (int start = 0; start < Field.N; start += 2 * len)
            {
                short zeta = zetas[k++];
                for (int j = start; j < start + len; j++)
                {
                    short t = Field.FqMul(zeta, r[j + len]);
                    r[j + len] = (short)(r[j] - t);
                    r[j] = (short)(r[j] + t);
                }
            }
        }

        ReduceAvx2(r);
    }

    /// <summary>AVX2 inverse NTT (×R): len 2 and 4 scalar, len 8 with 8 lanes, len ≥ 16 with 16 lanes.</summary>
    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    internal static void InverseToMontAvx2(Span<short> r)
    {
        r = r[..Field.N];
        ref short r0 = ref MemoryMarshal.GetReference(r);
        ReadOnlySpan<short> zetas = ZetasMont;
        ReadOnlySpan<short> zetasQInv = ZetasMontQInv;
        int k = 127;

        for (int len = 2; len <= 4; len <<= 1)
        {
            for (int start = 0; start < Field.N; start += 2 * len)
            {
                short zeta = zetas[k--];
                for (int j = start; j < start + len; j++)
                {
                    short t = r[j];
                    r[j] = Field.BarrettReduce((short)(t + r[j + len]));
                    r[j + len] = Field.FqMul(zeta, (short)(r[j + len] - t));
                }
            }
        }

        for (int start = 0; start < Field.N; start += 16) // len = 8
        {
            Vector128<short> z = Vector128.Create(zetas[k]);
            Vector128<short> zq = Vector128.Create(zetasQInv[k]);
            k--;
            Vector128<short> lo = Vector128.LoadUnsafe(ref r0, (nuint)start);
            Vector128<short> hi = Vector128.LoadUnsafe(ref r0, (nuint)(start + 8));
            Barrett(Sse2.Add(lo, hi)).StoreUnsafe(ref r0, (nuint)start);
            FqMul(Sse2.Subtract(hi, lo), z, zq).StoreUnsafe(ref r0, (nuint)(start + 8));
        }

        for (int len = 16; len <= 128; len <<= 1)
        {
            for (int start = 0; start < Field.N; start += 2 * len)
            {
                Vector256<short> z = Vector256.Create(zetas[k]);
                Vector256<short> zq = Vector256.Create(zetasQInv[k]);
                k--;
                for (int j = start; j < start + len; j += 16)
                {
                    Vector256<short> lo = Vector256.LoadUnsafe(ref r0, (nuint)j);
                    Vector256<short> hi = Vector256.LoadUnsafe(ref r0, (nuint)(j + len));
                    Barrett(Avx2.Add(lo, hi)).StoreUnsafe(ref r0, (nuint)j);
                    FqMul(Avx2.Subtract(hi, lo), z, zq).StoreUnsafe(ref r0, (nuint)(j + len));
                }
            }
        }

        Vector256<short> f = Vector256.Create(Field.InverseNttScale);
        Vector256<short> fq = Vector256.Create(InverseScaleQInv);
        for (int j = 0; j < Field.N; j += 16)
        {
            FqMul(Vector256.LoadUnsafe(ref r0, (nuint)j), f, fq).StoreUnsafe(ref r0, (nuint)j);
        }
    }

    /// <summary>Vector Barrett reduction over a whole polynomial.</summary>
    internal static void ReduceAvx2(Span<short> r)
    {
        r = r[..Field.N];
        ref short r0 = ref MemoryMarshal.GetReference(r);
        for (int j = 0; j < Field.N; j += 16)
        {
            Barrett(Vector256.LoadUnsafe(ref r0, (nuint)j)).StoreUnsafe(ref r0, (nuint)j);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector256<short> FqMul(Vector256<short> a, Vector256<short> b, Vector256<short> bQInv)
    {
        Vector256<short> lo = Avx2.MultiplyLow(a, bQInv);
        Vector256<short> hi = Avx2.MultiplyHigh(a, b);
        return Avx2.Subtract(hi, Avx2.MultiplyHigh(lo, Vector256.Create((short)Field.Q)));
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector128<short> FqMul(Vector128<short> a, Vector128<short> b, Vector128<short> bQInv)
    {
        Vector128<short> lo = Sse2.MultiplyLow(a, bQInv);
        Vector128<short> hi = Sse2.MultiplyHigh(a, b);
        return Sse2.Subtract(hi, Sse2.MultiplyHigh(lo, Vector128.Create((short)Field.Q)));
    }

    /// <summary>
    /// Barrett: t = (mulhi(a, 20159) + 2⁹) &gt;&gt; 10 equals the scalar (20159·a + 2²⁵) &gt;&gt; 26 exactly, because
    /// ⌊⌊x⌋/n⌋ = ⌊x/n⌋ for integer n. Verified for all 65 536 inputs in the tests.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector256<short> Barrett(Vector256<short> a)
    {
        Vector256<short> t = Avx2.MultiplyHigh(a, Vector256.Create((short)20159));
        t = Avx2.ShiftRightArithmetic(Avx2.Add(t, Vector256.Create((short)512)), 10);
        return Avx2.Subtract(a, Avx2.MultiplyLow(t, Vector256.Create((short)Field.Q)));
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector128<short> Barrett(Vector128<short> a)
    {
        Vector128<short> t = Sse2.MultiplyHigh(a, Vector128.Create((short)20159));
        t = Sse2.ShiftRightArithmetic(Sse2.Add(t, Vector128.Create((short)512)), 10);
        return Sse2.Subtract(a, Sse2.MultiplyLow(t, Vector128.Create((short)Field.Q)));
    }

    /// <summary>
    /// Forward NTT (Algorithm 9) in place. Input |x| &lt; q; no reduction inside the 7 layers (growth &lt; 8q &lt; 2¹⁵),
    /// one Barrett pass at the end.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    public static void ForwardScalar(Span<short> r)
    {
        r = r[..Field.N];
        ReadOnlySpan<short> zetas = ZetasMont;
        int k = 1;
        for (int len = 128; len >= 2; len >>= 1)
        {
            for (int start = 0; start < Field.N; start += 2 * len)
            {
                short zeta = zetas[k++];
                Span<short> lo = r.Slice(start, len);
                Span<short> hi = r.Slice(start + len, len);
                for (int j = 0; j < lo.Length; j++)
                {
                    short t = Field.FqMul(zeta, hi[j]);
                    hi[j] = (short)(lo[j] - t);
                    lo[j] = (short)(lo[j] + t);
                }
            }
        }

        ReduceScalar(r);
    }

    /// <summary>
    /// Inverse NTT (Algorithm 10) in place, output multiplied by R (cancels the R⁻¹ from <see cref="MultiplyAccumulate"/>).
    /// Input |x| &lt; q; output |x| &lt; q.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    public static void InverseToMontScalar(Span<short> r)
    {
        r = r[..Field.N];
        ReadOnlySpan<short> zetas = ZetasMont;
        int k = 127;
        for (int len = 2; len <= 128; len <<= 1)
        {
            for (int start = 0; start < Field.N; start += 2 * len)
            {
                short zeta = zetas[k--];
                Span<short> lo = r.Slice(start, len);
                Span<short> hi = r.Slice(start + len, len);
                for (int j = 0; j < lo.Length; j++)
                {
                    short t = lo[j];
                    lo[j] = Field.BarrettReduce((short)(t + hi[j]));
                    hi[j] = Field.FqMul(zeta, (short)(hi[j] - t));
                }
            }
        }

        for (int j = 0; j < Field.N; j++)
        {
            r[j] = Field.FqMul(r[j], Field.InverseNttScale);
        }
    }

    /// <summary>
    /// r ← Σⱼ aⱼ ×Tq bⱼ · R⁻¹ for vectors of <paramref name="count"/> polynomials (Algorithms 11 and 12, fused).
    /// </summary>
    /// <remarks>
    /// Lazy reduction: the products of all <paramref name="count"/> terms are accumulated in 32-bit and reduced once.
    /// Bound: with |a| &lt; q and |b| ≤ q/2 every term is &lt; q²/2·2, so k ≤ 4 terms stay below q·2¹⁵ as Montgomery
    /// reduction requires. Elements of <paramref name="a"/> are <paramref name="aStride"/> polynomials apart, so a
    /// matrix column can be read in place without copying.
    /// </remarks>
    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    public static void MultiplyAccumulate(ReadOnlySpan<short> a, ReadOnlySpan<short> b, int count, int aStride, Span<short> r)
    {
        AssertLazyReductionBounds(a, b, count, aStride);
        ReadOnlySpan<short> gammas = GammasMont;
        for (int i = 0; i < 128; i++)
        {
            int acc0 = 0, acc1 = 0;
            short gamma = gammas[i];
            for (int j = 0; j < count; j++)
            {
                int ai = j * aStride * Field.N + 2 * i;
                int bi = j * Field.N + 2 * i;
                short a0 = a[ai], a1 = a[ai + 1];
                short b0 = b[bi], b1 = b[bi + 1];

                acc0 += a0 * b0 + Field.MontgomeryReduce(a1 * b1) * gamma;
                acc1 += a0 * b1 + a1 * b0;
            }

            r[2 * i] = Field.MontgomeryReduce(acc0);
            r[2 * i + 1] = Field.MontgomeryReduce(acc1);
        }
    }

    /// <summary>
    /// Debug builds only: checks the preconditions of <see cref="MultiplyAccumulate"/>'s lazy reduction, so swapped
    /// arguments (the bounds on a and b are not symmetric) or an oversized count fail loudly in tests.
    /// </summary>
    [Conditional("DEBUG")]
    private static void AssertLazyReductionBounds(ReadOnlySpan<short> a, ReadOnlySpan<short> b, int count, int aStride)
    {
        Debug.Assert(count is >= 1 and <= 4, "Lazy reduction is proven for at most 4 terms.");
        for (int j = 0; j < count; j++)
        {
            foreach (short x in a.Slice(j * aStride * Field.N, Field.N))
            {
                Debug.Assert(x > -Field.Q && x < Field.Q, "Operand a must satisfy |a| < q (matrix or t̂ side).");
            }

            foreach (short x in b.Slice(j * Field.N, Field.N))
            {
                Debug.Assert(x >= -Field.Q / 2 - 1 && x <= Field.Q / 2 + 1, "Operand b must satisfy |b| ≤ q/2 (Barrett-reduced side).");
            }
        }
    }

    /// <summary>Barrett-reduces every coefficient to the centered range.</summary>
    public static void ReduceScalar(Span<short> r)
    {
        for (int j = 0; j < r.Length; j++)
        {
            r[j] = Field.BarrettReduce(r[j]);
        }
    }

    internal static int BitRev7(int value)
    {
        int result = 0;
        for (int bit = 0; bit < 7; bit++)
        {
            result |= ((value >> bit) & 1) << (6 - bit);
        }

        return result;
    }

    private static short[] BuildTable(Func<int, int> exponentOf)
    {
        var table = new short[128];
        for (int i = 0; i < 128; i++)
        {
            long value = 1;
            for (int e = 0; e < exponentOf(i); e++)
            {
                value = value * 17 % Field.Q; // public constants: plain '%' is fine
            }

            value = (value << 16) % Field.Q;  // into Montgomery form
            table[i] = (short)(value > Field.Q / 2 ? value - Field.Q : value);
        }

        return table;
    }
}
