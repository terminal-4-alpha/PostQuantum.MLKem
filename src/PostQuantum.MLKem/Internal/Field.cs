using System.Runtime.CompilerServices;

namespace PostQuantum.MLKem.Internal;

/// <summary>
/// Arithmetic in ℤq, q = 3329, on signed 16-bit coefficients with Montgomery (R = 2¹⁶) and Barrett reduction.
/// Every routine is branch-free and uses no hardware division, so timing does not depend on secret values
/// (this rules out KyberSlash-style division leaks).
/// </summary>
internal static class Field
{
    /// <summary>The ML-KEM modulus q = 3329.</summary>
    public const int Q = 3329;

    /// <summary>Polynomial degree n = 256.</summary>
    public const int N = 256;

    /// <summary>q⁻¹ mod 2¹⁶ as a signed value (−3327).</summary>
    private const int QInverse = -3327;

    /// <summary>R² mod q (2³² mod q). FqMul(x, MontSquared) = x·R, i.e. converts into the Montgomery domain.</summary>
    public const short MontSquared = 1353;

    /// <summary>R²/128 mod q: scales the inverse NTT by 128⁻¹ and compensates the Montgomery factor in one multiply.</summary>
    public const short InverseNttScale = 1441;

    /// <summary>Barrett constant ⌊(2²⁶ + ⌊q/2⌋) / q⌋.</summary>
    private const int BarrettMultiplier = 20159;

    /// <summary>
    /// Montgomery reduction: for |a| &lt; q·2¹⁵ returns a·R⁻¹ mod q in (−q, q).
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static short MontgomeryReduce(int a)
    {
        short t = (short)(a * QInverse);
        return (short)((a - t * Q) >> 16);
    }

    /// <summary>Montgomery product a·b·R⁻¹ mod q, result in (−q, q).</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static short FqMul(short a, short b) => MontgomeryReduce(a * b);

    /// <summary>Barrett reduction to the centered representative in [−(q−1)/2, (q−1)/2].</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static short BarrettReduce(short a)
    {
        int t = (BarrettMultiplier * a + (1 << 25)) >> 26;
        return (short)(a - t * Q);
    }

    /// <summary>Maps any 16-bit value to its canonical representative in [0, q).</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static short Canonical(short a)
    {
        short r = BarrettReduce(a);
        return (short)(r + ((r >> 15) & Q));
    }

    /// <summary>Maps x ∈ [0, 2q) to x mod q without branching.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static int SubtractQIfNeeded(int x)
    {
        int r = x - Q;
        return r + ((r >> 31) & Q);
    }

    /// <summary>
    /// ⌊a / q⌋ for 0 ≤ a &lt; 2²⁴ in constant time: estimate with ⌊2³²/q⌋, then a branch-free correction.
    /// Exhaustively verified over the whole domain by the test suite.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static int DivQ(int a)
    {
        int t = (int)(((ulong)(uint)a * 1_290_167UL) >> 32);
        int r = a - t * Q;                       // r ∈ [0, 2q)
        return t + (((Q - 1 - r) >> 31) & 1);    // +1 iff r ≥ q
    }
}
