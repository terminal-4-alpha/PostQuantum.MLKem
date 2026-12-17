using System.Runtime.InteropServices;
using System.Security.Cryptography;
using PostQuantum.MLKem.Internal;

namespace PostQuantum.MLKem.Tests;

/// <summary>
/// Building blocks: Keccak against the platform SHA-3, and the optimized field/NTT/encoding/sampling code
/// against the literal FIPS 203 transcription in <see cref="SpecOracle"/>.
/// </summary>
public sealed class PrimitiveTests
{
    private const int Q = Field.Q;
    private const int R = 1 << 16;

    public static TheoryData<int> MessageLengths => new() { 0, 1, 33, 71, 72, 135, 136, 137, 167, 168, 169, 336, 500, 1088 };

    // ── Keccak ──────────────────────────────────────────────────────────────

    [Theory]
    [MemberData(nameof(MessageLengths))]
    public void Sha3_MatchesPlatformImplementation(int length)
    {
        Assert.SkipUnless(SHA3_256.IsSupported && SHA3_512.IsSupported, "Platform SHA-3 unavailable.");
        byte[] input = RandomNumberGenerator.GetBytes(length);
        int split = length / 3;

        byte[] ours256 = new byte[32];
        byte[] ours512 = new byte[64];
        KeccakSponge.Sha3_256(input, ours256);
        KeccakSponge.Sha3_512(input.AsSpan(0, split), input.AsSpan(split), ours512); // two-part absorb

        Assert.Equal(SHA3_256.HashData(input), ours256);
        Assert.Equal(SHA3_512.HashData(input), ours512);
    }

    [Theory]
    [MemberData(nameof(MessageLengths))]
    public void Shake_IncrementalSqueeze_MatchesPlatformOneShot(int length)
    {
        Assert.SkipUnless(Shake128.IsSupported && Shake256.IsSupported, "Platform SHAKE unavailable.");
        byte[] input = RandomNumberGenerator.GetBytes(length);
        const int outputLength = 168 * 3 + 17;

        var shake128 = KeccakSponge.Shake128();
        foreach (byte[] piece in input.Chunk(50)) // uneven absorb pieces crossing block boundaries
        {
            shake128.Absorb(piece);
        }

        byte[] ours128 = new byte[outputLength];
        int offset = 0;
        foreach (int chunk in new[] { 3, 165, 1, 168, 100, outputLength - 437 })
        {
            shake128.Squeeze(ours128.AsSpan(offset, chunk));
            offset += chunk;
        }

        byte[] ours256 = new byte[outputLength];
        KeccakSponge.Shake256(input, ReadOnlySpan<byte>.Empty, ours256);

        Assert.Equal(Shake128.HashData(input, outputLength), ours128);
        Assert.Equal(Shake256.HashData(input, outputLength), ours256);
    }

    // ── Field arithmetic ────────────────────────────────────────────────────

    [Fact]
    public void DivQ_IsExactOverEntireDomain()
    {
        for (int a = 0; a < 1 << 24; a++)
        {
            if (Field.DivQ(a) != a / Q)
            {
                Assert.Fail($"DivQ({a}) = {Field.DivQ(a)}, expected {a / Q}");
            }
        }
    }

    [Fact]
    public void MontgomeryReduce_IsCorrectOverItsWholeInputRange()
    {
        // Contract: |a| < q·2¹⁵ ⇒ result ≡ a·R⁻¹ (mod q) and |result| < q.
        const int rInverse = 169; // 2¹⁶·169 ≡ 1 (mod 3329)
        Assert.Equal(1, (long)R * rInverse % Q);
        for (int a = -(Q << 15) + 1; a < Q << 15; a++)
        {
            int r = Field.MontgomeryReduce(a);
            if (Math.Abs(r) >= Q || SpecOracle.Mod(r - (long)a * rInverse) != 0)
            {
                Assert.Fail($"MontgomeryReduce({a}) = {r}");
            }
        }
    }

    [Fact]
    public void BarrettReduce_AndCanonical_AreCorrectForEveryShort()
    {
        for (int a = short.MinValue; a <= short.MaxValue; a++)
        {
            short centered = Field.BarrettReduce((short)a);
            short canonical = Field.Canonical((short)a);
            Assert.InRange(centered, -(Q - 1) / 2, (Q - 1) / 2);
            Assert.Equal(SpecOracle.Mod(a), SpecOracle.Mod(centered));
            Assert.Equal(SpecOracle.Mod(a), canonical);
        }
    }

    // ── NTT ─────────────────────────────────────────────────────────────────

    [Fact]
    public void ZetaTables_MatchFips203AppendixA()
    {
        // Copied verbatim from FIPS 203 Appendix A (negative values are representatives modulo q).
        int[] zetas = [1, 1729, 2580, 3289, 2642, 630, 1897, 848, 1062, 1919, 193, 797, 2786, 3260, 569, 1746, 296, 2447, 1339, 1476, 3046, 56, 2240, 1333, 1426, 2094, 535, 2882, 2393, 2879, 1974, 821, 289, 331, 3253, 1756, 1197, 2304, 2277, 2055, 650, 1977, 2513, 632, 2865, 33, 1320, 1915, 2319, 1435, 807, 452, 1438, 2868, 1534, 2402, 2647, 2617, 1481, 648, 2474, 3110, 1227, 910, 17, 2761, 583, 2649, 1637, 723, 2288, 1100, 1409, 2662, 3281, 233, 756, 2156, 3015, 3050, 1703, 1651, 2789, 1789, 1847, 952, 1461, 2687, 939, 2308, 2437, 2388, 733, 2337, 268, 641, 1584, 2298, 2037, 3220, 375, 2549, 2090, 1645, 1063, 319, 2773, 757, 2099, 561, 2466, 2594, 2804, 1092, 403, 1026, 1143, 2150, 2775, 886, 1722, 1212, 1874, 1029, 2110, 2935, 885, 2154];
        int[] gammas = [17, -17, 2761, -2761, 583, -583, 2649, -2649, 1637, -1637, 723, -723, 2288, -2288, 1100, -1100, 1409, -1409, 2662, -2662, 3281, -3281, 233, -233, 756, -756, 2156, -2156, 3015, -3015, 3050, -3050, 1703, -1703, 1651, -1651, 2789, -2789, 1789, -1789, 1847, -1847, 952, -952, 1461, -1461, 2687, -2687, 939, -939, 2308, -2308, 2437, -2437, 2388, -2388, 733, -733, 2337, -2337, 268, -268, 641, -641, 1584, -1584, 2298, -2298, 2037, -2037, 3220, -3220, 375, -375, 2549, -2549, 2090, -2090, 1645, -1645, 1063, -1063, 319, -319, 2773, -2773, 757, -757, 2099, -2099, 561, -561, 2466, -2466, 2594, -2594, 2804, -2804, 1092, -1092, 403, -403, 1026, -1026, 1143, -1143, 2150, -2150, 2775, -2775, 886, -886, 1722, -1722, 1212, -1212, 1874, -1874, 1029, -1029, 2110, -2110, 2935, -2935, 885, -885, 2154, -2154];

        Assert.Equal(zetas, SpecOracle.Zetas);
        Assert.Equal(gammas.Select(x => SpecOracle.Mod(x)), SpecOracle.Gammas);

        // The library stores them in Montgomery form (×R mod q).
        Assert.Equal(zetas.Select(x => SpecOracle.Mod((long)x * R)), Ntt.ZetasMont.Select(x => SpecOracle.Mod(x)));
        Assert.Equal(gammas.Select(x => SpecOracle.Mod((long)x * R)), Ntt.GammasMont.Select(x => SpecOracle.Mod(x)));
    }

    [Fact]
    public void ForwardNtt_MatchesSpec()
    {
        for (int trial = 0; trial < 50; trial++)
        {
            int[] f = RandomCentered(Q - 1); // any |x| < q is allowed as input
            short[] fast = f.Select(x => (short)x).ToArray();
            Ntt.Forward(fast);
            Assert.Equal(SpecOracle.Ntt(f.Select(x => SpecOracle.Mod(x)).ToArray()), fast.Select(x => SpecOracle.Mod(x)));
        }
    }

    [Fact]
    public void MultiplyAccumulate_ThenInverse_MatchesSpecForVectorsOfFour()
    {
        // Worst case for lazy reduction: k = 4, a ∈ [0, q), b reduced (as produced by Forward).
        const int k = 4;
        int[][] a = Enumerable.Range(0, k).Select(_ => RandomCanonical()).ToArray();
        int[][] b = Enumerable.Range(0, k).Select(_ => RandomCanonical()).ToArray();

        int[] expectedHat = new int[256];
        for (int j = 0; j < k; j++)
        {
            int[] prod = SpecOracle.MultiplyNtts(a[j], b[j]);
            expectedHat = expectedHat.Zip(prod, (x, y) => SpecOracle.Mod(x + y)).ToArray();
        }

        int[] expected = SpecOracle.InverseNtt(expectedHat);

        short[] aFlat = a.SelectMany(p => p).Select(x => (short)x).ToArray();
        short[] bFlat = b.SelectMany(p => p).Select(x => Field.BarrettReduce((short)x)).ToArray();
        short[] r = new short[256];
        Ntt.MultiplyAccumulate(aFlat, bFlat, k, 1, r);
        Ntt.InverseToMont(r);

        Assert.Equal(expected, r.Select(x => SpecOracle.Mod(x)));
    }

    [Fact]
    public void NttPipeline_MatchesSchoolbookNegacyclicProduct()
    {
        int[] f = RandomCanonical();
        int[] g = RandomCanonical();

        long[] schoolbook = new long[256];
        for (int i = 0; i < 256; i++)
        {
            for (int j = 0; j < 256; j++)
            {
                long product = (long)f[i] * g[j];
                if (i + j >= 256)
                {
                    schoolbook[i + j - 256] -= product; // X²⁵⁶ = −1
                }
                else
                {
                    schoolbook[i + j] += product;
                }
            }
        }

        short[] fHat = f.Select(x => (short)x).ToArray();
        short[] gHat = g.Select(x => (short)x).ToArray();
        Ntt.Forward(fHat);
        Ntt.Forward(gHat);
        short[] fCanonical = fHat.Select(Field.Canonical).ToArray();
        short[] h = new short[256];
        Ntt.MultiplyAccumulate(fCanonical, gHat, 1, 1, h);
        Ntt.InverseToMont(h);

        Assert.Equal(schoolbook.Select(SpecOracle.Mod), h.Select(x => SpecOracle.Mod(x)));
    }

    // ── Encoding and compression ────────────────────────────────────────────

    [Theory]
    [InlineData(1)]
    [InlineData(4)]
    [InlineData(5)]
    [InlineData(10)]
    [InlineData(11)]
    public void CompressAndDecompress_MatchSpecForEveryElement(int d)
    {
        for (int start = 0; start < Q; start += 256)
        {
            short[] f = Enumerable.Range(start, 256).Select(x => (short)Math.Min(x, Q - 1)).ToArray();
            int[] expected = f.Select(x => SpecOracle.Compress(x, d)).ToArray();

            // Compress must also accept centered / negative representatives.
            short[] centered = f.Select(x => (short)(x > Q / 2 ? x - Q : x)).ToArray();
            Encoding.Compress(centered, d);
            Assert.Equal(expected, centered.Select(x => (int)x));

            Encoding.Decompress(centered, d);
            Assert.Equal(expected.Select(y => SpecOracle.Decompress(y, d)), centered.Select(x => (int)x));
        }
    }

    [Theory]
    [InlineData(1)]
    [InlineData(4)]
    [InlineData(5)]
    [InlineData(10)]
    [InlineData(11)]
    [InlineData(12)]
    public void ByteEncode_MatchesSpecBitOrder_AndRoundTrips(int d)
    {
        int modulus = d == 12 ? Q : 1 << d;
        short[] f = Enumerable.Range(0, 256).Select(_ => (short)RandomNumberGenerator.GetInt32(modulus)).ToArray();
        byte[] bytes = new byte[32 * d];
        Encoding.ByteEncode(f, d, bytes);

        // Algorithm 5: bit i·d + j of the stream is bit j of F[i], bytes LSB first.
        for (int i = 0; i < 256; i++)
        {
            for (int j = 0; j < d; j++)
            {
                int bit = i * d + j;
                Assert.Equal((f[i] >> j) & 1, (bytes[bit >> 3] >> (bit & 7)) & 1);
            }
        }

        short[] back = new short[256];
        Encoding.ByteDecode(bytes, d, back);
        Assert.Equal(f, back);
    }

    [Fact]
    public void ByteDecode12_ReducesOutOfRangeValuesModuloQ()
    {
        byte[] bytes = new byte[384];
        bytes[0] = 0xFF;
        bytes[1] = 0x0F; // first coefficient = 4095
        short[] f = new short[256];

        Encoding.ByteDecode(bytes, 12, f);

        Assert.Equal(4095 - Q, f[0]);
    }

    [Fact]
    public void MessageEncoding_MatchesCompress1AndDecompress1()
    {
        byte[] m = RandomNumberGenerator.GetBytes(32);
        short[] mu = new short[256];
        Encoding.MessageToPolynomial(m, mu);
        for (int i = 0; i < 256; i++)
        {
            Assert.Equal(SpecOracle.Decompress((m[i >> 3] >> (i & 7)) & 1, 1), mu[i]);
        }

        short[] w = RandomCentered(3000).Select(x => (short)x).ToArray();
        byte[] decoded = new byte[32];
        Encoding.PolynomialToMessage(w, decoded);
        for (int i = 0; i < 256; i++)
        {
            Assert.Equal(SpecOracle.Compress(SpecOracle.Mod(w[i]), 1), (decoded[i >> 3] >> (i & 7)) & 1);
        }
    }

    // ── Sampling ────────────────────────────────────────────────────────────

    [Fact]
    public void SampleNtt_MatchesSpecAlgorithm7()
    {
        // Oracle uses the *platform* SHAKE128 (independent of our Keccak) and 3-byte reads as in the pseudocode.
        Assert.SkipUnless(Shake128.IsSupported, "Platform SHAKE128 unavailable.");
        for (int trial = 0; trial < 50; trial++)
        {
            byte[] rho = RandomNumberGenerator.GetBytes(32);
            byte j = (byte)RandomNumberGenerator.GetInt32(4), i = (byte)RandomNumberGenerator.GetInt32(4);
            byte[] xof = Shake128.HashData([.. rho, j, i], 168 * 12); // ~4 blocks needed on average

            short[] fast = new short[256];
            Sampling.SampleNtt(rho, j, i, fast);

            Assert.Equal(SpecOracle.SampleNtt(xof), fast.Select(x => (int)x));
        }
    }

    [Theory]
    [InlineData(2)]
    [InlineData(3)]
    public void SampleCbd_MatchesSpecAlgorithm8(int eta)
    {
        byte[] seed = RandomNumberGenerator.GetBytes(32);
        for (byte nonce = 0; nonce < 8; nonce++)
        {
            byte[] prf = new byte[64 * eta];
            KeccakSponge.Shake256(seed, [nonce], prf);

            short[] fast = new short[256];
            Sampling.SampleCbd(seed, nonce, eta, fast);

            Assert.Equal(SpecOracle.SamplePolyCbd(prf, eta), fast.Select(x => SpecOracle.Mod(x)));
            Assert.All(fast, x => Assert.InRange(x, -eta, eta));
        }
    }

    // ── Constant-time select ────────────────────────────────────────────────

    [Fact]
    public void ConstantTimeSelect_PicksTheRightSource()
    {
        byte[] a = RandomNumberGenerator.GetBytes(32);
        byte[] b = RandomNumberGenerator.GetBytes(32);
        byte[] dest = new byte[32];

        MLKemCore.ConstantTimeSelect(true, a, b, dest);
        Assert.Equal(a, dest);
        MLKemCore.ConstantTimeSelect(false, a, b, dest);
        Assert.Equal(b, dest);
    }

    private static int[] RandomCanonical() => Enumerable.Range(0, 256).Select(_ => RandomNumberGenerator.GetInt32(Q)).ToArray();

    private static int[] RandomCentered(int bound) =>
        Enumerable.Range(0, 256).Select(_ => RandomNumberGenerator.GetInt32(-bound, bound + 1)).ToArray();
}

/// <summary>The AVX2 NTT must be bit-for-bit identical to the scalar NTT (not merely congruent).</summary>
public sealed class SimdEquivalenceTests
{
    [Fact]
    public void Avx2Forward_IsBitIdenticalToScalar()
    {
        Assert.SkipUnless(System.Runtime.Intrinsics.X86.Avx2.IsSupported, "AVX2 not available.");
        foreach (short[] input in Inputs())
        {
            short[] scalar = (short[])input.Clone();
            short[] vector = (short[])input.Clone();
            Ntt.ForwardScalar(scalar);
            Ntt.ForwardAvx2(vector);
            Assert.Equal(scalar, vector);
        }
    }

    [Fact]
    public void Avx2Inverse_IsBitIdenticalToScalar()
    {
        Assert.SkipUnless(System.Runtime.Intrinsics.X86.Avx2.IsSupported, "AVX2 not available.");
        foreach (short[] input in Inputs())
        {
            short[] scalar = (short[])input.Clone();
            short[] vector = (short[])input.Clone();
            Ntt.InverseToMontScalar(scalar);
            Ntt.InverseToMontAvx2(vector);
            Assert.Equal(scalar, vector);
        }
    }

    [Fact]
    public void Avx2Barrett_IsBitIdenticalToScalar_ForEveryShort()
    {
        Assert.SkipUnless(System.Runtime.Intrinsics.X86.Avx2.IsSupported, "AVX2 not available.");
        for (int start = short.MinValue; start <= short.MaxValue; start += 256)
        {
            short[] block = Enumerable.Range(start, 256).Select(x => (short)x).ToArray();
            short[] scalar = block.Select(Field.BarrettReduce).ToArray();
            Ntt.ReduceAvx2(block);
            Assert.Equal(scalar, block);
        }
    }

    private static IEnumerable<short[]> Inputs()
    {
        const int bound = Field.Q - 1; // allowed input range |x| < q
        yield return Enumerable.Repeat((short)bound, 256).ToArray();
        yield return Enumerable.Repeat((short)-bound, 256).ToArray();
        yield return Enumerable.Range(0, 256).Select(i => (short)(i % 2 == 0 ? bound : -bound)).ToArray();
        for (int t = 0; t < 200; t++)
        {
            yield return Enumerable.Range(0, 256).Select(_ => (short)RandomNumberGenerator.GetInt32(-bound, bound + 1)).ToArray();
        }
    }
}
