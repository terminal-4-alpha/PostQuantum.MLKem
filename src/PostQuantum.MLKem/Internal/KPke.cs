using System;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace PostQuantum.MLKem.Internal;

/// <summary>
/// K-PKE (FIPS 203 §5) on caller-provided, stack-allocated buffers. Internal only: §3.3 forbids stand-alone use.
/// </summary>
/// <remarks>
/// <para>Layout conventions (flat <c>short</c> spans, 256 coefficients per polynomial):</para>
/// <list type="bullet">
///   <item>Vector element i occupies <c>[i·256, (i+1)·256)</c>.</item>
///   <item>
///     The matrix is stored transposed: block (a, b) at <c>(a·k + b)·256</c> holds SampleNTT(ρ ‖ a ‖ b) = Â[b, a].
///     Encryption (Âᵀ ∘ ŷ) reads rows contiguously; key generation (Â ∘ ŝ) reads columns via a stride.
///   </item>
///   <item>t̂ and ŝ are kept canonical in [0, q) — the bound the lazy-reduction product relies on.</item>
/// </list>
/// Every secret intermediate these methods allocate lives in stack buffers that are wiped before returning
/// (FIPS 203 §3.3). Values the JIT keeps in registers or spills to its own stack slots are outside managed control.
/// </remarks>
internal static class KPke
{
    private const int N = Field.N;

    /// <summary>Expands ρ into the (transposed) matrix; public data, may be cached (FIPS 203 §3.3).</summary>
    public static void ExpandMatrix(ReadOnlySpan<byte> rho, int k, Span<short> matrixT)
    {
        for (int a = 0; a < k; a++)
        {
            for (int b = 0; b < k; b++)
            {
                Sampling.SampleNtt(rho, (byte)a, (byte)b, matrixT.Slice((a * k + b) * N, N));
            }
        }
    }

    /// <summary>K-PKE.KeyGen (Algorithm 13). Also returns the expanded matrix, t̂ and ŝ for caching.</summary>
    public static void KeyGen(
        MLKemParameters p,
        ReadOnlySpan<byte> d,
        Span<byte> ekPke,
        Span<byte> dkPke,
        Span<short> matrixT,
        Span<short> tHat,
        Span<short> sHat)
    {
        int k = p.K;
        Span<byte> rhoSigma = stackalloc byte[64];
        Span<short> e = stackalloc short[4 * N];
        e = e[..(k * N)];

        // Â ∘ ŝ depends on the secret; it is accumulated here (stack) and only the final, public t̂ = Â∘ŝ + ê is
        // written to the caller's tHat, which may live on the GC heap.
        Span<short> accumulator = stackalloc short[N];

        try
        {
            // (ρ, σ) ← G(d ‖ k): the k byte separates the parameter sets.
            ReadOnlySpan<byte> kByte = [(byte)k];
            KeccakSponge.Sha3_512(d[..32], kByte, rhoSigma);
            ReadOnlySpan<byte> rho = rhoSigma[..32];
            ReadOnlySpan<byte> sigma = rhoSigma[32..];

            ExpandMatrix(rho, k, matrixT);

            for (int i = 0; i < k; i++)
            {
                Sampling.SampleCbd(sigma, (byte)i, p.Eta1, sHat.Slice(i * N, N));
                Sampling.SampleCbd(sigma, (byte)(k + i), p.Eta1, e.Slice(i * N, N));
            }

            for (int i = 0; i < k; i++)
            {
                Ntt.Forward(sHat.Slice(i * N, N));
                Ntt.Forward(e.Slice(i * N, N));
            }

            for (int i = 0; i < k; i++)
            {
                // t̂ᵢ = Σⱼ Â[i, j] ∘ ŝⱼ; Â[i, j] sits at block (j, i) → start i·N, stride k.
                Span<short> ti = tHat.Slice(i * N, N);
                Ntt.MultiplyAccumulate(matrixT[(i * N)..], sHat, k, k, accumulator);

                ReadOnlySpan<short> ei = e.Slice(i * N, N);
                for (int c = 0; c < N; c++)
                {
                    short tMont = Field.FqMul(accumulator[c], Field.MontSquared); // undo the R⁻¹ of the product
                    ti[c] = Field.Canonical((short)(tMont + ei[c]));
                }
            }

            for (int c = 0; c < k * N; c++)
            {
                sHat[c] = Field.Canonical(sHat[c]);
            }

            Encoding.ByteEncode12Vector(tHat, k, ekPke);
            rho.CopyTo(ekPke.Slice(384 * k, 32));
            Encoding.ByteEncode12Vector(sHat, k, dkPke);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(rhoSigma);
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(e));
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(accumulator));
        }
    }

    /// <summary>K-PKE.Encrypt (Algorithm 14) with pre-decoded t̂ and pre-expanded matrix.</summary>
    public static void Encrypt(
        MLKemParameters p,
        ReadOnlySpan<short> tHat,
        ReadOnlySpan<short> matrixT,
        ReadOnlySpan<byte> m,
        ReadOnlySpan<byte> r,
        Span<byte> c)
    {
        int k = p.K;
        int c1Size = 32 * p.Du;

        Span<short> yHat = stackalloc short[4 * N];
        yHat = yHat[..(k * N)];
        Span<short> acc = stackalloc short[N];
        Span<short> noise = stackalloc short[N];
        Span<short> mu = stackalloc short[N];

        try
        {
            // ŷ ← NTT(y), y ~ CBD_η1(PRF(r, 0..k−1))
            for (int i = 0; i < k; i++)
            {
                Span<short> yi = yHat.Slice(i * N, N);
                Sampling.SampleCbd(r, (byte)i, p.Eta1, yi);
                Ntt.Forward(yi);
            }

            // uᵢ ← NTT⁻¹((Âᵀ ∘ ŷ)ᵢ) + e1ᵢ, e1ᵢ ~ CBD_η2(PRF(r, k+i)); then compress and encode row by row.
            for (int i = 0; i < k; i++)
            {
                Ntt.MultiplyAccumulate(matrixT[(i * k * N)..], yHat, k, 1, acc);
                Ntt.InverseToMont(acc);
                Sampling.SampleCbd(r, (byte)(k + i), p.Eta2, noise);
                for (int j = 0; j < N; j++)
                {
                    acc[j] = (short)(acc[j] + noise[j]);
                }

                Encoding.Compress(acc, p.Du);
                Encoding.ByteEncode(acc, p.Du, c.Slice(c1Size * i, c1Size));
            }

            // v ← NTT⁻¹(t̂ᵀ ∘ ŷ) + e2 + μ, e2 ~ CBD_η2(PRF(r, 2k))
            Ntt.MultiplyAccumulate(tHat, yHat, k, 1, acc);
            Ntt.InverseToMont(acc);
            Sampling.SampleCbd(r, (byte)(2 * k), p.Eta2, noise);
            Encoding.MessageToPolynomial(m, mu);
            for (int j = 0; j < N; j++)
            {
                acc[j] = (short)(acc[j] + noise[j] + mu[j]);
            }

            Encoding.Compress(acc, p.Dv);
            Encoding.ByteEncode(acc, p.Dv, c.Slice(c1Size * k, 32 * p.Dv));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(yHat));
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(acc));
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(noise));
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(mu));
        }
    }

    /// <summary>K-PKE.Decrypt (Algorithm 15) with pre-decoded ŝ (canonical).</summary>
    public static void Decrypt(MLKemParameters p, ReadOnlySpan<short> sHat, ReadOnlySpan<byte> c, Span<byte> m)
    {
        int k = p.K;
        int c1Size = 32 * p.Du;

        Span<short> uHat = stackalloc short[4 * N];
        uHat = uHat[..(k * N)];
        Span<short> w = stackalloc short[N];
        Span<short> vPrime = stackalloc short[N];

        try
        {
            for (int i = 0; i < k; i++)
            {
                Span<short> ui = uHat.Slice(i * N, N);
                Encoding.ByteDecode(c.Slice(c1Size * i, c1Size), p.Du, ui);
                Encoding.Decompress(ui, p.Du);
                Ntt.Forward(ui);
            }

            Encoding.ByteDecode(c.Slice(c1Size * k, 32 * p.Dv), p.Dv, vPrime);
            Encoding.Decompress(vPrime, p.Dv);

            // w ← v′ − NTT⁻¹(ŝᵀ ∘ NTT(u′))
            Ntt.MultiplyAccumulate(sHat, uHat, k, 1, w);
            Ntt.InverseToMont(w);
            for (int j = 0; j < N; j++)
            {
                w[j] = (short)(vPrime[j] - w[j]);
            }

            Encoding.PolynomialToMessage(w, m);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(uHat));
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(w));
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(vPrime));
        }
    }
}
