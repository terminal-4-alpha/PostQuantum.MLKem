namespace PostQuantum.MLKem.Tests;

/// <summary>
/// Literal transcriptions of the FIPS 203 pseudocode (plain integers, no Montgomery, no lazy reduction).
/// Slow and obviously correct: the optimized library is tested against it.
/// </summary>
internal static class SpecOracle
{
    public const int Q = 3329;

    public static int[] Zetas { get; } = Enumerable.Range(0, 128).Select(i => ModPow(17, BitRev7(i))).ToArray();

    public static int[] Gammas { get; } = Enumerable.Range(0, 128).Select(i => ModPow(17, 2 * BitRev7(i) + 1)).ToArray();

    /// <summary>Algorithm 9.</summary>
    public static int[] Ntt(int[] f)
    {
        int[] r = (int[])f.Clone();
        int i = 1;
        for (int len = 128; len >= 2; len /= 2)
        {
            for (int start = 0; start < 256; start += 2 * len)
            {
                int zeta = Zetas[i++];
                for (int j = start; j < start + len; j++)
                {
                    int t = zeta * r[j + len] % Q;
                    r[j + len] = Mod(r[j] - t);
                    r[j] = Mod(r[j] + t);
                }
            }
        }

        return r;
    }

    /// <summary>Algorithm 10.</summary>
    public static int[] InverseNtt(int[] f)
    {
        int[] r = (int[])f.Clone();
        int i = 127;
        for (int len = 2; len <= 128; len *= 2)
        {
            for (int start = 0; start < 256; start += 2 * len)
            {
                int zeta = Zetas[i--];
                for (int j = start; j < start + len; j++)
                {
                    int t = r[j];
                    r[j] = Mod(t + r[j + len]);
                    r[j + len] = Mod(zeta * Mod(r[j + len] - t));
                }
            }
        }

        return r.Select(x => x * 3303 % Q).ToArray();
    }

    /// <summary>Algorithms 11 and 12.</summary>
    public static int[] MultiplyNtts(int[] f, int[] g)
    {
        int[] h = new int[256];
        for (int i = 0; i < 128; i++)
        {
            int a0 = f[2 * i], a1 = f[2 * i + 1], b0 = g[2 * i], b1 = g[2 * i + 1];
            h[2 * i] = Mod(a0 * b0 + Mod(a1 * b1) * Gammas[i]);
            h[2 * i + 1] = Mod(a0 * b1 + a1 * b0);
        }

        return h;
    }

    /// <summary>Algorithm 7, reading the XOF output 3 bytes at a time exactly as the pseudocode does.</summary>
    public static int[] SampleNtt(byte[] xofOutput)
    {
        int[] a = new int[256];
        int j = 0, pos = 0;
        while (j < 256)
        {
            byte[] c = xofOutput[pos..(pos + 3)];
            pos += 3;
            int d1 = c[0] + 256 * (c[1] % 16);
            int d2 = c[1] / 16 + 16 * c[2];
            if (d1 < Q)
            {
                a[j++] = d1;
            }

            if (d2 < Q && j < 256)
            {
                a[j++] = d2;
            }
        }

        return a;
    }

    /// <summary>Algorithm 8 on raw PRF bytes.</summary>
    public static int[] SamplePolyCbd(byte[] bytes, int eta)
    {
        int Bit(int index) => (bytes[index >> 3] >> (index & 7)) & 1;
        int[] f = new int[256];
        for (int i = 0; i < 256; i++)
        {
            int x = 0, y = 0;
            for (int j = 0; j < eta; j++)
            {
                x += Bit(2 * i * eta + j);
                y += Bit(2 * i * eta + eta + j);
            }

            f[i] = Mod(x - y);
        }

        return f;
    }

    /// <summary>⌈x·n/m⌋ with round-half-up (FIPS 203 §2.3).</summary>
    public static int RoundDiv(long numerator, long denominator) => (int)((2 * numerator + denominator) / (2 * denominator));

    public static int Compress(int x, int d) => RoundDiv((long)x << d, Q) % (1 << d);

    public static int Decompress(int y, int d) => RoundDiv((long)Q * y, 1L << d);

    public static int Mod(long x) => (int)(((x % Q) + Q) % Q);

    public static int BitRev7(int v)
    {
        int r = 0;
        for (int b = 0; b < 7; b++)
        {
            r |= ((v >> b) & 1) << (6 - b);
        }

        return r;
    }

    private static int ModPow(int value, int exponent)
    {
        long r = 1;
        for (int e = 0; e < exponent; e++)
        {
            r = r * value % Q;
        }

        return (int)r;
    }
}
