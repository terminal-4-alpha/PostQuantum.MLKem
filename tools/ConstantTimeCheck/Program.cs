using System.Diagnostics;
using System.Security.Cryptography;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Console;
using PostQuantum.MLKem;

// ─────────────────────────────────────────────────────────────────────────────────────────────────
// Constant-time evidence for CI; see docs/CONSTANT-TIME.md.
//
//   ConstantTimeCheck exercise [iterations]        every public operation, to drive the JIT through its tiers
//   ConstantTimeCheck timing   [samples per class] dudect-style timing test of ML-KEM-768 decapsulation
//
// Exit codes: 0 = pass or no evidence of leakage, 1 = leak suspected, 2 = usage error.
// ─────────────────────────────────────────────────────────────────────────────────────────────────

using ILoggerFactory loggerFactory = LoggerFactory.Create(builder => builder.AddSimpleConsole(options =>
{
    options.SingleLine = true;
    options.ColorBehavior = LoggerColorBehavior.Disabled;
}));
ILogger logger = loggerFactory.CreateLogger("ConstantTimeCheck");

string mode = args.Length > 0 ? args[0] : "exercise";
int count = args.Length > 1 && int.TryParse(args[1], out int n) && n > 0 ? n : 0;
return mode switch
{
    "exercise" => Exercise.Run(logger, count > 0 ? count : 300),
    "timing" => Timing.Run(logger, count > 0 ? count : 200_000),
    _ => Usage(logger),
};

static int Usage(ILogger logger)
{
    logger.LogError("Usage: ConstantTimeCheck exercise [iterations] | timing [samples per class]");
    return 2;
}

/// <summary>Runs every secret-handling operation on every parameter set, valid and tampered inputs alike.</summary>
internal static class Exercise
{
    public static int Run(ILogger logger, int iterations)
    {
        var sets = new[] { MLKemParameters.MLKem512, MLKemParameters.MLKem768, MLKemParameters.MLKem1024 };
        foreach (MLKemParameters p in sets)
        {
            byte[] ciphertext = new byte[p.CiphertextSize];
            byte[] secret = new byte[p.SharedSecretSize];
            byte[] dk = new byte[p.DecapsulationKeySize];
            byte[] seed = new byte[MLKemKeyPair.PrivateSeedSize];
            for (int i = 0; i < iterations; i++)
            {
                using MLKemDecapsulationKey key = MLKemDecapsulationKey.Generate(p);
                key.EncapsulationKey.Encapsulate(ciphertext, secret);
                key.Decapsulate(ciphertext, secret);
                ciphertext[i % ciphertext.Length] ^= 1; // implicit-rejection path
                key.Decapsulate(ciphertext, secret);

                key.ExportDecapsulationKey(dk);
                key.TryExportPrivateSeed(seed);
                using (MLKemDecapsulationKey restored = MLKemDecapsulationKey.ImportPrivateSeed(p, seed))
                using (MLKemDecapsulationKey imported = MLKemDecapsulationKey.ImportDecapsulationKey(p, dk))
                {
                    imported.Decapsulate(ciphertext, secret);
                }

                byte[] ek = key.EncapsulationKey.ExportEncapsulationKey();
                MLKemOneShot.Encapsulate(p, ek, ciphertext, secret);
                MLKemOneShot.Decapsulate(p, dk, ciphertext, secret);
                _ = MLKemOneShot.IsValidDecapsulationKey(p, dk) && MLKemOneShot.IsValidEncapsulationKey(p, ek);
                using MLKemKeyPair pair = MLKemOneShot.GenerateKeyPairFromSeed(p, seed);
                _ = MLKemOneShot.IsConsistentKeyPair(p, pair.EncapsulationKey.Span, dk);
            }

            CryptographicOperations.ZeroMemory(dk);
            CryptographicOperations.ZeroMemory(seed);
            CryptographicOperations.ZeroMemory(secret);
        }

        logger.LogInformation("Exercised every operation {Iterations} times per parameter set.", iterations);
        return 0;
    }
}

/// <summary>
/// Fixed-versus-random timing test (Reparaz, Balasch and Verbauwhede, "Dude, is my code constant time?", 2017) on
/// ML-KEM-768 decapsulation: class 0 is one valid ciphertext, class 1 fresh tampered ciphertexts (the implicit-rejection
/// path). Classes are interleaved at random; Welch's t-test on raw timings and on timings cropped at several
/// percentiles. |t| above 4.5 is the conventional threshold for suspected leakage.
/// </summary>
internal static class Timing
{
    private const double Threshold = 4.5;

    public static int Run(ILogger logger, int samplesPerClass)
    {
        MLKemParameters p = MLKemParameters.MLKem768;
        using MLKemDecapsulationKey key = MLKemDecapsulationKey.Generate(p);
        byte[] valid = new byte[p.CiphertextSize];
        byte[] scratch = new byte[p.SharedSecretSize];
        key.EncapsulationKey.Encapsulate(valid, scratch);

        int total = 2 * samplesPerClass;
        byte[] classes = new byte[total];
        for (int i = 0; i < total; i++)
        {
            classes[i] = (byte)(i & 1);
        }

        RandomNumberGenerator.Shuffle(classes.AsSpan());

        // Both classes cycle through pools of the same size and layout (copies of the valid ciphertext; distinct
        // tampered ciphertexts), so the classes differ only in content, not in memory access: a single cache-hot array
        // for class 0 would itself produce a timing difference. Memory stays bounded (about 11 MB per class) for any
        // sample count, and nothing is copied inside the measured region.
        int poolSize = Math.Min(samplesPerClass, 10_000);
        byte[][] validPool = new byte[poolSize][];
        byte[][] tamperedPool = new byte[poolSize][];
        for (int i = 0; i < poolSize; i++)
        {
            validPool[i] = (byte[])valid.Clone();
            byte[] tampered = (byte[])valid.Clone();
            tampered[RandomNumberGenerator.GetInt32(tampered.Length)] ^= (byte)RandomNumberGenerator.GetInt32(1, 256);
            tamperedPool[i] = tampered;
        }

        byte[][] inputs = new byte[total][];
        for (int i = 0, next0 = 0, next1 = 0; i < total; i++)
        {
            inputs[i] = classes[i] == 0 ? validPool[next0++ % poolSize] : tamperedPool[next1++ % poolSize];
        }

        for (int i = 0; i < 50_000; i++)
        {
            key.Decapsulate(inputs[i % total], scratch); // reach optimized (Tier-1) code before measuring
        }

        long[] ticks = new long[total];
        for (int i = 0; i < total; i++)
        {
            long start = Stopwatch.GetTimestamp();
            key.Decapsulate(inputs[i], scratch);
            ticks[i] = Stopwatch.GetTimestamp() - start;
        }

        logger.LogInformation("ML-KEM-768 decapsulation, valid (fixed) vs tampered (random) ciphertexts, {Samples} samples per class, {Frequency} ticks/s",
            samplesPerClass, Stopwatch.Frequency);
        double worst = 0;
        foreach (double crop in new[] { 1.0, 0.99, 0.9, 0.5 })
        {
            long limit = Percentile(ticks, crop);
            var a = new List<double>();
            var b = new List<double>();
            for (int i = 0; i < total; i++)
            {
                if (ticks[i] <= limit)
                {
                    (classes[i] == 0 ? a : b).Add(ticks[i]);
                }
            }

            double t = Math.Abs(Welch(a, b));
            worst = Math.Max(worst, t);
            logger.LogInformation("crop p{Crop:0.#}: n0={N0} mean0={Mean0:0.0} n1={N1} mean1={Mean1:0.0} |t|={T:0.00}",
                crop * 100, a.Count, a.Average(), b.Count, b.Average(), t);
        }

        if (worst > Threshold)
        {
            logger.LogError("Leak suspected: max |t| = {T:0.00} > {Threshold}. Re-run on a quiet machine before concluding.", worst, Threshold);
            return 1;
        }

        logger.LogInformation("No evidence of leakage: max |t| = {T:0.00} <= {Threshold}. This is not a proof of constant time.", worst, Threshold);
        return 0;
    }

    private static long Percentile(long[] values, double fraction)
    {
        long[] sorted = (long[])values.Clone();
        Array.Sort(sorted);
        return sorted[Math.Min(sorted.Length - 1, (int)(fraction * (sorted.Length - 1)))];
    }

    private static double Welch(List<double> a, List<double> b)
    {
        double meanA = a.Average();
        double meanB = b.Average();
        double varA = a.Sum(x => (x - meanA) * (x - meanA)) / (a.Count - 1);
        double varB = b.Sum(x => (x - meanB) * (x - meanB)) / (b.Count - 1);
        return (meanA - meanB) / Math.Sqrt(varA / a.Count + varB / b.Count);
    }
}
