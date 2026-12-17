using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Kems;
using Org.BouncyCastle.Crypto.Prng;
using Org.BouncyCastle.Security;
using Bc = Org.BouncyCastle.Crypto.Parameters;

namespace PostQuantum.MLKem.Tests;

/// <summary>
/// Differential tests against BouncyCastle's ML-KEM, an independent, widely deployed implementation. For each key
/// seed, both libraries must derive byte-identical keys, decapsulate each other's ciphertexts to the same shared
/// secret, and return the same implicit-rejection key for a tampered ciphertext.
/// </summary>
/// <remarks>
/// The fixed-seed theory is reproducible: every input derives from <c>System.Random</c> with a constant seed, and
/// BouncyCastle's own encapsulation randomness comes from a seeded digest generator. The random-seed fact adds fresh
/// inputs on every run and reports its seed on failure.
/// </remarks>
public sealed class BouncyCastleDifferentialTests
{
    private const int IterationsPerSet = 1000;

    public static TheoryData<string> ParameterSets() => new("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024");

    [Theory]
    [MemberData(nameof(ParameterSets))]
    public void FixedSeeds_AgreeWithBouncyCastle(string name)
    {
        RunDifferential(name, seed: 0x4D4C4B45 + name.Length, IterationsPerSet);
    }

    [Fact]
    public void RandomSeed_AgreesWithBouncyCastle_OnEveryParameterSet()
    {
        int seed = Random.Shared.Next();
        foreach (string name in new[] { "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024" })
        {
            try
            {
                RunDifferential(name, seed, iterations: 100);
            }
            catch (Exception e)
            {
                throw new InvalidOperationException($"Differential failure for {name} with random seed {seed}; rerun RunDifferential with this seed to reproduce.", e);
            }
        }
    }

    private static void RunDifferential(string name, int seed, int iterations)
    {
        var p = Ours(name);
        var bcParameters = Theirs(name);
        var random = new Random(seed);

        var bcRandom = new SecureRandom(new DigestRandomGenerator(new Sha256Digest()));
        bcRandom.SetSeed(Bytes(random, 32));

        for (int i = 0; i < iterations; i++)
        {
            byte[] keySeed = Bytes(random, 64);
            string context = $"{name}, iteration {i}, key seed {Convert.ToHexString(keySeed)}";

            // 1. Identical keys from the same 64-byte seed d ‖ z.
            using var ours = MLKemOneShot.GenerateKeyPairFromSeed(p, keySeed);
            var theirs = Bc.MLKemPrivateKeyParameters.FromSeed(bcParameters, keySeed);
            byte[] ek = ours.EncapsulationKey.ToArray();
            byte[] dk = ours.ExportDecapsulationKey();
            Assert.True(ek.AsSpan().SequenceEqual(theirs.GetPublicKeyEncoded()), $"Encapsulation keys differ: {context}");
            Assert.True(dk.AsSpan().SequenceEqual(
                theirs.WithPreferredFormat(Bc.MLKemPrivateKeyParameters.Format.EncodingOnly).GetEncoded()), $"Decapsulation keys differ: {context}");

            var decapsulator = new MLKemDecapsulator(bcParameters);
            decapsulator.Init(theirs);

            // 2. Ours encapsulates (deterministically, from m), BouncyCastle decapsulates.
            byte[] ciphertext = new byte[p.CiphertextSize];
            byte[] ourSecret = new byte[p.SharedSecretSize];
            byte[] theirSecret = new byte[p.SharedSecretSize];
            MLKemOneShot.EncapsInternal(p, ek, Bytes(random, 32), ourSecret, ciphertext);
            decapsulator.Decapsulate(ciphertext, theirSecret);
            Assert.True(ourSecret.AsSpan().SequenceEqual(theirSecret), $"BouncyCastle decapsulated our ciphertext differently: {context}");

            // 3. BouncyCastle encapsulates, ours decapsulates, through both API styles.
            var encapsulator = new MLKemEncapsulator(bcParameters);
            encapsulator.Init(new Bc.ParametersWithRandom(theirs.GetPublicKey(), bcRandom));
            byte[] theirCiphertext = new byte[encapsulator.EncapsulationLength];
            encapsulator.Encapsulate(theirCiphertext, theirSecret);

            MLKemOneShot.Decapsulate(p, dk, theirCiphertext, ourSecret);
            Assert.True(ourSecret.AsSpan().SequenceEqual(theirSecret), $"We decapsulated BouncyCastle's ciphertext differently (one-shot): {context}");
            Array.Clear(ourSecret);
            using (var key = MLKemDecapsulationKey.ImportPrivateSeed(p, keySeed))
            {
                key.Decapsulate(theirCiphertext, ourSecret);
            }
            Assert.True(ourSecret.AsSpan().SequenceEqual(theirSecret), $"We decapsulated BouncyCastle's ciphertext differently (key object): {context}");

            // 4. Implicit rejection: one flipped bit anywhere; both must return the same K̄, different from the real key.
            byte[] tampered = (byte[])theirCiphertext.Clone();
            tampered[random.Next(tampered.Length)] ^= (byte)(1 << random.Next(8));
            byte[] ourRejection = new byte[p.SharedSecretSize];
            byte[] theirRejection = new byte[p.SharedSecretSize];
            MLKemOneShot.Decapsulate(p, dk, tampered, ourRejection);
            decapsulator.Decapsulate(tampered, theirRejection);
            Assert.True(ourRejection.AsSpan().SequenceEqual(theirRejection), $"Implicit-rejection keys differ: {context}");
            Assert.False(ourRejection.AsSpan().SequenceEqual(theirSecret), $"Tampered ciphertext decapsulated to the real key: {context}");
        }
    }

    private static byte[] Bytes(Random random, int count)
    {
        byte[] bytes = new byte[count];
        random.NextBytes(bytes);
        return bytes;
    }

    private static MLKemParameters Ours(string name) => name switch
    {
        "ML-KEM-512" => MLKemParameters.MLKem512,
        "ML-KEM-768" => MLKemParameters.MLKem768,
        _ => MLKemParameters.MLKem1024,
    };

    private static Bc.MLKemParameters Theirs(string name) => name switch
    {
        "ML-KEM-512" => Bc.MLKemParameters.ml_kem_512,
        "ML-KEM-768" => Bc.MLKemParameters.ml_kem_768,
        _ => Bc.MLKemParameters.ml_kem_1024,
    };
}
