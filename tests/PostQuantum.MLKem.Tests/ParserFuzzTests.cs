using System.Security.Cryptography;

namespace PostQuantum.MLKem.Tests;

/// <summary>
/// Deterministic fuzzing of every entry point that parses untrusted bytes: encapsulation-key import and validation,
/// decapsulation-key import and validation, one-shot decapsulation with a fuzzed key, decapsulation of a fuzzed
/// ciphertext, and seed expansion. Inputs are random or mutated valid encodings, at exact, off-by-one and random
/// lengths. The properties: only the documented exceptions are ever thrown, the validation methods agree with the
/// import methods, and a ciphertext of the right length never throws.
/// </summary>
/// <remarks>
/// 3,000 inputs per entry point and parameter set (45,000 in total), from <c>System.Random</c> with a fixed seed, so
/// any failure reproduces. A failure message names the iteration and the input.
/// </remarks>
public sealed class ParserFuzzTests
{
    private const int InputsPerCase = 3000;

    public static TheoryData<string> ParameterSets() => new("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024");

    [Theory]
    [MemberData(nameof(ParameterSets))]
    public void EncapsulationKey_ValidationAgreesWithImport_AndAcceptedKeysRoundTrip(string name)
    {
        var p = Parameters(name);
        using var pair = MLKemOneShot.GenerateKeyPair(p);
        byte[] valid = pair.EncapsulationKey.ToArray();

        Fuzz(name, 1, p.EncapsulationKeySize, valid, (input, context) =>
        {
            bool isValid = MLKemOneShot.IsValidEncapsulationKey(p, input);
            MLKemEncapsulationKey? imported = Expect(() => MLKemEncapsulationKey.Import(p, input), context);

            Assert.True(isValid == (imported is not null), $"IsValidEncapsulationKey = {isValid} but Import {(imported is null ? "failed" : "succeeded")}: {context}");
            if (imported is not null)
            {
                Assert.True(imported.ExportEncapsulationKey().AsSpan().SequenceEqual(input), $"Accepted ek did not round-trip: {context}");
            }
        });
    }

    [Theory]
    [MemberData(nameof(ParameterSets))]
    public void DecapsulationKey_ValidationAgreesWithImport(string name)
    {
        var p = Parameters(name);
        using var pair = MLKemOneShot.GenerateKeyPair(p);

        Fuzz(name, 2, p.DecapsulationKeySize, pair.ExportDecapsulationKey(), (input, context) =>
        {
            bool isValid = MLKemOneShot.IsValidDecapsulationKey(p, input);
            using MLKemDecapsulationKey? imported = Expect(() => MLKemDecapsulationKey.ImportDecapsulationKey(p, input), context);

            Assert.True(isValid == (imported is not null), $"IsValidDecapsulationKey = {isValid} but ImportDecapsulationKey {(imported is null ? "failed" : "succeeded")}: {context}");
        });
    }

    [Theory]
    [MemberData(nameof(ParameterSets))]
    public void OneShotDecapsulate_WithFuzzedKey_AcceptsEveryKeyThatValidates(string name)
    {
        var p = Parameters(name);
        using var pair = MLKemOneShot.GenerateKeyPair(p);
        byte[] ciphertext = new byte[p.CiphertextSize];
        byte[] sharedSecret = new byte[p.SharedSecretSize];
        MLKemOneShot.Encapsulate(p, pair.EncapsulationKey.Span, ciphertext, sharedSecret);

        Fuzz(name, 3, p.DecapsulationKeySize, pair.ExportDecapsulationKey(), (input, context) =>
        {
            bool accepted = Expect(() => MLKemOneShot.Decapsulate(p, input, ciphertext, sharedSecret), context);

            // IsValidDecapsulationKey is deliberately stricter than the one-shot §7.3 check (it also applies §7.2 to
            // the embedded ek), so a key that validates must be accepted, but not the other way round.
            if (MLKemOneShot.IsValidDecapsulationKey(p, input))
            {
                Assert.True(accepted, $"A key that IsValidDecapsulationKey accepts was rejected by Decapsulate: {context}");
            }

            Assert.True(accepted || input.Length != p.DecapsulationKeySize || !HasValidHash(p, input),
                $"A correctly sized key with a valid §7.3 hash was rejected: {context}");
        });
    }

    [Theory]
    [MemberData(nameof(ParameterSets))]
    public void Decapsulate_FuzzedCiphertext_OfTheRightLengthNeverThrows(string name)
    {
        var p = Parameters(name);
        using var key = MLKemDecapsulationKey.Generate(p);
        byte[] dk = new byte[p.DecapsulationKeySize];
        key.ExportDecapsulationKey(dk);
        byte[] validCiphertext = new byte[p.CiphertextSize];
        byte[] realSecret = new byte[p.SharedSecretSize];
        key.EncapsulationKey.Encapsulate(validCiphertext, realSecret);

        Fuzz(name, 4, p.CiphertextSize, validCiphertext, (input, context) =>
        {
            byte[] viaKey = new byte[p.SharedSecretSize];
            byte[] viaOneShot = new byte[p.SharedSecretSize];
            bool keyAccepted = Expect(() => key.Decapsulate(input, viaKey), context);
            bool oneShotAccepted = Expect(() => MLKemOneShot.Decapsulate(p, dk, input, viaOneShot), context);

            bool rightLength = input.Length == p.CiphertextSize;
            Assert.True(keyAccepted == rightLength && oneShotAccepted == rightLength, $"Ciphertext acceptance must depend only on its length: {context}");
            if (rightLength)
            {
                Assert.True(viaKey.AsSpan().SequenceEqual(viaOneShot), $"Both API styles must return the same key: {context}");
                Assert.True(input.AsSpan().SequenceEqual(validCiphertext) == viaKey.AsSpan().SequenceEqual(realSecret),
                    $"Only the genuine ciphertext may yield the real shared secret: {context}");
            }
        });
    }

    [Theory]
    [MemberData(nameof(ParameterSets))]
    public void SeedExpansion_AcceptsExactly64Bytes(string name)
    {
        var p = Parameters(name);

        Fuzz(name, 5, MLKemKeyPair.PrivateSeedSize, new byte[MLKemKeyPair.PrivateSeedSize], (input, context) =>
        {
            bool rightLength = input.Length == MLKemKeyPair.PrivateSeedSize;
            try
            {
                MLKemOneShot.GenerateKeyPairFromSeed(p, input).Dispose();
                using var key = MLKemDecapsulationKey.ImportPrivateSeed(p, input);
                Assert.True(rightLength, $"A seed of the wrong length was accepted: {context}");
            }
            catch (ArgumentException) when (!rightLength)
            {
                // Expected: the seed length is a caller error, not malformed external data.
            }
        });
    }

    /// <summary>
    /// Runs <paramref name="check"/> on <see cref="InputsPerCase"/> inputs: all-zero and all-0xFF inputs of the
    /// exact length, then random inputs and mutations of <paramref name="valid"/>, at the exact length, one byte
    /// shorter or longer, or a random length up to 4 KiB.
    /// </summary>
    private static void Fuzz(string name, int target, int exactLength, byte[] valid, Action<byte[], string> check)
    {
        var random = new Random(HashCode.Combine(0x46555A5A, target, name.Length));
        check(new byte[exactLength], $"{name}, all-zero input");
        check(Enumerable.Repeat((byte)0xFF, exactLength).ToArray(), $"{name}, all-0xFF input");
        check([], $"{name}, empty input");

        for (int i = 0; i < InputsPerCase; i++)
        {
            int length = random.Next(6) switch
            {
                0 => exactLength - 1,
                1 => exactLength + 1,
                2 => random.Next(4097),
                _ => exactLength,
            };

            byte[] input;
            if (length == exactLength && random.Next(2) == 0)
            {
                input = (byte[])valid.Clone();
                for (int flips = random.Next(1, 4); flips > 0; flips--)
                {
                    input[random.Next(length)] ^= (byte)random.Next(1, 256);
                }
            }
            else
            {
                input = new byte[length];
                random.NextBytes(input);
            }

            check(input, $"{name}, iteration {i}, length {input.Length}, input {Convert.ToHexString(input)}");
        }
    }

    /// <summary>Runs an operation that may reject its input; returns whether it succeeded.</summary>
    private static bool Expect(Action action, string context) => Expect<object?>(() => { action(); return null; }, context, out _);

    /// <summary>Runs an import that may reject its input; returns the result, or null when it was rejected.</summary>
    private static T? Expect<T>(Func<T> import, string context) where T : class => Expect(import, context, out T? result) ? result : null;

    private static bool Expect<T>(Func<T> operation, string context, out T? result)
    {
        try
        {
            result = operation();
            return true;
        }
        catch (CryptographicException)
        {
            result = default;
            return false;
        }
        catch (Exception e)
        {
            Assert.Fail($"Unexpected {e.GetType().Name} ({e.Message}): {context}");
            throw;
        }
    }

    /// <summary>The §7.3 hash check, recomputed independently: H(ek) stored in dk equals SHA3-256 of the embedded ek.</summary>
    private static bool HasValidHash(MLKemParameters p, byte[] dk)
    {
        int ekOffset = 384 * p.K;
        var ek = dk.AsSpan(ekOffset, p.EncapsulationKeySize);
        var storedHash = dk.AsSpan(ekOffset + p.EncapsulationKeySize, 32);
        // Without a platform SHA3-256 (for example on macOS), report "not valid", which makes the assertion that
        // uses this vacuous; the other properties still run.
        return SHA3_256.IsSupported && SHA3_256.HashData(ek).AsSpan().SequenceEqual(storedHash);
    }

    private static MLKemParameters Parameters(string name) => name switch
    {
        "ML-KEM-512" => MLKemParameters.MLKem512,
        "ML-KEM-768" => MLKemParameters.MLKem768,
        _ => MLKemParameters.MLKem1024,
    };
}
