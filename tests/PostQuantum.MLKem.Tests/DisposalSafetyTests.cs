using System.Reflection;
using System.Security.Cryptography;
using PostQuantum.MLKem.Internal;

namespace PostQuantum.MLKem.Tests;

/// <summary>
/// Disposal must never let an in-flight operation see wiped secrets: with z = 0 the implicit-rejection key
/// J(z ‖ c) becomes computable by anyone who knows c.
/// </summary>
public sealed class DisposalSafetyTests
{
    [Fact]
    public void WipedKeyMaterial_WouldYieldAnAttackerComputableSecret()
    {
        // Documents *why* the race matters: decapsulating with ŝ = 0 and z = 0 returns SHAKE256(0³² ‖ c).
        MLKemParameters p = MLKemParameters.MLKem768;
        using var key = MLKemDecapsulationKey.Generate(p);
        key.EncapsulationKey.Encapsulate(out byte[] ct, out _);

        short[] zeroS = new short[p.K * Field.N];
        byte[] zeroZ = new byte[32];
        byte[] result = new byte[32];
        MLKemCore.Decaps(p, zeroS, key.EncapsulationKey.THat, key.EncapsulationKey.MatrixT, key.EncapsulationKey.Hash, zeroZ, ct, result);

        byte[] attackerGuess = new byte[32];
        KeccakSponge.Shake256(zeroZ, ct, attackerGuess);
        Assert.Equal(attackerGuess, result);
    }

    [Fact]
    public async Task DisposeRacingDecapsulate_NeverReturnsAWrongSecret()
    {
        // Each round: several threads decapsulate in a loop while the key is disposed underneath them.
        // Every call must either return the correct secret or throw ObjectDisposedException.
        MLKemParameters p = MLKemParameters.MLKem512;
        int wrong = 0, completed = 0, refused = 0;

        for (int round = 0; round < 300; round++)
        {
            var key = MLKemDecapsulationKey.Generate(p);
            key.EncapsulationKey.Encapsulate(out byte[] ct, out byte[] expected);
            using var start = new Barrier(5);

            CancellationToken token = TestContext.Current.CancellationToken;
            var workers = Enumerable.Range(0, 4).Select(_ => Task.Run(() =>
            {
                byte[] secret = new byte[32];
                start.SignalAndWait();
                for (int i = 0; i < 50; i++)
                {
                    try
                    {
                        key.Decapsulate(ct, secret);
                        Interlocked.Increment(ref completed);
                        if (!secret.AsSpan().SequenceEqual(expected))
                        {
                            Interlocked.Increment(ref wrong);
                        }
                    }
                    catch (ObjectDisposedException)
                    {
                        Interlocked.Increment(ref refused);
                        return;
                    }
                }
            }, token)).ToArray();

            start.SignalAndWait(token);
            Thread.SpinWait(Random.Shared.Next(0, 20_000));
            key.Dispose();
            await Task.WhenAll(workers);
        }

        Assert.True(completed > 0 && refused > 0, $"race not exercised (completed={completed}, refused={refused})");
        Assert.Equal(0, wrong);
    }

    [Fact]
    public void Dispose_ZeroesEverySecretBuffer_OfDecapsulationKey()
    {
        var key = MLKemDecapsulationKey.Generate(MLKemParameters.MLKem768);
        Array[] secrets = SecretFields(key);
        Assert.All(secrets, a => Assert.Contains(AsBytes(a), b => b != 0)); // non-zero while alive

        key.Dispose();

        Assert.All(secrets, a => Assert.All(AsBytes(a), b => Assert.Equal(0, b)));
    }

    [Fact]
    public void Dispose_ZeroesDecapsulationKey_OfKeyPair()
    {
        var pair = MLKemReference.GenerateKeyPair(MLKemParameters.MLKem768);
        byte[] dk = (byte[])typeof(MLKemKeyPair).GetField("_decapsulationKey", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(pair)!;

        pair.Dispose();

        Assert.All(dk, b => Assert.Equal(0, b));
    }

    private static Array[] SecretFields(MLKemDecapsulationKey key) =>
        new[] { "_sHat", "_z", "_seed" }
            .Select(name => (Array)typeof(MLKemDecapsulationKey).GetField(name, BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(key)!)
            .ToArray();

    private static byte[] AsBytes(Array a) => a switch
    {
        byte[] b => b,
        short[] s => System.Runtime.InteropServices.MemoryMarshal.AsBytes(s.AsSpan()).ToArray(),
        _ => throw new InvalidOperationException(),
    };
}
