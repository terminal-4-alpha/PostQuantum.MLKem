using BenchmarkDotNet.Attributes;
using PostQuantum.MLKem.Internal;

/// <summary>Cost of the building blocks, to see where KEM time goes.</summary>
[MemoryDiagnoser]
public class ComponentBenchmarks
{
    private readonly byte[] _seed = new byte[32];
    private readonly short[] _poly = new short[256];
    private readonly short[] _acc = new short[256];
    private readonly byte[] _prfOut = new byte[128];
    private readonly byte[] _ek = new byte[1184];
    private readonly byte[] _hash = new byte[32];

    [Benchmark(Description = "SampleNTT x1 (SHAKE128)")]
    public void SampleNtt() => Sampling.SampleNtt(_seed, 0, 0, _poly);

    [Benchmark(Description = "PRF+CBD x1 (SHAKE256, 128 B)")]
    public void Prf() => Sampling.SampleCbd(_seed, 0, 2, _poly);

    [Benchmark(Description = "NTT forward x1")]
    public void NttForward() => Ntt.Forward(_poly);

    [Benchmark(Description = "NTT inverse x1")]
    public void NttInverse() => Ntt.InverseToMont(_poly);

    [Benchmark(Description = "MultiplyAccumulate x1")]
    public void BaseMul() => Ntt.MultiplyAccumulate(_poly, _poly, 1, 1, _acc);

    [Benchmark(Description = "SHA3-256(ek) 1184 B")]
    public void HashEk() => KeccakSponge.Sha3_256(_ek, _hash);
}
