using BenchmarkDotNet.Attributes;
using BenchmarkDotNet.Running;
using PostQuantum.MLKem;

BenchmarkSwitcher.FromAssembly(typeof(KemBenchmarks).Assembly).Run(args);

/// <summary>End-to-end KEM operations through the public API (comparable across versions).</summary>
[MemoryDiagnoser]
public class KemBenchmarks
{
    private MLKemParameters _p = null!;
    private MLKemKeyPair _keys = null!;
    private byte[] _ciphertext = null!;
    private byte[] _dk = null!;
    private byte[] _secret = null!;
    private byte[] _ctOut = null!;
    private MLKemDecapsulationKey _dkObject = null!;
    private MLKemEncapsulationKey _ekObject = null!;

    [Params("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024")]
    public string Set { get; set; } = "ML-KEM-768";

    [GlobalSetup]
    public void Setup()
    {
        _p = Set switch
        {
            "ML-KEM-512" => MLKemParameters.MLKem512,
            "ML-KEM-768" => MLKemParameters.MLKem768,
            _ => MLKemParameters.MLKem1024,
        };
        _keys = MLKemOneShot.GenerateKeyPair(_p);
        _ciphertext = new byte[_p.CiphertextSize];
        _ctOut = new byte[_p.CiphertextSize];
        _secret = new byte[32];
        MLKemOneShot.Encapsulate(_p, _keys.EncapsulationKey.Span, _ciphertext, _secret);
        _dk = _keys.ExportDecapsulationKey();
        _dkObject = MLKemDecapsulationKey.ImportDecapsulationKey(_p, _dk);
        _ekObject = MLKemEncapsulationKey.Import(_p, _keys.EncapsulationKey.Span);
    }

    [Benchmark]
    public void KeyGen()
    {
        using MLKemKeyPair k = MLKemOneShot.GenerateKeyPair(_p);
    }

    [Benchmark]
    public void Encapsulate() => MLKemOneShot.Encapsulate(_p, _keys.EncapsulationKey.Span, _ctOut, _secret);

    [Benchmark]
    public void Decapsulate() => MLKemOneShot.Decapsulate(_p, _dk, _ciphertext, _secret);

    [Benchmark]
    public void Encapsulate_CachedKey() => _ekObject.Encapsulate(_ctOut, _secret);

    [Benchmark]
    public void Decapsulate_CachedKey() => _dkObject.Decapsulate(_ciphertext, _secret);
}
