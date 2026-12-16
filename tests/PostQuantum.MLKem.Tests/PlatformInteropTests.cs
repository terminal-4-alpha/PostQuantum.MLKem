using System.Security.Cryptography;
using Bcl = System.Security.Cryptography;

namespace PostQuantum.MLKem.Tests;

/// <summary>
/// Interoperability with the built-in <see cref="Bcl.MLKem"/> (.NET 10+). Skipped where the platform
/// provider lacks ML-KEM (e.g. OpenSSL &lt; 3.5, macOS, older Windows builds).
/// </summary>
public sealed class PlatformInteropTests
{
    public static TheoryData<string> ParameterSets => new() { "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024" };

    [Theory]
    [MemberData(nameof(ParameterSets))]
    public void SeedImport_ProducesSameEncapsulationKey(string name)
    {
        Assert.SkipUnless(Bcl.MLKem.IsSupported, "System.Security.Cryptography.MLKem is not supported on this platform.");
        (MLKemParameters ours, MLKemAlgorithm theirs) = Resolve(name);

        byte[] seed = RandomNumberGenerator.GetBytes(64); // d ‖ z
        using MLKemKeyPair reference = MLKemReference.GenerateKeyPairFromSeed(ours, seed.AsSpan(0, 32), seed.AsSpan(32));
        using Bcl.MLKem platform = Bcl.MLKem.ImportPrivateSeed(theirs, seed);

        Assert.Equal(platform.ExportEncapsulationKey(), reference.EncapsulationKey.ToArray());
        Assert.Equal(platform.ExportDecapsulationKey(), reference.DecapsulationKey.ToArray());
    }

    [Theory]
    [MemberData(nameof(ParameterSets))]
    public void PlatformEncapsulates_ReferenceDecapsulates(string name)
    {
        Assert.SkipUnless(Bcl.MLKem.IsSupported, "System.Security.Cryptography.MLKem is not supported on this platform.");
        (MLKemParameters ours, MLKemAlgorithm theirs) = Resolve(name);

        using MLKemKeyPair reference = MLKemReference.GenerateKeyPair(ours);
        using Bcl.MLKem recipientPublic = Bcl.MLKem.ImportEncapsulationKey(theirs, reference.EncapsulationKey.Span);
        recipientPublic.Encapsulate(out byte[] ciphertext, out byte[] platformSecret);

        byte[] referenceSecret = new byte[32];
        MLKemReference.Decapsulate(ours, reference.DecapsulationKey, ciphertext, referenceSecret);

        Assert.Equal(platformSecret, referenceSecret);
    }

    [Theory]
    [MemberData(nameof(ParameterSets))]
    public void ReferenceEncapsulates_PlatformDecapsulates(string name)
    {
        Assert.SkipUnless(Bcl.MLKem.IsSupported, "System.Security.Cryptography.MLKem is not supported on this platform.");
        (MLKemParameters ours, MLKemAlgorithm theirs) = Resolve(name);

        using Bcl.MLKem platform = Bcl.MLKem.GenerateKey(theirs);
        byte[] ciphertext = new byte[ours.CiphertextSize];
        byte[] referenceSecret = new byte[32];
        MLKemReference.Encapsulate(ours, platform.ExportEncapsulationKey(), ciphertext, referenceSecret);

        Assert.Equal(platform.Decapsulate(ciphertext), referenceSecret);
    }

    private static (MLKemParameters, MLKemAlgorithm) Resolve(string name) => name switch
    {
        "ML-KEM-512" => (MLKemParameters.MLKem512, MLKemAlgorithm.MLKem512),
        "ML-KEM-768" => (MLKemParameters.MLKem768, MLKemAlgorithm.MLKem768),
        _ => (MLKemParameters.MLKem1024, MLKemAlgorithm.MLKem1024),
    };
}
