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
        using MLKemKeyPair library = MLKemOneShot.GenerateKeyPairFromSeed(ours, seed.AsSpan(0, 32), seed.AsSpan(32));
        using Bcl.MLKem platform = Bcl.MLKem.ImportPrivateSeed(theirs, seed);

        Assert.Equal(platform.ExportEncapsulationKey(), library.EncapsulationKey.ToArray());
        Assert.Equal(platform.ExportDecapsulationKey(), library.DecapsulationKey.ToArray());
    }

    [Theory]
    [MemberData(nameof(ParameterSets))]
    public void PlatformEncapsulates_LibraryDecapsulates(string name)
    {
        Assert.SkipUnless(Bcl.MLKem.IsSupported, "System.Security.Cryptography.MLKem is not supported on this platform.");
        (MLKemParameters ours, MLKemAlgorithm theirs) = Resolve(name);

        using MLKemKeyPair library = MLKemOneShot.GenerateKeyPair(ours);
        using Bcl.MLKem recipientPublic = Bcl.MLKem.ImportEncapsulationKey(theirs, library.EncapsulationKey.Span);
        recipientPublic.Encapsulate(out byte[] ciphertext, out byte[] platformSecret);

        byte[] librarySecret = new byte[32];
        MLKemOneShot.Decapsulate(ours, library.DecapsulationKey, ciphertext, librarySecret);

        Assert.Equal(platformSecret, librarySecret);
    }

    [Theory]
    [MemberData(nameof(ParameterSets))]
    public void LibraryEncapsulates_PlatformDecapsulates(string name)
    {
        Assert.SkipUnless(Bcl.MLKem.IsSupported, "System.Security.Cryptography.MLKem is not supported on this platform.");
        (MLKemParameters ours, MLKemAlgorithm theirs) = Resolve(name);

        using Bcl.MLKem platform = Bcl.MLKem.GenerateKey(theirs);
        byte[] ciphertext = new byte[ours.CiphertextSize];
        byte[] librarySecret = new byte[32];
        MLKemOneShot.Encapsulate(ours, platform.ExportEncapsulationKey(), ciphertext, librarySecret);

        Assert.Equal(platform.Decapsulate(ciphertext), librarySecret);
    }

    private static (MLKemParameters, MLKemAlgorithm) Resolve(string name) => name switch
    {
        "ML-KEM-512" => (MLKemParameters.MLKem512, MLKemAlgorithm.MLKem512),
        "ML-KEM-768" => (MLKemParameters.MLKem768, MLKemAlgorithm.MLKem768),
        _ => (MLKemParameters.MLKem1024, MLKemAlgorithm.MLKem1024),
    };
}
