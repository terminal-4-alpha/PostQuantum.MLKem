using System.Diagnostics.CodeAnalysis;

namespace PostQuantum.MLKem;

/// <summary>
/// An ML-KEM parameter set as defined in FIPS 203, Section 8 (Table 2 and Table 3).
/// </summary>
/// <remarks>
/// NIST recommends <see cref="MLKem768"/> as the default parameter set (FIPS 203, Section 8).
/// </remarks>
public sealed class MLKemParameters
{
    /// <summary>ML-KEM-512 — security category 1. k = 2, η1 = 3, η2 = 2, du = 10, dv = 4.</summary>
    public static MLKemParameters MLKem512 { get; } = new("ML-KEM-512", k: 2, eta1: 3, eta2: 2, du: 10, dv: 4);

    /// <summary>ML-KEM-768 — security category 3 (NIST default). k = 3, η1 = 2, η2 = 2, du = 10, dv = 4.</summary>
    public static MLKemParameters MLKem768 { get; } = new("ML-KEM-768", k: 3, eta1: 2, eta2: 2, du: 10, dv: 4);

    /// <summary>ML-KEM-1024 — security category 5. k = 4, η1 = 2, η2 = 2, du = 11, dv = 5.</summary>
    public static MLKemParameters MLKem1024 { get; } = new("ML-KEM-1024", k: 4, eta1: 2, eta2: 2, du: 11, dv: 5);

    private MLKemParameters(string name, int k, int eta1, int eta2, int du, int dv)
    {
        Name = name;
        K = k;
        Eta1 = eta1;
        Eta2 = eta2;
        Du = du;
        Dv = dv;
    }

    /// <summary>The canonical name of the parameter set, e.g. <c>ML-KEM-768</c>.</summary>
    public string Name { get; }

    /// <summary>Module rank k (dimension of the matrix Â and of the vectors s, e, y, u).</summary>
    public int K { get; }

    /// <summary>η1 — CBD parameter for s, e (key generation) and y (encryption).</summary>
    public int Eta1 { get; }

    /// <summary>η2 — CBD parameter for e1 and e2 (encryption).</summary>
    public int Eta2 { get; }

    /// <summary>du — compression bits for the ciphertext component u.</summary>
    public int Du { get; }

    /// <summary>dv — compression bits for the ciphertext component v.</summary>
    public int Dv { get; }

    /// <summary>Encapsulation key size in bytes: 384·k + 32.</summary>
    public int EncapsulationKeySize => 384 * K + 32;

    /// <summary>Decapsulation key size in bytes: 768·k + 96.</summary>
    public int DecapsulationKeySize => 768 * K + 96;

    /// <summary>Ciphertext size in bytes: 32·(du·k + dv).</summary>
    public int CiphertextSize => 32 * (Du * K + Dv);

    /// <summary>Shared secret size in bytes (always 32).</summary>
    [SuppressMessage("Performance", "CA1822:Mark members as static", Justification = "Kept as an instance member so every size is read the same way: p.CiphertextSize, p.SharedSecretSize.")]
    public int SharedSecretSize => 32;

    /// <summary>Size in bytes of the K-PKE decryption key (ŝ encoded with ByteEncode12): 384·k.</summary>
    internal int PkeDecryptionKeySize => 384 * K;

    /// <inheritdoc />
    public override string ToString() => Name;
}
