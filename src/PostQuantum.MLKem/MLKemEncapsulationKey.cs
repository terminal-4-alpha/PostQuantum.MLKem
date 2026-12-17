using System;
using System.Security.Cryptography;
using PostQuantum.MLKem.Internal;

namespace PostQuantum.MLKem;

/// <summary>
/// A validated, pre-expanded ML-KEM encapsulation key. Immutable and thread-safe; reuse it for many encapsulations.
/// </summary>
/// <remarks>
/// Import runs the FIPS 203 §7.2 check once and caches t̂, the matrix Â (explicitly allowed by §3.3) and H(ek).
/// Each <see cref="Encapsulate(Span{byte}, Span{byte})"/> then skips the k² SHAKE128 expansions and the key hash.
/// </remarks>
public sealed class MLKemEncapsulationKey
{
    private readonly byte[] _encoded;
    private readonly short[] _tHat;
    private readonly short[] _matrixT;
    private readonly byte[] _hash;

    private MLKemEncapsulationKey(MLKemParameters parameters, byte[] encoded, short[] tHat, short[] matrixT, byte[] hash)
    {
        Parameters = parameters;
        _encoded = encoded;
        _tHat = tHat;
        _matrixT = matrixT;
        _hash = hash;
    }

    /// <summary>The parameter set.</summary>
    public MLKemParameters Parameters { get; }

    internal ReadOnlySpan<short> THat => _tHat;

    internal ReadOnlySpan<short> MatrixT => _matrixT;

    internal ReadOnlySpan<byte> Hash => _hash;

    internal ReadOnlySpan<byte> Encoded => _encoded;

    /// <summary>Imports and validates an encapsulation key (FIPS 203 §7.2).</summary>
    /// <exception cref="ArgumentNullException"><paramref name="parameters"/> is null.</exception>
    /// <exception cref="CryptographicException">The key fails the type or modulus check.</exception>
    public static MLKemEncapsulationKey Import(MLKemParameters parameters, ReadOnlySpan<byte> encapsulationKey)
    {
        ArgumentNullException.ThrowIfNull(parameters);
        int k = parameters.K;
        var tHat = new short[k * Field.N];
        if (!MLKemCore.TryDecodeEncapsulationKey(parameters, encapsulationKey, tHat))
        {
            throw new CryptographicException("The encapsulation key failed the FIPS 203 input check (Section 7.2).");
        }

        var matrixT = new short[k * k * Field.N];
        KPke.ExpandMatrix(encapsulationKey.Slice(384 * k, 32), k, matrixT);
        var hash = new byte[32];
        KeccakSponge.Sha3_256(encapsulationKey, hash);
        return new MLKemEncapsulationKey(parameters, encapsulationKey.ToArray(), tHat, matrixT, hash);
    }

    /// <summary>Builds the key from material already computed during key generation (no re-validation needed).</summary>
    internal static MLKemEncapsulationKey FromKeyGen(MLKemParameters p, byte[] encoded, short[] tHat, short[] matrixT, ReadOnlySpan<byte> hash) =>
        new(p, encoded, tHat, matrixT, hash.ToArray());

    /// <summary>Returns a copy of the encoded encapsulation key (384·k + 32 bytes).</summary>
    public byte[] ExportEncapsulationKey() => (byte[])_encoded.Clone();

    /// <summary>Copies the encoded encapsulation key into <paramref name="destination"/>.</summary>
    /// <exception cref="ArgumentException"><paramref name="destination"/> is not exactly
    /// <see cref="MLKemParameters.EncapsulationKeySize"/> bytes long.</exception>
    public void ExportEncapsulationKey(Span<byte> destination)
    {
        Guard.Length(destination, _encoded.Length, nameof(destination));
        _encoded.CopyTo(destination);
    }

    /// <summary>ML-KEM.Encaps (Algorithm 20): writes a fresh ciphertext and 32-byte shared secret.</summary>
    /// <exception cref="ArgumentException">Wrong destination sizes, or the destinations overlap.</exception>
    public void Encapsulate(Span<byte> ciphertext, Span<byte> sharedSecret)
    {
        Guard.Length(ciphertext, Parameters.CiphertextSize, nameof(ciphertext));
        Guard.Length(sharedSecret, Parameters.SharedSecretSize, nameof(sharedSecret));
        Guard.NoOverlap(ciphertext, sharedSecret, nameof(sharedSecret));

        Span<byte> m = stackalloc byte[32];
        try
        {
            RandomNumberGenerator.Fill(m);
            MLKemCore.Encaps(Parameters, _tHat, _matrixT, _hash, m, sharedSecret, ciphertext);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(m);
        }
    }

    /// <summary>
    /// Convenience overload returning new arrays. The shared secret is an ordinary (GC-movable) array: prefer the span
    /// overload with a buffer you control, and zero the returned secret when done.
    /// </summary>
    public void Encapsulate(out byte[] ciphertext, out byte[] sharedSecret)
    {
        ciphertext = new byte[Parameters.CiphertextSize];
        sharedSecret = new byte[Parameters.SharedSecretSize];
        Encapsulate(ciphertext, sharedSecret);
    }
}
