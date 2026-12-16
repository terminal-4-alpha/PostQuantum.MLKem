using System;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Threading;
using PostQuantum.MLKem.Internal;

namespace PostQuantum.MLKem;

/// <summary>
/// A validated, pre-expanded ML-KEM decapsulation key. Fully thread-safe, including <see cref="Dispose"/> racing with
/// in-flight operations; dispose it (or let the finalizer run) to destroy the secret material.
/// </summary>
/// <remarks>
/// <para>
/// Secret material (ŝ, z and the optional seed) lives in arrays allocated on the pinned object heap, so the GC never
/// relocates them and leaves stale copies behind; <see cref="Dispose"/> therefore destroys the only copy.
/// </para>
/// <para>
/// The FIPS 203 §7.3 decapsulation-key check runs once at import, not per call (permitted by §7.3: "checking of the
/// decapsulation key need not be performed … with every execution"). The ciphertext type check runs on every call.
/// </para>
/// </remarks>
public sealed class MLKemDecapsulationKey : IDisposable
{
    private const int SeedSize = 64;

    private readonly short[] _sHat;
    private readonly byte[] _z;
    private readonly byte[]? _seed;
    private int _disposed;

    // Lease count (same scheme as SafeHandle): the owner holds one lease, every in-flight operation adds one, and the
    // secrets are wiped only when the count reaches zero. Dispose therefore never wipes key material under a running
    // operation; an operation that starts after Dispose gets ObjectDisposedException.
    private int _leases = 1;

    private MLKemDecapsulationKey(MLKemParameters parameters, MLKemEncapsulationKey encapsulationKey, short[] sHat, byte[] z, byte[]? seed)
    {
        Parameters = parameters;
        EncapsulationKey = encapsulationKey;
        _sHat = sHat;
        _z = z;
        _seed = seed;
    }

    /// <summary>Safety net: destroys the secret material if the owner forgot to dispose (no lease can be held then).</summary>
    ~MLKemDecapsulationKey() => WipeSecrets();

    /// <summary>The parameter set.</summary>
    public MLKemParameters Parameters { get; }

    /// <summary>The matching encapsulation key (public).</summary>
    public MLKemEncapsulationKey EncapsulationKey { get; }

    /// <summary>ML-KEM.KeyGen (Algorithm 19) using the OS CSPRNG.</summary>
    public static MLKemDecapsulationKey Generate(MLKemParameters parameters)
    {
        ArgumentNullException.ThrowIfNull(parameters);
        Span<byte> seed = stackalloc byte[SeedSize];
        try
        {
            RandomNumberGenerator.Fill(seed);
            return ImportPrivateSeed(parameters, seed);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
        }
    }

    /// <summary>
    /// Re-derives the key from its 64-byte seed d ‖ z (ML-KEM.KeyGen_internal). Storing the seed instead of the
    /// expanded key is allowed by FIPS 203 §3.3; the seed is as sensitive as the key.
    /// </summary>
    /// <exception cref="ArgumentException">The seed is not 64 bytes.</exception>
    public static MLKemDecapsulationKey ImportPrivateSeed(MLKemParameters parameters, ReadOnlySpan<byte> seed)
    {
        ArgumentNullException.ThrowIfNull(parameters);
        Guard.Length(seed, SeedSize, nameof(seed));

        int k = parameters.K;
        byte[] ek = new byte[parameters.EncapsulationKeySize];
        short[] matrixT = new short[k * k * Field.N];
        short[] tHat = new short[k * Field.N];
        short[] sHat = GC.AllocateArray<short>(k * Field.N, pinned: true);
        byte[] z = GC.AllocateArray<byte>(32, pinned: true);
        byte[] storedSeed = GC.AllocateArray<byte>(SeedSize, pinned: true);
        Span<byte> dk = stackalloc byte[768 * 4 + 96];
        dk = dk[..parameters.DecapsulationKeySize];

        try
        {
            MLKemCore.KeyGen(parameters, seed[..32], seed[32..], ek, dk, matrixT, tHat, sHat);
            seed[32..].CopyTo(z);
            seed.CopyTo(storedSeed);
            var publicKey = MLKemEncapsulationKey.FromKeyGen(parameters, ek, tHat, matrixT, dk.Slice(768 * k + 32, 32));
            return new MLKemDecapsulationKey(parameters, publicKey, sHat, z, storedSeed);
        }
        catch
        {
            MLKemCore.Wipe(sHat);
            CryptographicOperations.ZeroMemory(z);
            CryptographicOperations.ZeroMemory(storedSeed);
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dk);
        }
    }

    /// <summary>
    /// Imports an encoded decapsulation key and runs the FIPS 203 §7.3 checks once.
    /// </summary>
    /// <remarks>
    /// Deliberately stricter than §7.3: the embedded encapsulation key must also pass the §7.2 modulus check.
    /// Honestly generated keys always do; rejecting the rest keeps <see cref="EncapsulationKey"/> usable for encapsulation.
    /// </remarks>
    /// <exception cref="CryptographicException">The key fails the type, hash or embedded modulus check.</exception>
    public static MLKemDecapsulationKey ImportDecapsulationKey(MLKemParameters parameters, ReadOnlySpan<byte> decapsulationKey)
    {
        ArgumentNullException.ThrowIfNull(parameters);
        if (!MLKemCore.HasValidHash(parameters, decapsulationKey))
        {
            throw new CryptographicException("The decapsulation key failed the FIPS 203 input check (Section 7.3).");
        }

        int k = parameters.K;
        MLKemEncapsulationKey publicKey = MLKemEncapsulationKey.Import(parameters, decapsulationKey.Slice(384 * k, 384 * k + 32));

        short[] sHat = GC.AllocateArray<short>(k * Field.N, pinned: true);
        byte[] z = GC.AllocateArray<byte>(32, pinned: true);
        Encoding.ByteDecode12Vector(decapsulationKey[..(384 * k)], k, sHat);
        decapsulationKey.Slice(768 * k + 64, 32).CopyTo(z);
        return new MLKemDecapsulationKey(parameters, publicKey, sHat, z, seed: null);
    }

    /// <summary>
    /// ML-KEM.Decaps (Algorithm 21). A correctly sized but invalid ciphertext yields an unrelated pseudorandom key
    /// (implicit rejection) — authenticate what you derive from it.
    /// </summary>
    /// <exception cref="CryptographicException">The ciphertext has the wrong length (§7.3 type check).</exception>
    /// <exception cref="ObjectDisposedException">The key has been disposed.</exception>
    public void Decapsulate(ReadOnlySpan<byte> ciphertext, Span<byte> sharedSecret)
    {
        AcquireLease();
        try
        {
            Guard.Length(sharedSecret, Parameters.SharedSecretSize, nameof(sharedSecret));
            Guard.NoOverlap(ciphertext, sharedSecret, nameof(sharedSecret));
            if (ciphertext.Length != Parameters.CiphertextSize)
            {
                throw new CryptographicException("The ciphertext failed the FIPS 203 type check (Section 7.3).");
            }

            MLKemCore.Decaps(
                Parameters, _sHat, EncapsulationKey.THat, EncapsulationKey.MatrixT, EncapsulationKey.Hash, _z, ciphertext, sharedSecret);
        }
        finally
        {
            ReleaseLease();
        }
    }

    /// <summary>Convenience overload returning a new array.</summary>
    public byte[] Decapsulate(ReadOnlySpan<byte> ciphertext)
    {
        byte[] sharedSecret = new byte[Parameters.SharedSecretSize];
        Decapsulate(ciphertext, sharedSecret);
        return sharedSecret;
    }

    /// <summary>Writes the encoded decapsulation key (768·k + 96 bytes): ByteEncode12(ŝ) ‖ ek ‖ H(ek) ‖ z.</summary>
    public void ExportDecapsulationKey(Span<byte> destination)
    {
        AcquireLease();
        try
        {
            Guard.Length(destination, Parameters.DecapsulationKeySize, nameof(destination));

            int k = Parameters.K;
            Encoding.ByteEncode12Vector(_sHat, k, destination[..(384 * k)]);
            EncapsulationKey.Encoded.CopyTo(destination.Slice(384 * k, 384 * k + 32));
            EncapsulationKey.Hash.CopyTo(destination.Slice(768 * k + 32, 32));
            _z.CopyTo(destination.Slice(768 * k + 64, 32));
        }
        finally
        {
            ReleaseLease();
        }
    }

    /// <summary>Writes the 64-byte seed d ‖ z if the key was created from one; returns false otherwise.</summary>
    public bool TryExportPrivateSeed(Span<byte> destination)
    {
        AcquireLease();
        try
        {
            Guard.Length(destination, SeedSize, nameof(destination));
            if (_seed is null)
            {
                return false;
            }

            _seed.CopyTo(destination);
            return true;
        }
        finally
        {
            ReleaseLease();
        }
    }

    /// <summary>
    /// Destroys ŝ, z and the seed. Idempotent and thread-safe: operations already running finish with intact key material
    /// (the wipe happens when the last one completes); operations started afterwards throw <see cref="ObjectDisposedException"/>.
    /// </summary>
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            ReleaseLease(); // give up the owner's lease
        }

        GC.SuppressFinalize(this);
    }

    private void AcquireLease()
    {
        if (Volatile.Read(ref _disposed) == 0)
        {
            int current = Volatile.Read(ref _leases);
            while (current > 0)
            {
                int observed = Interlocked.CompareExchange(ref _leases, current + 1, current);
                if (observed == current)
                {
                    return;
                }

                current = observed;
            }
        }

        throw new ObjectDisposedException(nameof(MLKemDecapsulationKey));
    }

    private void ReleaseLease()
    {
        if (Interlocked.Decrement(ref _leases) == 0)
        {
            WipeSecrets();
        }
    }

    private void WipeSecrets()
    {
        CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(_sHat.AsSpan()));
        CryptographicOperations.ZeroMemory(_z);
        if (_seed is not null)
        {
            CryptographicOperations.ZeroMemory(_seed);
        }
    }
}
