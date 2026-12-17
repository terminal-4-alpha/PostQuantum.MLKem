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
    private const int SeedSize = MLKemKeyPair.PrivateSeedSize;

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

    /// <summary>
    /// Safety net: destroys the secret material if the owner forgot to dispose (no lease can be held then). The key is
    /// marked disposed first, so any use after finalization (through resurrection or another finalizable object that
    /// still references it) fails with <see cref="ObjectDisposedException"/> instead of computing with zeroed secrets.
    /// </summary>
    ~MLKemDecapsulationKey()
    {
        Volatile.Write(ref _disposed, 1);
        Interlocked.Exchange(ref _leases, 0);
        WipeSecrets();
    }

    /// <summary>The parameter set.</summary>
    public MLKemParameters Parameters { get; }

    /// <summary>The matching encapsulation key (public).</summary>
    public MLKemEncapsulationKey EncapsulationKey { get; }

    /// <summary>ML-KEM.KeyGen (Algorithm 19): a fresh key from 64 bytes of OS CSPRNG output.</summary>
    /// <exception cref="ArgumentNullException"><paramref name="parameters"/> is null.</exception>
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
    /// Regenerates the key from its stored 64-byte private seed d ‖ z, as produced by
    /// <see cref="TryExportPrivateSeed(Span{byte})"/> or <see cref="MLKemKeyPair.ExportPrivateSeed(Span{byte})"/>.
    /// </summary>
    /// <remarks>
    /// Storing the seed instead of the expanded key is the option FIPS 203 permits in §3.3 (item 1) and §7.1. The seed
    /// must originally come from an approved random bit generator (as <see cref="Generate"/> does) and is exactly as
    /// sensitive as the key. Never derive it from a password or any other low-entropy value.
    /// </remarks>
    /// <exception cref="ArgumentNullException"><paramref name="parameters"/> is null.</exception>
    /// <exception cref="ArgumentException"><paramref name="privateSeed"/> is not exactly 64 bytes long.</exception>
    public static MLKemDecapsulationKey ImportPrivateSeed(MLKemParameters parameters, ReadOnlySpan<byte> privateSeed)
    {
        ArgumentNullException.ThrowIfNull(parameters);
        Guard.Length(privateSeed, SeedSize, nameof(privateSeed));
        ReadOnlySpan<byte> seed = privateSeed;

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
    /// <para>
    /// Deliberately stricter than §7.3: the embedded encapsulation key must also pass the §7.2 modulus check.
    /// Honestly generated keys always do; rejecting the rest keeps <see cref="EncapsulationKey"/> usable for encapsulation.
    /// </para>
    /// <para>
    /// FIPS 203 does not check the secret vector ŝ. A coefficient encoded as a 12-bit value of q or more is reduced
    /// modulo q, as ByteDecode₁₂ specifies, so the key behaves exactly like its canonical form, and
    /// <see cref="ExportDecapsulationKey(Span{byte})"/> writes that canonical form, which can differ from the
    /// imported bytes.
    /// </para>
    /// </remarks>
    /// <exception cref="ArgumentNullException"><paramref name="parameters"/> is null.</exception>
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
    /// <exception cref="ArgumentException"><paramref name="sharedSecret"/> is not 32 bytes or overlaps the ciphertext.</exception>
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

    /// <summary>
    /// Convenience overload returning the shared secret in a new (ordinary, GC-movable) array. Prefer the span overload
    /// with a buffer you control and zero; zero the returned array when done.
    /// </summary>
    /// <exception cref="CryptographicException">The ciphertext has the wrong length (§7.3 type check).</exception>
    /// <exception cref="ObjectDisposedException">The key has been disposed.</exception>
    public byte[] Decapsulate(ReadOnlySpan<byte> ciphertext)
    {
        byte[] sharedSecret = new byte[Parameters.SharedSecretSize];
        Decapsulate(ciphertext, sharedSecret);
        return sharedSecret;
    }

    /// <summary>Writes the encoded decapsulation key (768·k + 96 bytes): ByteEncode12(ŝ) ‖ ek ‖ H(ek) ‖ z.</summary>
    /// <remarks>
    /// ŝ is always written in canonical form (every coefficient below q). For a key imported from an encoding with a
    /// non-canonical ŝ, the output therefore differs from the imported bytes; both encode the same key.
    /// </remarks>
    /// <exception cref="ArgumentException"><paramref name="destination"/> is not exactly
    /// <see cref="MLKemParameters.DecapsulationKeySize"/> bytes long.</exception>
    /// <exception cref="ObjectDisposedException">The key has been disposed.</exception>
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

    /// <summary>
    /// Writes the 64-byte private seed d ‖ z into the first 64 bytes of <paramref name="destination"/>.
    /// </summary>
    /// <returns>
    /// <see langword="true"/> on success; <see langword="false"/> when the key was imported from an encoded
    /// decapsulation key (it has no seed) or <paramref name="destination"/> is shorter than 64 bytes. Nothing is
    /// written when it returns false.
    /// </returns>
    /// <exception cref="ObjectDisposedException">The key has been disposed.</exception>
    public bool TryExportPrivateSeed(Span<byte> destination)
    {
        AcquireLease();
        try
        {
            if (_seed is null || destination.Length < SeedSize)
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
