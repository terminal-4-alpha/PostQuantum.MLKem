using System;
using System.Security.Cryptography;
using System.Threading;
using PostQuantum.MLKem.Internal;

namespace PostQuantum.MLKem;

/// <summary>
/// A freshly generated ML-KEM key pair in encoded form: the public encapsulation key, plus the secret decapsulation key
/// and the 64-byte private seed it was derived from. The secrets live in pinned arrays (never relocated by the GC) and
/// are zeroed on <see cref="Dispose"/>, or by the finalizer if the owner forgets.
/// </summary>
/// <remarks>
/// <para>
/// The secrets are only ever <b>copied out</b> (<see cref="ExportDecapsulationKey(Span{byte})"/>,
/// <see cref="ExportPrivateSeed(Span{byte})"/>); no view of the internal buffers is handed out. A caller can therefore
/// never observe the key being wiped underneath it, whether by <see cref="Dispose"/> or by the finalizer after the last
/// reference to the pair is gone. Whoever receives a copy owns its lifetime and should zero it after use
/// (<see cref="CryptographicOperations.ZeroMemory(Span{byte})"/>).
/// </para>
/// <para>
/// For long-lived keys, persist the private seed and load it with
/// <see cref="MLKemDecapsulationKey.ImportPrivateSeed(MLKemParameters, ReadOnlySpan{byte})"/>: that object validates
/// once, decapsulates fast and is safe against concurrent disposal.
/// </para>
/// </remarks>
public sealed class MLKemKeyPair : IDisposable
{
    /// <summary>Size in bytes of the private seed d ‖ z (FIPS 203 §3.3).</summary>
    public const int PrivateSeedSize = 64;

    private readonly byte[] _decapsulationKey;
    private readonly byte[] _seed;
    private int _disposed;

    internal MLKemKeyPair(MLKemParameters parameters, byte[] encapsulationKey, byte[] pinnedDecapsulationKey, byte[] pinnedSeed)
    {
        Parameters = parameters;
        EncapsulationKey = encapsulationKey;
        _decapsulationKey = pinnedDecapsulationKey;
        _seed = pinnedSeed;
    }

    /// <summary>Safety net: destroys the secrets if the owner forgot to dispose.</summary>
    ~MLKemKeyPair() => Wipe();

    /// <summary>The parameter set this key pair belongs to.</summary>
    public MLKemParameters Parameters { get; }

    /// <summary>The public encapsulation key (ek), 384·k + 32 bytes. Safe to publish.</summary>
    public ReadOnlyMemory<byte> EncapsulationKey { get; }

    /// <summary>
    /// Copies the secret decapsulation key (dk, 768·k + 96 bytes) into <paramref name="destination"/>. Never log or
    /// transmit it; zero the copy when done.
    /// </summary>
    /// <exception cref="ArgumentException"><paramref name="destination"/> is not exactly
    /// <see cref="MLKemParameters.DecapsulationKeySize"/> bytes long.</exception>
    /// <exception cref="ObjectDisposedException">The key pair has been disposed.</exception>
    public void ExportDecapsulationKey(Span<byte> destination)
    {
        Guard.Length(destination, Parameters.DecapsulationKeySize, nameof(destination));
        CopySecret(_decapsulationKey, destination);
    }

    /// <summary>
    /// Returns a copy of the secret decapsulation key in a new (ordinary, GC-movable) array. Prefer
    /// <see cref="ExportDecapsulationKey(Span{byte})"/> into a buffer you control; zero the returned array when done.
    /// </summary>
    /// <exception cref="ObjectDisposedException">The key pair has been disposed.</exception>
    public byte[] ExportDecapsulationKey()
    {
        byte[] copy = new byte[Parameters.DecapsulationKeySize];
        ExportDecapsulationKey(copy);
        return copy;
    }

    /// <summary>
    /// Copies the 64-byte private seed d ‖ z into <paramref name="destination"/>. The seed is the compact storage
    /// format allowed by FIPS 203 §3.3: it regenerates this exact key pair through
    /// <see cref="MLKemOneShot.GenerateKeyPairFromSeed(MLKemParameters, ReadOnlySpan{byte})"/> or
    /// <see cref="MLKemDecapsulationKey.ImportPrivateSeed(MLKemParameters, ReadOnlySpan{byte})"/>, and is exactly as
    /// sensitive as the decapsulation key.
    /// </summary>
    /// <exception cref="ArgumentException"><paramref name="destination"/> is not exactly
    /// <see cref="PrivateSeedSize"/> bytes long.</exception>
    /// <exception cref="ObjectDisposedException">The key pair has been disposed.</exception>
    public void ExportPrivateSeed(Span<byte> destination)
    {
        Guard.Length(destination, PrivateSeedSize, nameof(destination));
        CopySecret(_seed, destination);
    }

    /// <summary>Zeroes the decapsulation key and the seed. Idempotent.</summary>
    public void Dispose()
    {
        Wipe();
        GC.SuppressFinalize(this);
    }

    private void CopySecret(byte[] source, Span<byte> destination)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        source.CopyTo(destination);

        // The check above and the copy can race with Dispose (or with the finalizer, once nothing else references
        // this pair). Re-check after copying: if a wipe may have started, the copy is unreliable, so destroy it.
        // The full fence orders the copy's loads before the re-check (Wipe sets the flag with a full fence before it
        // zeroes), and KeepAlive guarantees the finalizer cannot run before this point.
        Interlocked.MemoryBarrier();
        if (Volatile.Read(ref _disposed) != 0)
        {
            CryptographicOperations.ZeroMemory(destination);
            ObjectDisposedException.ThrowIf(true, this);
        }

        GC.KeepAlive(this);
    }

    private void Wipe()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            CryptographicOperations.ZeroMemory(_decapsulationKey);
            CryptographicOperations.ZeroMemory(_seed);
        }
    }
}
