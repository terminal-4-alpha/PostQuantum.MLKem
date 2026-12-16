using System;
using System.Security.Cryptography;
using System.Threading;

namespace PostQuantum.MLKem;

/// <summary>
/// An encoded ML-KEM key pair. The decapsulation key lives in a pinned array (never relocated by the GC) and is
/// zeroed on <see cref="Dispose"/>, or by the finalizer if the owner forgets.
/// </summary>
/// <remarks>
/// <see cref="DecapsulationKey"/> hands out a span over the internal buffer, so this type cannot protect a caller that
/// keeps using that span after (or while) disposing: the bytes become zero underneath it. For long-lived or shared
/// keys, prefer <see cref="MLKemDecapsulationKey"/>, whose operations are safe against concurrent disposal.
/// </remarks>
public sealed class MLKemKeyPair : IDisposable
{
    private readonly byte[] _decapsulationKey;
    private int _disposed;

    internal MLKemKeyPair(MLKemParameters parameters, byte[] encapsulationKey, byte[] pinnedDecapsulationKey)
    {
        Parameters = parameters;
        EncapsulationKey = encapsulationKey;
        _decapsulationKey = pinnedDecapsulationKey;
    }

    /// <summary>Safety net: destroys the decapsulation key if the owner forgot to dispose.</summary>
    ~MLKemKeyPair() => Wipe();

    /// <summary>The parameter set this key pair belongs to.</summary>
    public MLKemParameters Parameters { get; }

    /// <summary>The public encapsulation key (ek), 384·k + 32 bytes.</summary>
    public ReadOnlyMemory<byte> EncapsulationKey { get; }

    /// <summary>
    /// The secret decapsulation key (dk), 768·k + 96 bytes. Never log or transmit it. The span is valid only until
    /// <see cref="Dispose"/>.
    /// </summary>
    /// <exception cref="ObjectDisposedException">The key pair has been disposed.</exception>
    public ReadOnlySpan<byte> DecapsulationKey
    {
        get
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
            return _decapsulationKey;
        }
    }

    /// <summary>Zeroes the decapsulation key. Idempotent.</summary>
    public void Dispose()
    {
        Wipe();
        GC.SuppressFinalize(this);
    }

    private void Wipe()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            CryptographicOperations.ZeroMemory(_decapsulationKey);
        }
    }
}
