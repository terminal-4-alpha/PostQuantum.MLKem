using System;
using System.IO;
using System.Security.Cryptography;

namespace PostQuantum.MLKem.Samples.Encryption;

/// <summary>
/// Post-quantum public-key encryption of messages and streams, built on ML-KEM (FIPS 203) with the KEM/DEM pattern:
/// ML-KEM agrees on a fresh 32-byte secret with the recipient, HKDF-SHA256 turns it into an AES-256 key and nonce,
/// and AES-256-GCM encrypts and authenticates the data.
/// </summary>
/// <remarks>
/// <para><b>Why not "encrypt with ML-KEM" directly?</b> ML-KEM is a key-encapsulation mechanism: it can only
/// establish a random shared secret, never carry your data. Every envelope therefore starts with a fresh
/// encapsulation, so each message or file gets its own single-use key.</para>
/// <para><b>Envelope format (version 1).</b></para>
/// <code>
/// header        "MLKE" | version (1) | parameter set (1 = 512, 2 = 768, 3 = 1024) | mode (1 = message, 2 = stream)
/// kem           ML-KEM ciphertext (768, 1088 or 1568 bytes)
/// message mode  AES-256-GCM ciphertext ‖ 16-byte tag
/// stream mode   chunks of ≤ 64 KiB plaintext, each AES-256-GCM ciphertext ‖ 16-byte tag
/// </code>
/// <para><b>Key schedule.</b> key ‖ baseNonce = HKDF-SHA256(ikm = shared secret, salt = header,
/// info = label ‖ SHA-256(encapsulation key) ‖ SHA-256(kem ciphertext)), 32 + 12 bytes. Binding the recipient's
/// key and the exact KEM ciphertext follows HPKE practice.</para>
/// <para><b>Authentication.</b> The header and any caller-supplied associated data are authenticated as AES-GCM
/// associated data. A tampered KEM ciphertext does not raise an ML-KEM error: decapsulation returns an unrelated
/// pseudorandom secret (implicit rejection, FIPS 203), so the AES-GCM tag check is what rejects it.</para>
/// <para><b>Streams</b> use the STREAM construction (Hoang, Reyhanitabar, Rogaway, Vizár, 2015): chunk i is sealed
/// with nonce = baseNonce ⊕ (i ‖ last-chunk flag), so reordered, dropped, duplicated, truncated or extended chunks
/// all fail authentication. Each chunk is verified before its plaintext is released, but a truncation is only
/// detected at the end: write to a temporary file and keep it only if decryption completes.</para>
/// </remarks>
public static class HybridEncryption
{
    /// <summary>Plaintext bytes per stream chunk.</summary>
    public const int ChunkSize = 64 * 1024;

    /// <summary>AES-GCM authentication tag size.</summary>
    public const int TagSize = 16;

    /// <summary>Size of the fixed envelope header that precedes the KEM ciphertext.</summary>
    public const int HeaderSize = 7;

    private const byte FormatVersion = 1;
    private const int KeySize = 32;
    private const int NonceSize = 12;

    private static ReadOnlySpan<byte> Magic => "MLKE"u8;

    private static ReadOnlySpan<byte> Label => "PostQuantum.MLKem.Samples.Encryption/v1"u8;

    private enum Mode : byte
    {
        Message = 1,
        Stream = 2,
    }

    /// <summary>Encrypts a message for the holder of <paramref name="recipient"/>'s decapsulation key.</summary>
    /// <param name="recipient">The recipient's public encapsulation key (validated on import).</param>
    /// <param name="plaintext">The data to encrypt.</param>
    /// <param name="associatedData">Optional context that is authenticated but not encrypted (e.g. a document ID);
    /// the exact same bytes must be supplied to <see cref="Decrypt(MLKemDecapsulationKey, ReadOnlySpan{byte}, ReadOnlySpan{byte})"/>.</param>
    /// <returns>The envelope: header ‖ KEM ciphertext ‖ AES-GCM ciphertext ‖ tag.</returns>
    public static byte[] Encrypt(MLKemEncapsulationKey recipient, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> associatedData = default)
    {
        ArgumentNullException.ThrowIfNull(recipient);
        MLKemParameters parameters = recipient.Parameters;
        int prefixLength = HeaderSize + parameters.CiphertextSize;
        byte[] envelope = new byte[prefixLength + plaintext.Length + TagSize];

        Span<byte> header = envelope.AsSpan(0, HeaderSize);
        WriteHeader(parameters, Mode.Message, header);
        Span<byte> kemCiphertext = envelope.AsSpan(HeaderSize, parameters.CiphertextSize);

        Span<byte> key = stackalloc byte[KeySize];
        Span<byte> nonce = stackalloc byte[NonceSize];
        try
        {
            Encapsulate(recipient, header, kemCiphertext, key, nonce);
            using var aes = new AesGcm(key, TagSize);
            aes.Encrypt(
                nonce,
                plaintext,
                envelope.AsSpan(prefixLength, plaintext.Length),
                envelope.AsSpan(prefixLength + plaintext.Length, TagSize),
                Concat(header, associatedData));
            return envelope;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>Decrypts and authenticates a message envelope produced by <see cref="Encrypt(MLKemEncapsulationKey, ReadOnlySpan{byte}, ReadOnlySpan{byte})"/>.</summary>
    /// <param name="recipient">The recipient's decapsulation key.</param>
    /// <param name="envelope">The envelope.</param>
    /// <param name="associatedData">The associated data supplied at encryption.</param>
    /// <returns>The plaintext.</returns>
    /// <exception cref="CryptographicException">The envelope is malformed, was made for another key or parameter set,
    /// or was modified (<see cref="AuthenticationTagMismatchException"/>).</exception>
    public static byte[] Decrypt(MLKemDecapsulationKey recipient, ReadOnlySpan<byte> envelope, ReadOnlySpan<byte> associatedData = default)
    {
        ArgumentNullException.ThrowIfNull(recipient);
        MLKemParameters parameters = recipient.Parameters;
        int prefixLength = HeaderSize + parameters.CiphertextSize;
        if (envelope.Length < prefixLength + TagSize)
        {
            throw new CryptographicException("The envelope is truncated.");
        }

        ReadOnlySpan<byte> header = envelope[..HeaderSize];
        CheckHeader(header, parameters, Mode.Message);
        ReadOnlySpan<byte> kemCiphertext = envelope.Slice(HeaderSize, parameters.CiphertextSize);
        ReadOnlySpan<byte> body = envelope[prefixLength..^TagSize];

        Span<byte> key = stackalloc byte[KeySize];
        Span<byte> nonce = stackalloc byte[NonceSize];
        try
        {
            Decapsulate(recipient, header, kemCiphertext, key, nonce);
            byte[] plaintext = new byte[body.Length];
            using var aes = new AesGcm(key, TagSize);
            aes.Decrypt(nonce, body, envelope[^TagSize..], plaintext, Concat(header, associatedData));
            return plaintext;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>Encrypts <paramref name="input"/> to <paramref name="output"/> in authenticated 64 KiB chunks.</summary>
    /// <param name="recipient">The recipient's public encapsulation key.</param>
    /// <param name="input">Plaintext source, read to its end.</param>
    /// <param name="output">Destination of the envelope.</param>
    public static void Encrypt(MLKemEncapsulationKey recipient, Stream input, Stream output)
    {
        ArgumentNullException.ThrowIfNull(recipient);
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(output);
        MLKemParameters parameters = recipient.Parameters;

        byte[] header = new byte[HeaderSize];
        WriteHeader(parameters, Mode.Stream, header);
        byte[] kemCiphertext = new byte[parameters.CiphertextSize];
        byte[] current = new byte[ChunkSize];
        byte[] next = new byte[ChunkSize];
        byte[] sealedChunk = new byte[ChunkSize + TagSize];
        Span<byte> key = stackalloc byte[KeySize];
        Span<byte> baseNonce = stackalloc byte[NonceSize];
        Span<byte> nonce = stackalloc byte[NonceSize];

        try
        {
            Encapsulate(recipient, header, kemCiphertext, key, baseNonce);
            output.Write(header);
            output.Write(kemCiphertext);

            using var aes = new AesGcm(key, TagSize);
            int currentLength = ReadFull(input, current);
            for (ulong index = 0; ; index++)
            {
                // Read one chunk ahead: the last chunk is sealed with the "final" flag, which makes truncation detectable.
                int nextLength = currentLength == ChunkSize ? ReadFull(input, next) : 0;
                bool final = nextLength == 0;

                ChunkNonce(baseNonce, index, final, nonce);
                aes.Encrypt(nonce, current.AsSpan(0, currentLength), sealedChunk.AsSpan(0, currentLength),
                    sealedChunk.AsSpan(currentLength, TagSize), header);
                output.Write(sealedChunk, 0, currentLength + TagSize);

                if (final)
                {
                    break;
                }

                (current, next) = (next, current);
                currentLength = nextLength;
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(current);
            CryptographicOperations.ZeroMemory(next);
        }
    }

    /// <summary>
    /// Decrypts a stream envelope produced by <see cref="Encrypt(MLKemEncapsulationKey, Stream, Stream)"/>. Each chunk
    /// is authenticated before it is written; if this method throws, discard everything written to
    /// <paramref name="output"/>.
    /// </summary>
    /// <param name="recipient">The recipient's decapsulation key.</param>
    /// <param name="input">The envelope, read to its end.</param>
    /// <param name="output">Destination of the plaintext.</param>
    /// <exception cref="CryptographicException">The envelope is malformed, was made for another key, or was modified,
    /// truncated or extended.</exception>
    public static void Decrypt(MLKemDecapsulationKey recipient, Stream input, Stream output)
    {
        ArgumentNullException.ThrowIfNull(recipient);
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(output);
        MLKemParameters parameters = recipient.Parameters;

        byte[] header = new byte[HeaderSize];
        byte[] kemCiphertext = new byte[parameters.CiphertextSize];
        if (ReadFull(input, header) != HeaderSize)
        {
            throw new CryptographicException("The envelope is truncated.");
        }

        CheckHeader(header, parameters, Mode.Stream);
        if (ReadFull(input, kemCiphertext) != kemCiphertext.Length)
        {
            throw new CryptographicException("The envelope is truncated.");
        }

        byte[] current = new byte[ChunkSize + TagSize];
        byte[] next = new byte[ChunkSize + TagSize];
        byte[] plaintext = new byte[ChunkSize];
        Span<byte> key = stackalloc byte[KeySize];
        Span<byte> baseNonce = stackalloc byte[NonceSize];
        Span<byte> nonce = stackalloc byte[NonceSize];

        try
        {
            Decapsulate(recipient, header, kemCiphertext, key, baseNonce);
            using var aes = new AesGcm(key, TagSize);

            int currentLength = ReadFull(input, current);
            for (ulong index = 0; ; index++)
            {
                if (currentLength < TagSize)
                {
                    throw new CryptographicException("The envelope is truncated.");
                }

                int nextLength = currentLength == current.Length ? ReadFull(input, next) : 0;
                bool final = nextLength == 0;
                int plaintextLength = currentLength - TagSize;

                ChunkNonce(baseNonce, index, final, nonce);
                aes.Decrypt(nonce, current.AsSpan(0, plaintextLength), current.AsSpan(plaintextLength, TagSize),
                    plaintext.AsSpan(0, plaintextLength), header);
                output.Write(plaintext, 0, plaintextLength);

                if (final)
                {
                    break;
                }

                (current, next) = (next, current);
                currentLength = nextLength;
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    private static void Encapsulate(MLKemEncapsulationKey recipient, ReadOnlySpan<byte> header, Span<byte> kemCiphertext, Span<byte> key, Span<byte> nonce)
    {
        Span<byte> sharedSecret = stackalloc byte[32];
        try
        {
            recipient.Encapsulate(kemCiphertext, sharedSecret);
            DeriveKeys(sharedSecret, header, recipient.ExportEncapsulationKey(), kemCiphertext, key, nonce);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(sharedSecret);
        }
    }

    private static void Decapsulate(MLKemDecapsulationKey recipient, ReadOnlySpan<byte> header, ReadOnlySpan<byte> kemCiphertext, Span<byte> key, Span<byte> nonce)
    {
        Span<byte> sharedSecret = stackalloc byte[32];
        try
        {
            // Never throws for a modified (correctly sized) ciphertext: implicit rejection yields an unrelated secret,
            // and the AES-GCM tag check that follows rejects the envelope.
            recipient.Decapsulate(kemCiphertext, sharedSecret);
            DeriveKeys(sharedSecret, header, recipient.EncapsulationKey.ExportEncapsulationKey(), kemCiphertext, key, nonce);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(sharedSecret);
        }
    }

    private static void DeriveKeys(
        ReadOnlySpan<byte> sharedSecret, ReadOnlySpan<byte> header, ReadOnlySpan<byte> encapsulationKey,
        ReadOnlySpan<byte> kemCiphertext, Span<byte> key, Span<byte> nonce)
    {
        Span<byte> info = stackalloc byte[Label.Length + 2 * SHA256.HashSizeInBytes];
        Label.CopyTo(info);
        SHA256.HashData(encapsulationKey, info.Slice(Label.Length, SHA256.HashSizeInBytes));
        SHA256.HashData(kemCiphertext, info.Slice(Label.Length + SHA256.HashSizeInBytes, SHA256.HashSizeInBytes));

        Span<byte> okm = stackalloc byte[KeySize + NonceSize];
        try
        {
            HKDF.DeriveKey(HashAlgorithmName.SHA256, sharedSecret, okm, salt: header, info: info);
            okm[..KeySize].CopyTo(key);
            okm[KeySize..].CopyTo(nonce);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(okm);
        }
    }

    /// <summary>nonce = baseNonce ⊕ (0x000000 ‖ index as 8 big-endian bytes ‖ final flag).</summary>
    private static void ChunkNonce(ReadOnlySpan<byte> baseNonce, ulong index, bool final, Span<byte> nonce)
    {
        baseNonce.CopyTo(nonce);
        for (int i = 0; i < 8; i++)
        {
            nonce[10 - i] ^= (byte)(index >> (8 * i));
        }

        if (final)
        {
            nonce[11] ^= 0x01;
        }
    }

    private static void WriteHeader(MLKemParameters parameters, Mode mode, Span<byte> header)
    {
        Magic.CopyTo(header);
        header[4] = FormatVersion;
        header[5] = ParameterSetId(parameters);
        header[6] = (byte)mode;
    }

    private static void CheckHeader(ReadOnlySpan<byte> header, MLKemParameters parameters, Mode mode)
    {
        if (!header[..4].SequenceEqual(Magic) || header[4] != FormatVersion)
        {
            throw new CryptographicException("Not an ML-KEM envelope (version 1).");
        }

        if (header[5] != ParameterSetId(parameters))
        {
            throw new CryptographicException($"The envelope was not made for a {parameters.Name} key.");
        }

        if (header[6] != (byte)mode)
        {
            throw new CryptographicException(mode == Mode.Message
                ? "This is a stream envelope: decrypt it with the Stream overload."
                : "This is a message envelope: decrypt it with the byte overload.");
        }
    }

    private static byte ParameterSetId(MLKemParameters parameters) => parameters.Name switch
    {
        "ML-KEM-512" => 1,
        "ML-KEM-768" => 2,
        "ML-KEM-1024" => 3,
        _ => throw new ArgumentOutOfRangeException(nameof(parameters), parameters.Name, "Unknown ML-KEM parameter set."),
    };

    private static byte[] Concat(ReadOnlySpan<byte> first, ReadOnlySpan<byte> second)
    {
        byte[] result = new byte[first.Length + second.Length];
        first.CopyTo(result);
        second.CopyTo(result.AsSpan(first.Length));
        return result;
    }

    private static int ReadFull(Stream stream, Span<byte> buffer)
    {
        int total = 0;
        while (total < buffer.Length)
        {
            int read = stream.Read(buffer[total..]);
            if (read == 0)
            {
                break;
            }

            total += read;
        }

        return total;
    }
}
