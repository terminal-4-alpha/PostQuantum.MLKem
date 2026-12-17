using System;
using System.Buffers.Text;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace PostQuantum.MLKem.Samples.Encryption;

/// <summary>
/// Minimal text key files for the command-line sample.
/// </summary>
/// <remarks>
/// <code>
/// public key   "ML-KEM-768 PUBLIC KEY"   newline  base64(encapsulation key)  newline
/// private key  "ML-KEM-768 PRIVATE SEED" newline  base64(64-byte seed d ‖ z)  newline
/// </code>
/// The private file stores the 64-byte seed, the compact format FIPS 203 §3.3 permits; it regenerates the full key.
/// The seed is encoded and decoded in byte buffers that are wiped afterwards (no immutable strings). The file is
/// created readable by its owner only on Linux and macOS. In production, keep private keys in a key vault, an HSM or
/// an OS-protected store (DPAPI, Keychain) rather than in plain files.
/// </remarks>
public static class KeyFiles
{
    private const string PublicSuffix = " PUBLIC KEY";
    private const string PrivateSuffix = " PRIVATE SEED";

    /// <summary>Parses "ML-KEM-512", "512", "ML-KEM-768", "768", "ML-KEM-1024" or "1024".</summary>
    public static MLKemParameters ParseParameters(string name) => name.Trim().ToUpperInvariant() switch
    {
        "ML-KEM-512" or "512" => MLKemParameters.MLKem512,
        "ML-KEM-768" or "768" => MLKemParameters.MLKem768,
        "ML-KEM-1024" or "1024" => MLKemParameters.MLKem1024,
        _ => throw new ArgumentException($"Unknown parameter set '{name}'. Use ML-KEM-512, ML-KEM-768 or ML-KEM-1024."),
    };

    /// <summary>Writes the public encapsulation key.</summary>
    public static void WritePublicKey(string path, MLKemEncapsulationKey key)
    {
        string text = key.Parameters.Name + PublicSuffix + "\n" + Convert.ToBase64String(key.ExportEncapsulationKey()) + "\n";
        File.WriteAllText(path, text, Encoding.ASCII);
    }

    /// <summary>Reads and validates (FIPS 203 §7.2) a public encapsulation key.</summary>
    public static MLKemEncapsulationKey ReadPublicKey(string path)
    {
        string[] lines = File.ReadAllText(path, Encoding.ASCII).Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (lines.Length != 2 || !lines[0].EndsWith(PublicSuffix, StringComparison.Ordinal))
        {
            throw new InvalidDataException($"{path} is not an ML-KEM public key file.");
        }

        MLKemParameters parameters = ParseParameters(lines[0][..^PublicSuffix.Length]);
        return MLKemEncapsulationKey.Import(parameters, Convert.FromBase64String(lines[1]));
    }

    /// <summary>Writes the private seed of <paramref name="key"/> to a new file, readable by its owner only.</summary>
    /// <exception cref="InvalidOperationException">The key was imported without its seed.</exception>
    public static void WritePrivateKey(string path, MLKemDecapsulationKey key)
    {
        byte[] label = Encoding.ASCII.GetBytes(key.Parameters.Name + PrivateSuffix + "\n");
        Span<byte> seed = stackalloc byte[MLKemKeyPair.PrivateSeedSize];
        Span<byte> encoded = stackalloc byte[Base64.GetMaxEncodedToUtf8Length(MLKemKeyPair.PrivateSeedSize) + 1];
        try
        {
            if (!key.TryExportPrivateSeed(seed))
            {
                throw new InvalidOperationException("This key has no private seed to store.");
            }

            Base64.EncodeToUtf8(seed, encoded, out _, out int written);
            encoded[written++] = (byte)'\n';

            var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
            if (!OperatingSystem.IsWindows())
            {
                options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            }

            using var file = new FileStream(path, options);
            file.Write(label);
            file.Write(encoded[..written]);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
            CryptographicOperations.ZeroMemory(encoded);
        }
    }

    /// <summary>Reads a private seed file and regenerates the decapsulation key.</summary>
    public static MLKemDecapsulationKey ReadPrivateKey(string path)
    {
        byte[] content = File.ReadAllBytes(path);
        Span<byte> seed = stackalloc byte[MLKemKeyPair.PrivateSeedSize];
        try
        {
            int newline = Array.IndexOf(content, (byte)'\n');
            string header = newline > 0 ? Encoding.ASCII.GetString(content, 0, newline).Trim() : string.Empty;
            if (!header.EndsWith(PrivateSuffix, StringComparison.Ordinal))
            {
                throw new InvalidDataException($"{path} is not an ML-KEM private seed file.");
            }

            MLKemParameters parameters = ParseParameters(header[..^PrivateSuffix.Length]);
            ReadOnlySpan<byte> body = content.AsSpan(newline + 1).TrimEnd("\r\n"u8);
            if (Base64.DecodeFromUtf8(body, seed, out _, out int decoded) != System.Buffers.OperationStatus.Done ||
                decoded != MLKemKeyPair.PrivateSeedSize)
            {
                throw new InvalidDataException($"{path} does not contain a 64-byte private seed.");
            }

            return MLKemDecapsulationKey.ImportPrivateSeed(parameters, seed);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
            CryptographicOperations.ZeroMemory(content);
        }
    }
}
