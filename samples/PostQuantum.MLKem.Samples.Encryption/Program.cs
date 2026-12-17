using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Console;
using PostQuantum.MLKem;
using PostQuantum.MLKem.Samples.Encryption;

// ─────────────────────────────────────────────────────────────────────────────────────────────────────────────
// Post-quantum encryption and decryption with PostQuantum.MLKem.
//
//   dotnet run -f net11.0 -- demo                               walk through every scenario (default)
//   dotnet run -f net11.0 -- keygen <dir> [ML-KEM-512|768|1024] create recipient.pub and recipient.key in <dir>
//   dotnet run -f net11.0 -- encrypt <recipient.pub> <in> <out> encrypt a file for the key's owner
//   dotnet run -f net11.0 -- decrypt <recipient.key> <in> <out> decrypt it (output kept only if it authenticates)
// ─────────────────────────────────────────────────────────────────────────────────────────────────────────────

// All output goes through ILogger, never Console: errors to standard error, the rest to standard output.
// Log names, sizes and outcomes; never keys, seeds, shared secrets or plaintext.
// Disposing the factory flushes the console logger's background queue before the process exits.
using ILoggerFactory loggerFactory = LoggerFactory.Create(builder => builder
    .AddConsole(options => options.LogToStandardErrorThreshold = LogLevel.Error)
    .AddSimpleConsole(options =>
    {
        options.SingleLine = true;
        options.ColorBehavior = LoggerColorBehavior.Disabled;
    }));
ILogger logger = loggerFactory.CreateLogger("mlkem-encrypt");
var cli = new Cli(logger);

try
{
    return (args.Length == 0 ? "demo" : args[0].ToLowerInvariant()) switch
    {
        "demo" => new Demo(logger, cli).Run(),
        "keygen" when args.Length is 2 or 3 => cli.KeyGen(args[1], args.Length == 3 ? args[2] : "ML-KEM-768"),
        "encrypt" when args.Length == 4 => cli.EncryptFile(args[1], args[2], args[3]),
        "decrypt" when args.Length == 4 => cli.DecryptFile(args[1], args[2], args[3]),
        _ => cli.Usage(),
    };
}
catch (Exception e) when (e is CryptographicException or IOException or InvalidDataException or ArgumentException or InvalidOperationException)
{
    logger.LogError("{ExceptionType}: {Message}", e.GetType().Name, e.Message);
    return 1;
}

/// <summary>The command-line commands. Results are reported through the logger.</summary>
internal sealed class Cli(ILogger logger)
{
    public int Usage()
    {
        logger.LogInformation("Usage:");
        logger.LogInformation("  mlkem-encrypt demo");
        logger.LogInformation("  mlkem-encrypt keygen  <directory> [ML-KEM-512|ML-KEM-768|ML-KEM-1024]");
        logger.LogInformation("  mlkem-encrypt encrypt <recipient.pub> <input-file> <output-file>");
        logger.LogInformation("  mlkem-encrypt decrypt <recipient.key> <input-file> <output-file>");
        return 2;
    }

    public int KeyGen(string directory, string parameterSet)
    {
        MLKemParameters parameters = KeyFiles.ParseParameters(parameterSet);
        Directory.CreateDirectory(directory);
        string publicPath = Path.Combine(directory, "recipient.pub");
        string privatePath = Path.Combine(directory, "recipient.key");

        using MLKemDecapsulationKey key = MLKemDecapsulationKey.Generate(parameters);
        KeyFiles.WritePrivateKey(privatePath, key); // fails rather than overwrite an existing key
        KeyFiles.WritePublicKey(publicPath, key.EncapsulationKey);

        logger.LogInformation("{Parameters} key pair created.", parameters.Name);
        logger.LogInformation("  share     {PublicKeyPath}", publicPath);
        logger.LogInformation("  keep safe {PrivateKeyPath} (anyone holding it can decrypt; owner-only permissions on Linux/macOS)", privatePath);
        return 0;
    }

    public int EncryptFile(string publicKeyPath, string inputPath, string outputPath)
    {
        MLKemEncapsulationKey recipient = KeyFiles.ReadPublicKey(publicKeyPath);
        using (FileStream input = File.OpenRead(inputPath))
        using (FileStream output = new(outputPath, FileMode.CreateNew, FileAccess.Write))
        {
            HybridEncryption.Encrypt(recipient, input, output);
        }

        logger.LogInformation("Encrypted {InputPath} -> {OutputPath} for {Parameters}.", inputPath, outputPath, recipient.Parameters.Name);
        return 0;
    }

    public int DecryptFile(string privateKeyPath, string inputPath, string outputPath)
    {
        using MLKemDecapsulationKey recipient = KeyFiles.ReadPrivateKey(privateKeyPath);
        if (File.Exists(outputPath))
        {
            throw new IOException($"{outputPath} already exists.");
        }

        // Decrypt into a temporary file next to the target and publish it only once every chunk has authenticated,
        // so a tampered or truncated file never leaves partial plaintext behind under the final name.
        string temporary = outputPath + ".partial";
        try
        {
            using (FileStream input = File.OpenRead(inputPath))
            using (FileStream output = new(temporary, FileMode.CreateNew, FileAccess.Write))
            {
                HybridEncryption.Decrypt(recipient, input, output);
            }

            File.Move(temporary, outputPath);
        }
        catch
        {
            File.Delete(temporary);
            throw;
        }

        logger.LogInformation("Decrypted and authenticated {InputPath} -> {OutputPath}.", inputPath, outputPath);
        return 0;
    }
}

/// <summary>Walks through every scenario and reports each check through the logger.</summary>
internal sealed class Demo(ILogger logger, Cli cli)
{
    private int _failures;

    public int Run()
    {
        logger.LogInformation("PostQuantum.MLKem encryption sample (ML-KEM-768 + HKDF-SHA256 + AES-256-GCM)");

        // 1. The recipient creates a key pair and publishes the encapsulation key. ────────────────────────────
        MLKemParameters parameters = MLKemParameters.MLKem768;
        using MLKemDecapsulationKey recipientKey = MLKemDecapsulationKey.Generate(parameters);
        byte[] published = recipientKey.EncapsulationKey.ExportEncapsulationKey();
        logger.LogInformation("1. Recipient key: {Parameters}, public key {PublicKeySize} B, private seed {SeedSize} B",
            parameters.Name, published.Length, MLKemKeyPair.PrivateSeedSize);

        // 2. A sender imports the published key (validated, FIPS 203 §7.2) and encrypts a message. ────────────
        MLKemEncapsulationKey senderView = MLKemEncapsulationKey.Import(parameters, published);
        byte[] message = Encoding.UTF8.GetBytes("Wire €12,500 to account 0042 before Friday. — Finance");
        byte[] context = Encoding.UTF8.GetBytes("invoice:2026-0042"); // authenticated, not encrypted
        byte[] envelope = HybridEncryption.Encrypt(senderView, message, context);
        logger.LogInformation("2. Encrypted {MessageSize} B -> envelope {EnvelopeSize} B (header {HeaderSize} + KEM {KemSize} + data {DataSize} + tag {TagSize})",
            message.Length, envelope.Length, HybridEncryption.HeaderSize, parameters.CiphertextSize, message.Length, HybridEncryption.TagSize);

        byte[] opened = HybridEncryption.Decrypt(recipientKey, envelope, context);
        Expect("   decrypts to the original message", opened.AsSpan().SequenceEqual(message));

        byte[] again = HybridEncryption.Encrypt(senderView, message, context);
        Expect("   the same message encrypts differently every time (fresh KEM secret)", !again.AsSpan().SequenceEqual(envelope));

        // 3. Every modification is rejected. ───────────────────────────────────────────────────────────────────
        logger.LogInformation("3. Tamper detection");
        Rejects("   flipped bit in the KEM ciphertext (implicit rejection -> wrong key -> tag fails)",
            () => HybridEncryption.Decrypt(recipientKey, Flip(envelope, HybridEncryption.HeaderSize + 100), context));
        Rejects("   flipped bit in the encrypted data",
            () => HybridEncryption.Decrypt(recipientKey, Flip(envelope, envelope.Length - HybridEncryption.TagSize - 1), context));
        Rejects("   flipped bit in the tag",
            () => HybridEncryption.Decrypt(recipientKey, Flip(envelope, envelope.Length - 1), context));
        Rejects("   different associated data",
            () => HybridEncryption.Decrypt(recipientKey, envelope, Encoding.UTF8.GetBytes("invoice:2026-0043")));
        Rejects("   truncated envelope",
            () => HybridEncryption.Decrypt(recipientKey, envelope.AsSpan(0, envelope.Length - 1).ToArray(), context));
        using (MLKemDecapsulationKey stranger = MLKemDecapsulationKey.Generate(parameters))
        {
            Rejects("   someone else's private key", () => HybridEncryption.Decrypt(stranger, envelope, context));
        }

        using (MLKemDecapsulationKey otherSet = MLKemDecapsulationKey.Generate(MLKemParameters.MLKem1024))
        {
            Rejects("   a key of another parameter set", () => HybridEncryption.Decrypt(otherSet, envelope, context));
        }

        // 4. The private key is stored as its 64-byte seed and restored later. ─────────────────────────────────
        logger.LogInformation("4. Key storage");
        byte[] seed = new byte[MLKemKeyPair.PrivateSeedSize];
        Expect("   private seed exported", recipientKey.TryExportPrivateSeed(seed));
        using (MLKemDecapsulationKey restored = MLKemDecapsulationKey.ImportPrivateSeed(parameters, seed))
        {
            Expect("   restored key decrypts the earlier envelope",
                HybridEncryption.Decrypt(restored, envelope, context).AsSpan().SequenceEqual(message));
        }

        CryptographicOperations.ZeroMemory(seed);

        // 5. Files and streams: authenticated 64 KiB chunks. ───────────────────────────────────────────────────
        logger.LogInformation("5. File encryption (streaming, 64 KiB chunks)");
        string directory = Path.Combine(Path.GetTempPath(), "mlkem-sample-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        try
        {
            string keyDirectory = Path.Combine(directory, "keys");
            string plainPath = Path.Combine(directory, "report.bin");
            string sealedPath = Path.Combine(directory, "report.bin.mlkem");
            string decryptedPath = Path.Combine(directory, "report.decrypted.bin");

            byte[] fileContent = RandomNumberGenerator.GetBytes(3 * HybridEncryption.ChunkSize + 1234);
            File.WriteAllBytes(plainPath, fileContent);

            Expect("   keygen writes recipient.pub and recipient.key", cli.KeyGen(keyDirectory, "ML-KEM-1024") == 0);
            Expect("   encrypt", cli.EncryptFile(Path.Combine(keyDirectory, "recipient.pub"), plainPath, sealedPath) == 0);
            Expect("   decrypt", cli.DecryptFile(Path.Combine(keyDirectory, "recipient.key"), sealedPath, decryptedPath) == 0);
            Expect("   decrypted file is identical (SHA-256)",
                SHA256.HashData(File.ReadAllBytes(decryptedPath)).AsSpan().SequenceEqual(SHA256.HashData(fileContent)));

            byte[] sealedFile = File.ReadAllBytes(sealedPath);
            using MLKemDecapsulationKey fileKey = KeyFiles.ReadPrivateKey(Path.Combine(keyDirectory, "recipient.key"));
            int lastChunkStart = sealedFile.Length - (1234 + HybridEncryption.TagSize);
            Rejects("   file with its last chunk removed (truncation)",
                () => HybridEncryption.Decrypt(fileKey, new MemoryStream(sealedFile[..lastChunkStart]), Stream.Null));
            Rejects("   file with data appended after the last chunk",
                () => HybridEncryption.Decrypt(fileKey, new MemoryStream([.. sealedFile, .. new byte[40]]), Stream.Null));
            Rejects("   file with one flipped bit in the middle",
                () => HybridEncryption.Decrypt(fileKey, new MemoryStream(Flip(sealedFile, sealedFile.Length / 2)), Stream.Null));
            Rejects("   message envelope given to the stream API",
                () => HybridEncryption.Decrypt(recipientKey, new MemoryStream(envelope), Stream.Null));

            foreach (int size in new[] { 0, 1, HybridEncryption.ChunkSize, 2 * HybridEncryption.ChunkSize })
            {
                byte[] data = RandomNumberGenerator.GetBytes(size);
                var sealedStream = new MemoryStream();
                HybridEncryption.Encrypt(senderView, new MemoryStream(data), sealedStream);
                var roundTrip = new MemoryStream();
                HybridEncryption.Decrypt(recipientKey, new MemoryStream(sealedStream.ToArray()), roundTrip);
                Expect($"   stream round trip, {size} B (chunk-boundary case)", roundTrip.ToArray().AsSpan().SequenceEqual(data));
            }
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }

        if (_failures == 0)
        {
            logger.LogInformation("All scenarios behaved as expected.");
        }
        else
        {
            logger.LogError("{Failures} scenario(s) FAILED.", _failures);
        }

        return _failures == 0 ? 0 : 1;
    }

    private void Expect(string description, bool condition)
    {
        if (condition)
        {
            logger.LogInformation("   [ok]   {Check}", description.Trim());
        }
        else
        {
            logger.LogError("   [FAIL] {Check}", description.Trim());
            _failures++;
        }
    }

    private void Rejects(string description, Action decrypt)
    {
        try
        {
            decrypt();
            Expect(description + " - NOT rejected", false);
        }
        catch (CryptographicException e)
        {
            Expect($"{description} - rejected ({e.GetType().Name})", true);
        }
    }

    private static byte[] Flip(byte[] data, int position)
    {
        byte[] copy = (byte[])data.Clone();
        copy[position] ^= 0x01;
        return copy;
    }
}
