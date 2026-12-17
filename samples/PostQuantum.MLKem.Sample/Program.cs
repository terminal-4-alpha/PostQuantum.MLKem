using System;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Console;
using PostQuantum.MLKem;

// ─────────────────────────────────────────────────────────────────────────────
// KEM + DEM: ML-KEM establishes a 32-byte shared secret, HKDF binds it to a
// context, AES-256-GCM encrypts the payload. ML-KEM itself never "encrypts data".
// ─────────────────────────────────────────────────────────────────────────────

// All output goes through ILogger (System.Console is banned in this repository). Log sizes and outcomes; never keys, shared secrets or plaintext.
// Disposing the factory flushes the console logger's background queue before the process exits.
using ILoggerFactory loggerFactory = LoggerFactory.Create(builder => builder.AddSimpleConsole(options =>
{
    options.SingleLine = true;
    options.ColorBehavior = LoggerColorBehavior.Disabled;
}));
ILogger logger = loggerFactory.CreateLogger("Sample");

byte[] message = Encoding.UTF8.GetBytes("Hello from a post-quantum channel.");
byte[] context = Encoding.UTF8.GetBytes("sample/v1|ML-KEM-768|AES-256-GCM");

logger.LogInformation("System.Security.Cryptography.MLKem supported: {Supported}", MLKem.IsSupported);

if (MLKem.IsSupported)
{
    RunWithPlatformProvider(logger, message, context);
}

RunWithLibrary(logger, message, context);

// Production path: OS-provided ML-KEM (OpenSSL ≥ 3.5 on Linux, CNG with PQC on Windows).
static void RunWithPlatformProvider(ILogger logger, byte[] message, byte[] context)
{
    using MLKem recipient = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
    byte[] publishedKey = recipient.ExportEncapsulationKey();

    using MLKem senderView = MLKem.ImportEncapsulationKey(MLKemAlgorithm.MLKem768, publishedKey);
    senderView.Encapsulate(out byte[] kemCiphertext, out byte[] senderSecret);
    byte[] sealedPayload = Seal(senderSecret, context, message);

    byte[] recipientSecret = recipient.Decapsulate(kemCiphertext);
    byte[] opened = Open(recipientSecret, context, sealedPayload);

    logger.LogInformation("[platform] Decrypted {Length} bytes; matches the original: {Matches}", opened.Length, opened.AsSpan().SequenceEqual(message));
    CryptographicOperations.ZeroMemory(senderSecret);
    CryptographicOperations.ZeroMemory(recipientSecret);
}

// Library path: the managed FIPS 203 implementation in this repository.
// Key objects validate and expand once (matrix Â, t̂, H(ek)), then every operation is allocation-free.
static void RunWithLibrary(ILogger logger, byte[] message, byte[] context)
{
    MLKemParameters p = MLKemParameters.MLKem768;
    using MLKemDecapsulationKey recipient = MLKemDecapsulationKey.Generate(p);
    byte[] publishedKey = recipient.EncapsulationKey.ExportEncapsulationKey();

    MLKemEncapsulationKey senderView = MLKemEncapsulationKey.Import(p, publishedKey); // §7.2 check, once
    senderView.Encapsulate(out byte[] kemCiphertext, out byte[] senderSecret);
    byte[] sealedPayload = Seal(senderSecret, context, message);

    byte[] recipientSecret = recipient.Decapsulate(kemCiphertext);
    byte[] opened = Open(recipientSecret, context, sealedPayload);

    logger.LogInformation("[library] Decrypted {Length} bytes; matches the original: {Matches}", opened.Length, opened.AsSpan().SequenceEqual(message));
    logger.LogInformation("[library] {Parameters}: ek={EncapsulationKeySize} B, dk={DecapsulationKeySize} B, ct={CiphertextSize} B",
        p.Name, p.EncapsulationKeySize, p.DecapsulationKeySize, p.CiphertextSize);
    CryptographicOperations.ZeroMemory(senderSecret);
    CryptographicOperations.ZeroMemory(recipientSecret);
}

// nonce ‖ tag ‖ ciphertext. The key is single-use (fresh KEM per message), so a random nonce is safe.
static byte[] Seal(byte[] sharedSecret, byte[] context, byte[] plaintext)
{
    byte[] key = HKDF.DeriveKey(HashAlgorithmName.SHA256, sharedSecret, 32, salt: null, info: context);
    byte[] output = new byte[12 + 16 + plaintext.Length];
    Span<byte> nonce = output.AsSpan(0, 12);
    RandomNumberGenerator.Fill(nonce);

    using var aes = new AesGcm(key, tagSizeInBytes: 16);
    aes.Encrypt(nonce, plaintext, output.AsSpan(28), output.AsSpan(12, 16), associatedData: context);
    CryptographicOperations.ZeroMemory(key);
    return output;
}

static byte[] Open(byte[] sharedSecret, byte[] context, byte[] sealedPayload)
{
    byte[] key = HKDF.DeriveKey(HashAlgorithmName.SHA256, sharedSecret, 32, salt: null, info: context);
    byte[] plaintext = new byte[sealedPayload.Length - 28];

    using var aes = new AesGcm(key, tagSizeInBytes: 16);
    aes.Decrypt(sealedPayload.AsSpan(0, 12), sealedPayload.AsSpan(28), sealedPayload.AsSpan(12, 16), plaintext, associatedData: context);
    CryptographicOperations.ZeroMemory(key);
    return plaintext;
}
