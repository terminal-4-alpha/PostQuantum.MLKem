using System;
using System.Security.Cryptography;
using System.Text;
using PostQuantum.MLKem;

// ─────────────────────────────────────────────────────────────────────────────
// KEM + DEM: ML-KEM establishes a 32-byte shared secret, HKDF binds it to a
// context, AES-256-GCM encrypts the payload. ML-KEM itself never "encrypts data".
// ─────────────────────────────────────────────────────────────────────────────

byte[] message = Encoding.UTF8.GetBytes("Hello from a post-quantum channel.");
byte[] context = Encoding.UTF8.GetBytes("sample/v1|ML-KEM-768|AES-256-GCM");

Console.WriteLine($"System.Security.Cryptography.MLKem supported: {MLKem.IsSupported}");

if (MLKem.IsSupported)
{
    RunWithPlatformProvider(message, context);
}

RunWithReferenceImplementation(message, context);

// Production path: OS-provided ML-KEM (OpenSSL ≥ 3.5 on Linux, CNG with PQC on Windows).
static void RunWithPlatformProvider(byte[] message, byte[] context)
{
    using MLKem recipient = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
    byte[] publishedKey = recipient.ExportEncapsulationKey();

    using MLKem senderView = MLKem.ImportEncapsulationKey(MLKemAlgorithm.MLKem768, publishedKey);
    senderView.Encapsulate(out byte[] kemCiphertext, out byte[] senderSecret);
    byte[] sealedPayload = Seal(senderSecret, context, message);

    byte[] recipientSecret = recipient.Decapsulate(kemCiphertext);
    byte[] opened = Open(recipientSecret, context, sealedPayload);

    Console.WriteLine($"[platform ] {Encoding.UTF8.GetString(opened)}");
    CryptographicOperations.ZeroMemory(senderSecret);
    CryptographicOperations.ZeroMemory(recipientSecret);
}

// Reference path: the managed FIPS 203 implementation in this repository.
// Key objects validate and expand once (matrix Â, t̂, H(ek)), then every operation is allocation-free.
static void RunWithReferenceImplementation(byte[] message, byte[] context)
{
    MLKemParameters p = MLKemParameters.MLKem768;
    using MLKemDecapsulationKey recipient = MLKemDecapsulationKey.Generate(p);
    byte[] publishedKey = recipient.EncapsulationKey.ExportEncapsulationKey();

    MLKemEncapsulationKey senderView = MLKemEncapsulationKey.Import(p, publishedKey); // §7.2 check, once
    senderView.Encapsulate(out byte[] kemCiphertext, out byte[] senderSecret);
    byte[] sealedPayload = Seal(senderSecret, context, message);

    byte[] recipientSecret = recipient.Decapsulate(kemCiphertext);
    byte[] opened = Open(recipientSecret, context, sealedPayload);

    Console.WriteLine($"[reference] {Encoding.UTF8.GetString(opened)}");
    Console.WriteLine($"            ek={p.EncapsulationKeySize} B, dk={p.DecapsulationKeySize} B, ct={p.CiphertextSize} B");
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
