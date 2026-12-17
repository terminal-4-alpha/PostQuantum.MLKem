# Encryption sample: encrypt and decrypt with ML-KEM

ML-KEM (FIPS 203) is a **key-encapsulation mechanism**. It does not encrypt your data itself; it lets a sender and a
recipient agree on a fresh 32-byte secret using the recipient's public key. This sample shows the standard way to turn
that into encryption (the KEM/DEM pattern, as in HPKE):

```
sender                                                        recipient
──────                                                        ─────────
                                       ◄── encapsulation key ── MLKemDecapsulationKey.Generate()
Encapsulate()      → KEM ciphertext, secret
HKDF-SHA256(secret, header, H(ek), H(ct)) → AES key, nonce
AES-256-GCM(data)  → envelope ───────────────────────────────►  Decapsulate(KEM ciphertext) → secret
                                                                HKDF → AES key → AES-256-GCM decrypt + verify
```

Every envelope uses a fresh encapsulation, so every message and every file gets its own single-use key.

## Run it

```bash
cd samples/PostQuantum.MLKem.Samples.Encryption

dotnet run -- demo                                  # every scenario, with ✔/✘ for each
dotnet run -- keygen ./keys ML-KEM-768              # creates keys/recipient.pub and keys/recipient.key
dotnet run -- encrypt ./keys/recipient.pub report.pdf report.pdf.mlkem
dotnet run -- decrypt ./keys/recipient.key report.pdf.mlkem report.decrypted.pdf
```

The demo covers:

1. **Key generation.** The recipient creates a key pair and publishes the encapsulation key.
2. **Message encryption.** Encrypting a message with associated data (an invoice number that is authenticated but
   not encrypted), and decrypting it.
3. **Tamper detection.** Each of these is rejected:
   - a flipped bit in the KEM ciphertext, the data or the tag
   - different associated data
   - a truncated envelope
   - the wrong private key
   - a key from the wrong parameter set
4. **Key storage.** The private key is saved as its 64-byte seed (the compact format FIPS 203 §3.3 permits) and
   restored.
5. **File encryption.** Files are processed as streams in authenticated 64 KiB chunks. The demo checks that
   truncation, appended data and corrupted chunks are rejected, and that chunk-boundary sizes round-trip.

## Use it in your code

Copy [`HybridEncryption.cs`](HybridEncryption.cs) into your project (it only depends on `PostQuantum.MLKem` and the
.NET base library).

```csharp
using PostQuantum.MLKem;
using PostQuantum.MLKem.Samples.Encryption;

// Recipient, once: generate a key, publish the encapsulation key, store the private seed safely.
using MLKemDecapsulationKey recipient = MLKemDecapsulationKey.Generate(MLKemParameters.MLKem768);
byte[] publicKey = recipient.EncapsulationKey.ExportEncapsulationKey();

// Sender: import (validates the key) and encrypt.
MLKemEncapsulationKey sender = MLKemEncapsulationKey.Import(MLKemParameters.MLKem768, publicKey);
byte[] envelope = HybridEncryption.Encrypt(sender, "secret message"u8, associatedData: "order:42"u8);

// Recipient: decrypt. Throws AuthenticationTagMismatchException if anything was modified.
byte[] plaintext = HybridEncryption.Decrypt(recipient, envelope, associatedData: "order:42"u8);

// Files and other streams, in authenticated chunks:
using (FileStream input = File.OpenRead("report.pdf"), output = File.Create("report.pdf.mlkem"))
{
    HybridEncryption.Encrypt(sender, input, output);
}
```

## Envelope format (version 1)

| Part | Size | Content |
|---|---|---|
| Header | 7 B | `MLKE`, version 1, parameter set (1/2/3 = 512/768/1024), mode (1 = message, 2 = stream) |
| KEM ciphertext | 768 / 1088 / 1568 B | `Encapsulate` output for the recipient's key |
| Message mode | n + 16 B | AES-256-GCM ciphertext and tag; associated data = header ‖ caller's associated data |
| Stream mode | chunks | ≤ 64 KiB ciphertext and a 16 B tag per chunk; nonce = base nonce ⊕ (chunk index ‖ last-chunk flag) |

The key schedule is `key ‖ baseNonce = HKDF-SHA256(ikm = secret, salt = header, info = label ‖ SHA-256(ek) ‖ SHA-256(kem ciphertext))`.

## Security notes

- **A tampered KEM ciphertext raises no ML-KEM error.** Decapsulation always returns a secret: for a modified
  ciphertext it returns an unrelated pseudorandom one (implicit rejection). The AES-GCM tag check is what detects
  the tampering, so always authenticate what you derive from a KEM secret, as this sample does.
- **Streams release plaintext chunk by chunk.** Each chunk is verified before it is written, but a truncated file is
  only detected at the end. The `decrypt` command therefore writes to `*.partial` and renames it only on success.
- **Key files.** `recipient.key` holds the private seed. It is created with owner-only permissions on Linux and
  macOS and is never overwritten. In production, keep private keys in a key vault, an HSM or an OS-protected store.
- **Sender authentication.** This scheme hides data from everyone but the recipient. It does not prove who sent it.
  If you need that, add a signature (for example ML-DSA, FIPS 204) over the envelope.
- **Hybrid deployments.** Some protocols combine ML-KEM with a classical X25519 exchange (as in X-Wing or TLS hybrid
  groups) to hedge against implementation flaws. That is a protocol decision this sample leaves out.
