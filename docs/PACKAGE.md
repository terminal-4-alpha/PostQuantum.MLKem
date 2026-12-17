# PostQuantum.MLKem

Managed, allocation-free **ML-KEM (FIPS 203)** for .NET 10 and .NET 11: post-quantum key encapsulation with
ML-KEM-512 / 768 / 1024. Runs everywhere .NET runs (no OS crypto provider needed), AVX2-accelerated on x64,
trim- and Native-AOT-compatible.

Source, issues and docs: <https://github.com/terminal-4-alpha/PostQuantum.MLKem> — including the
[FIPS 203 conformance checklist](https://github.com/terminal-4-alpha/PostQuantum.MLKem/blob/main/docs/FIPS203-CONFORMANCE.md).

> **Production note:** this is not a CMVP-validated module. When `System.Security.Cryptography.MLKem.IsSupported`
> is true (OpenSSL ≥ 3.5, Windows with PQC), prefer the built-in type. Use this package for portability
> (macOS, older OpenSSL), testing and interoperability.

## Quick start

```csharp
using PostQuantum.MLKem;

// Recipient: create once, store the 64-byte seed (or encoded key) in your secret store.
using MLKemDecapsulationKey recipient = MLKemDecapsulationKey.Generate(MLKemParameters.MLKem768);
byte[] publicKey = recipient.EncapsulationKey.ExportEncapsulationKey();   // share this

// Sender: import once (validates + pre-expands), then encapsulate as often as needed.
MLKemEncapsulationKey sender = MLKemEncapsulationKey.Import(MLKemParameters.MLKem768, publicKey);
sender.Encapsulate(out byte[] ciphertext, out byte[] senderSecret);      // send ciphertext

// Recipient
byte[] recipientSecret = recipient.Decapsulate(ciphertext);              // == senderSecret
```

The 32-byte shared secret is key material, not a data key: derive keys with HKDF and encrypt with an AEAD.

```csharp
byte[] aesKey = HKDF.DeriveKey(HashAlgorithmName.SHA256, recipientSecret, 32, salt: null, info: "my-app/v1"u8.ToArray());
```

ML-KEM never encrypts data itself. For complete message and file encryption (ML-KEM → HKDF → AES-256-GCM, with
streaming, tamper detection and key files), see the
[encryption sample](https://github.com/terminal-4-alpha/PostQuantum.MLKem/tree/main/samples/PostQuantum.MLKem.Samples.Encryption).

## Which API?

| Need | Use |
|---|---|
| Repeated operations with the same key (servers, sessions) | `MLKemDecapsulationKey`, `MLKemEncapsulationKey` — validate and expand once, thread-safe |
| One-off operations on raw bytes | `MLKemOneShot.GenerateKeyPair / Encapsulate / Decapsulate` (span-based, allocation-free) |
| Persist a private key (recommended: the 64-byte seed) | `TryExportPrivateSeed` or `MLKemKeyPair.ExportPrivateSeed` → `ImportPrivateSeed` or `MLKemOneShot.GenerateKeyPairFromSeed` |
| Persist or exchange the encoded decapsulation key | `ExportDecapsulationKey` → `ImportDecapsulationKey` |
| Vet a key pair received from elsewhere | `MLKemOneShot.IsConsistentKeyPair` (FIPS 203 §7.1) |

## Sizes (bytes)

| Parameter set | Encapsulation key | Decapsulation key | Ciphertext | Shared secret |
|---|---:|---:|---:|---:|
| `MLKemParameters.MLKem512` | 800 | 1632 | 768 | 32 |
| `MLKemParameters.MLKem768` (recommended) | 1184 | 2400 | 1088 | 32 |
| `MLKemParameters.MLKem1024` | 1568 | 3168 | 1568 | 32 |

## Behaviour you should know

- **Invalid keys throw** `CryptographicException` (FIPS 203 §7.2/§7.3 checks). Wrong ciphertext *length* throws.
- **A tampered ciphertext of the right length does not throw**: it yields an unrelated pseudorandom secret
  (implicit rejection). Authenticate whatever you derive from it (AEAD tag, MAC).
- **Dispose decapsulation keys and key pairs.** Secrets are wiped on `Dispose` (finalizer as a safety net). Keys are
  only ever copied out, so a wipe can never happen under code that still uses a key. The copies you receive, and
  `byte[]` results such as shared secrets, are yours to zero (`CryptographicOperations.ZeroMemory`).
- **Seeds must be random.** `GenerateKeyPairFromSeed` and `ImportPrivateSeed` restore a key from a stored 64-byte seed
  that came from key generation (FIPS 203 §3.3). Never derive a seed from a password or another low-entropy value.
- ML-KEM provides confidentiality of the shared secret, not authentication of the peer: pair it with signatures,
  mTLS or a hybrid (X25519 + ML-KEM-768) handshake.
- **Native AOT on x64:** AOT compiles for a baseline CPU by default, which disables the AVX2 fast path (results are
  identical, just slower). If your servers are Haswell (2013) or newer, add
  `<IlcInstructionSet>x86-64-v3</IlcInstructionSet>` to the app's project file.
