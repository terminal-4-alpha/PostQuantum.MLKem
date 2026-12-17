# PostQuantum.MLKem

Managed **ML-KEM** ([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)) for .NET 10 and .NET 11: post-quantum
key encapsulation with ML-KEM-512, ML-KEM-768 and ML-KEM-1024. Pure managed code with no OS crypto dependency,
AVX2-accelerated on x64, and trim- and Native-AOT-compatible. Encapsulation and decapsulation through the span
overloads allocate nothing.
Verified in CI on Linux x64, Linux ARM64 and Windows x64.

```bash
dotnet add package PostQuantum.MLKem
```

Source and documentation: <https://github.com/terminal-4-alpha/PostQuantum.MLKem>, including the
[FIPS 203 conformance checklist](https://github.com/terminal-4-alpha/PostQuantum.MLKem/blob/main/docs/FIPS203-CONFORMANCE.md),
the [changelog](https://github.com/terminal-4-alpha/PostQuantum.MLKem/blob/main/CHANGELOG.md) and the
[security policy](https://github.com/terminal-4-alpha/PostQuantum.MLKem/blob/main/SECURITY.md).

> **Built-in type first.** Where `System.Security.Cryptography.MLKem.IsSupported` is true (Linux with OpenSSL 3.5 or
> later, and Windows versions whose CNG includes ML-KEM), prefer that type. If you need FIPS 140-3 validation, you
> must use it, on a validated OS module running in FIPS mode: this package is not a validated module. Use this
> package where the built-in type is unavailable, and for testing and interoperability.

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

The 32-byte shared secret is key material, not a data key: derive keys with HKDF and encrypt with an AEAD, then zero
the secret.

```csharp
using System.Security.Cryptography;

byte[] aesKey = HKDF.DeriveKey(HashAlgorithmName.SHA256, recipientSecret, 32, salt: null, info: "my-app/v1"u8.ToArray());
CryptographicOperations.ZeroMemory(recipientSecret);
```

ML-KEM never encrypts data itself. For complete message and file encryption (ML-KEM → HKDF → AES-256-GCM, with
streaming, tamper detection and key files), see the
[encryption sample](https://github.com/terminal-4-alpha/PostQuantum.MLKem/tree/main/samples/PostQuantum.MLKem.Samples.Encryption).

## Which API?

| Need | Use |
|---|---|
| Repeated operations with the same key (servers, sessions) | `MLKemDecapsulationKey`, `MLKemEncapsulationKey`: validate and expand once, thread-safe |
| One-off operations on encoded keys | `MLKemOneShot.Encapsulate` / `Decapsulate` (span-based, no allocation; validate the key on every call) |
| A new key pair as bytes, to store or transmit | `MLKemOneShot.GenerateKeyPair`, which returns an `MLKemKeyPair`: the public key as `EncapsulationKey`, the secrets only through `ExportDecapsulationKey` and `ExportPrivateSeed`. Dispose it when done. |
| Store a private key (recommended: the 64-byte seed) | Export with `MLKemDecapsulationKey.TryExportPrivateSeed` or `MLKemKeyPair.ExportPrivateSeed`; restore with `MLKemDecapsulationKey.ImportPrivateSeed` or `MLKemOneShot.GenerateKeyPairFromSeed` |
| Store or exchange the encoded decapsulation key | `ExportDecapsulationKey` on either type; restore with `MLKemDecapsulationKey.ImportDecapsulationKey` |
| Vet a key pair received from elsewhere | `MLKemOneShot.IsConsistentKeyPair` (FIPS 203 §7.1) |

## Sizes (bytes)

| Parameter set | Encapsulation key | Decapsulation key | Ciphertext | Shared secret |
|---|---:|---:|---:|---:|
| `MLKemParameters.MLKem512` | 800 | 1632 | 768 | 32 |
| `MLKemParameters.MLKem768` (recommended) | 1184 | 2400 | 1088 | 32 |
| `MLKemParameters.MLKem1024` | 1568 | 3168 | 1568 | 32 |

## Storing a private key

Store the 64-byte private seed (the compact format FIPS 203 §3.3 permits) **together with the parameter set**: the
seed alone does not say which parameter set it belongs to.

```csharp
// Save: export the seed and the parameter-set name, write both to your secret store
// (key vault, HSM, DPAPI, Keychain), then zero the buffer.
byte[] seed = new byte[MLKemKeyPair.PrivateSeedSize];
if (!recipient.TryExportPrivateSeed(seed)) throw new InvalidOperationException("Key was imported without its seed.");
string parameterSet = recipient.Parameters.Name;                     // "ML-KEM-512", "ML-KEM-768" or "ML-KEM-1024"
SaveToSecretStore(parameterSet, seed);                               // your code
CryptographicOperations.ZeroMemory(seed);

// Restore: read both back and regenerate exactly the same key.
(string storedName, byte[] storedSeed) = LoadFromSecretStore();      // your code
MLKemParameters parameters = storedName switch
{
    "ML-KEM-512" => MLKemParameters.MLKem512,
    "ML-KEM-768" => MLKemParameters.MLKem768,
    "ML-KEM-1024" => MLKemParameters.MLKem1024,
    _ => throw new InvalidDataException($"Unknown parameter set '{storedName}'."),
};
using MLKemDecapsulationKey restored = MLKemDecapsulationKey.ImportPrivateSeed(parameters, storedSeed);
CryptographicOperations.ZeroMemory(storedSeed);
```

A seed must come from key generation (`Generate`, `GenerateKeyPair`, or 64 bytes from a cryptographically secure
random generator such as `RandomNumberGenerator`). Never derive one from a password or any other low-entropy value.

## Errors and exceptions

| Situation | Result |
|---|---|
| Invalid key (FIPS 203 §7.2/§7.3 checks) or wrong ciphertext length | `CryptographicException` |
| Wrong buffer size, overlapping buffers, or a seed that is not 64 bytes | `ArgumentException` |
| Using a disposed key | `ObjectDisposedException` |
| Ciphertext of the right length but modified | **No exception**: decapsulation returns an unrelated pseudorandom secret (implicit rejection) |

The last row is by design. Your application notices tampering only when it authenticates what it derived from the
secret, for example when an AEAD such as AES-GCM rejects the tag.

## Behaviour you should know

- **Dispose decapsulation keys and key pairs.** Secrets are wiped on `Dispose`, with a finalizer as a safety net.
  `Dispose` on an `MLKemDecapsulationKey` returns immediately: calls already running finish normally, the wipe
  happens after the last one, and new calls throw `ObjectDisposedException`. `MLKemKeyPair` only hands out copies of
  its secrets. The copies you receive, and `byte[]` results such as shared secrets, are yours to zero with
  `CryptographicOperations.ZeroMemory`.
- **No peer authentication.** ML-KEM keeps the shared secret confidential but does not prove who is on the other
  side: add signatures or mTLS. For transport security, also consider a hybrid key exchange (X25519 + ML-KEM-768).
- **Imported decapsulation keys are exported canonically.** FIPS 203 does not check the secret part ŝ of an encoded
  decapsulation key. A coefficient encoded as q or more is reduced modulo q, so the key works exactly like its
  canonical form, and `ExportDecapsulationKey` writes that canonical form: it can differ from the bytes you imported.
  Keys this library or any FIPS 203 implementation generates are always canonical.
- **Native AOT on x64:** AOT compiles for a baseline CPU by default, which disables the AVX2 fast path (results are
  identical, just slower). If your servers are Haswell (2013) or newer, add
  `<IlcInstructionSet>x86-64-v3</IlcInstructionSet>` to the app's project file.
