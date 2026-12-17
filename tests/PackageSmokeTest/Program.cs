using System.Runtime.InteropServices;
using System.Runtime.Intrinsics.X86;
using System.Security.Cryptography;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Console;
using PostQuantum.MLKem;

// ─────────────────────────────────────────────────────────────────────────────────────────────────
// Consumer smoke test for the PostQuantum.MLKem NuGet package. Uses ONLY the public API, from the
// packed .nupkg, and exits non-zero on the first failed expectation. No test framework, so it also
// runs as a trimmed / Native AOT binary. Output goes through ILogger (never Console); the build
// scripts look for the "AVX2=True, AOT=True" text of the first line, so keep it.
// ─────────────────────────────────────────────────────────────────────────────────────────────────

// Disposing the factory flushes the console logger's background queue before the process exits.
using ILoggerFactory loggerFactory = LoggerFactory.Create(builder => builder.AddSimpleConsole(options =>
{
    options.SingleLine = true;
    options.ColorBehavior = LoggerColorBehavior.Disabled;
}));
ILogger logger = loggerFactory.CreateLogger("PackageSmokeTest");

int passed = 0;
var failures = new List<string>();

void Check(string name, Func<bool> expectation)
{
    try
    {
        if (expectation())
        {
            passed++;
        }
        else
        {
            failures.Add(name);
        }
    }
    catch (Exception ex)
    {
        failures.Add($"{name} — threw {ex.GetType().Name}: {ex.Message}");
    }
}

void Throws<TException>(string name, Action action) where TException : Exception => Check(name, () =>
{
    try
    {
        action();
        return false;
    }
    catch (TException)
    {
        return true;
    }
});

string packageVersion = typeof(MLKemParameters).Assembly
    .GetCustomAttributes(typeof(System.Reflection.AssemblyInformationalVersionAttribute), false)
    .OfType<System.Reflection.AssemblyInformationalVersionAttribute>().FirstOrDefault()?.InformationalVersion ?? "?";

logger.LogInformation("PostQuantum.MLKem {PackageVersion} on {Framework} ({Architecture}, AVX2={Avx2}, AOT={Aot})",
    packageVersion, RuntimeInformation.FrameworkDescription, RuntimeInformation.ProcessArchitecture,
    Avx2.IsSupported, !System.Runtime.CompilerServices.RuntimeFeature.IsDynamicCodeSupported);

// 1. The package README quick start, verbatim ───────────────────────────────────────────────────
Check("README quick start round-trips", () =>
{
    using MLKemDecapsulationKey recipient = MLKemDecapsulationKey.Generate(MLKemParameters.MLKem768);
    byte[] publicKey = recipient.EncapsulationKey.ExportEncapsulationKey();

    MLKemEncapsulationKey sender = MLKemEncapsulationKey.Import(MLKemParameters.MLKem768, publicKey);
    sender.Encapsulate(out byte[] ciphertext, out byte[] senderSecret);

    byte[] recipientSecret = recipient.Decapsulate(ciphertext);

    byte[] aesKey = HKDF.DeriveKey(HashAlgorithmName.SHA256, recipientSecret, 32, salt: null, info: "my-app/v1"u8.ToArray());
    return senderSecret.AsSpan().SequenceEqual(recipientSecret) && aesKey.Length == 32;
});

// 2. Known-answer tests through the public API (vectors from an independent implementation) ──────
foreach (Kat kat in Kat.All)
{
    byte[] seed = Convert.FromHexString(kat.Seed);
    using MLKemDecapsulationKey key = MLKemDecapsulationKey.ImportPrivateSeed(kat.Parameters, seed);
    byte[] dk = new byte[kat.Parameters.DecapsulationKeySize];
    key.ExportDecapsulationKey(dk);
    byte[] ciphertext = Convert.FromHexString(kat.Ciphertext);
    byte[] tampered = (byte[])ciphertext.Clone();
    tampered[0] ^= 1;

    Check($"{kat.Name}: encapsulation key matches KAT", () => Sha256Hex(key.EncapsulationKey.ExportEncapsulationKey()) == kat.EkSha256);
    Check($"{kat.Name}: decapsulation key matches KAT", () => Sha256Hex(dk) == kat.DkSha256);
    Check($"{kat.Name}: decapsulation matches KAT", () => Convert.ToHexStringLower(key.Decapsulate(ciphertext)) == kat.SharedSecret);
    Check($"{kat.Name}: implicit rejection matches KAT", () => Convert.ToHexStringLower(key.Decapsulate(tampered)) == kat.RejectionSecret);
    Check($"{kat.Name}: imported dk decapsulates identically", () =>
    {
        using var imported = MLKemDecapsulationKey.ImportDecapsulationKey(kat.Parameters, dk);
        return Convert.ToHexStringLower(imported.Decapsulate(ciphertext)) == kat.SharedSecret;
    });
    Check($"{kat.Name}: stateless API decapsulates identically", () =>
    {
        byte[] secret = new byte[32];
        MLKemOneShot.Decapsulate(kat.Parameters, dk, ciphertext, secret);
        return Convert.ToHexStringLower(secret) == kat.SharedSecret;
    });
    Check($"{kat.Name}: seed export round-trips", () =>
    {
        byte[] exported = new byte[64];
        return key.TryExportPrivateSeed(exported) && exported.AsSpan().SequenceEqual(seed);
    });
    Check($"{kat.Name}: key pair from the same seed matches KAT", () =>
    {
        using MLKemKeyPair pair = MLKemOneShot.GenerateKeyPairFromSeed(kat.Parameters, seed);
        byte[] exportedSeed = new byte[MLKemKeyPair.PrivateSeedSize];
        pair.ExportPrivateSeed(exportedSeed);
        return Sha256Hex(pair.EncapsulationKey.ToArray()) == kat.EkSha256
            && Sha256Hex(pair.ExportDecapsulationKey()) == kat.DkSha256
            && exportedSeed.AsSpan().SequenceEqual(seed);
    });
}

// 3. Round trips across both API styles, all parameter sets ─────────────────────────────────────
foreach (MLKemParameters p in new[] { MLKemParameters.MLKem512, MLKemParameters.MLKem768, MLKemParameters.MLKem1024 })
{
    Check($"{p}: stateless round trip", () =>
    {
        using MLKemKeyPair pair = MLKemOneShot.GenerateKeyPair(p);
        byte[] ct = new byte[p.CiphertextSize], k1 = new byte[32], k2 = new byte[32];
        MLKemOneShot.Encapsulate(p, pair.EncapsulationKey.Span, ct, k1);
        MLKemOneShot.Decapsulate(p, pair.ExportDecapsulationKey(), ct, k2);
        return k1.AsSpan().SequenceEqual(k2);
    });
    Check($"{p}: stateless encaps → key-object decaps", () =>
    {
        using MLKemKeyPair pair = MLKemOneShot.GenerateKeyPair(p);
        using var key = MLKemDecapsulationKey.ImportDecapsulationKey(p, pair.ExportDecapsulationKey());
        byte[] ct = new byte[p.CiphertextSize], k1 = new byte[32];
        MLKemOneShot.Encapsulate(p, pair.EncapsulationKey.Span, ct, k1);
        return key.Decapsulate(ct).AsSpan().SequenceEqual(k1);
    });
    Check($"{p}: key pair passes FIPS 203 §7.1 check", () =>
    {
        using MLKemKeyPair pair = MLKemOneShot.GenerateKeyPair(p);
        return MLKemOneShot.IsConsistentKeyPair(p, pair.EncapsulationKey.Span, pair.ExportDecapsulationKey());
    });
    Check($"{p}: sizes match FIPS 203 Table 3", () => (p.Name, p.EncapsulationKeySize, p.DecapsulationKeySize, p.CiphertextSize) switch
    {
        ("ML-KEM-512", 800, 1632, 768) => true,
        ("ML-KEM-768", 1184, 2400, 1088) => true,
        ("ML-KEM-1024", 1568, 3168, 1568) => true,
        _ => false,
    });
}

// 4. Failure behaviour a consumer relies on ──────────────────────────────────────────────────────
{
    MLKemParameters p = MLKemParameters.MLKem768;
    using var key = MLKemDecapsulationKey.Generate(p);
    byte[] badKey = key.EncapsulationKey.ExportEncapsulationKey();
    badKey[0] = 0xFF;
    badKey[1] |= 0x0F; // coefficient 4095 ≥ q

    Throws<CryptographicException>("invalid encapsulation key is rejected", () => MLKemEncapsulationKey.Import(p, badKey));
    Throws<CryptographicException>("wrong ciphertext length is rejected", () => key.Decapsulate(new byte[p.CiphertextSize - 1]));
    Throws<CryptographicException>("corrupted decapsulation key is rejected", () =>
    {
        byte[] dk = new byte[p.DecapsulationKeySize];
        key.ExportDecapsulationKey(dk);
        dk[^40] ^= 1;
        MLKemDecapsulationKey.ImportDecapsulationKey(p, dk);
    });
    Throws<ArgumentException>("wrong seed length is rejected", () => MLKemDecapsulationKey.ImportPrivateSeed(p, new byte[63]));
    Check("mismatched key pair fails §7.1 check", () =>
    {
        using MLKemKeyPair a = MLKemOneShot.GenerateKeyPair(p);
        using MLKemKeyPair b = MLKemOneShot.GenerateKeyPair(p);
        return !MLKemOneShot.IsConsistentKeyPair(p, a.EncapsulationKey.Span, b.ExportDecapsulationKey());
    });

    var disposed = MLKemDecapsulationKey.Generate(p);
    disposed.EncapsulationKey.Encapsulate(out byte[] ct, out _);
    disposed.Dispose();
    Throws<ObjectDisposedException>("disposed key refuses to decapsulate", () => disposed.Decapsulate(ct));
}

// 5. Thread safety of a shared key ────────────────────────────────────────────────────────────────
Check("concurrent decapsulation on one key", () =>
{
    using var key = MLKemDecapsulationKey.Generate(MLKemParameters.MLKem768);
    var pairs = Enumerable.Range(0, 16).Select(_ =>
    {
        key.EncapsulationKey.Encapsulate(out byte[] ct, out byte[] ss);
        return (ct, ss);
    }).ToArray();
    int mismatches = 0;
    Parallel.For(0, 400, i =>
    {
        var (ct, ss) = pairs[i % pairs.Length];
        if (!key.Decapsulate(ct).AsSpan().SequenceEqual(ss))
        {
            Interlocked.Increment(ref mismatches);
        }
    });
    return mismatches == 0;
});

// ─────────────────────────────────────────────────────────────────────────────────────────────────
foreach (string failure in failures)
{
    logger.LogError("  FAIL  {Check}", failure);
}

if (failures.Count == 0)
{
    logger.LogInformation("PASS  {Passed} checks", passed);
    return 0;
}

logger.LogError("FAILED  {Failed} of {Total} checks", failures.Count, passed + failures.Count);
return 1;

static string Sha256Hex(byte[] data) => Convert.ToHexStringLower(SHA256.HashData(data));

/// <summary>One known-answer vector per parameter set (first vector of TestVectors/mlkem-vectors.json, from kyber-py).</summary>
internal sealed record Kat(
    string Name, MLKemParameters Parameters, string Seed, string EkSha256, string DkSha256,
    string Ciphertext, string SharedSecret, string RejectionSecret)
{
    public static readonly Kat[] All =
    [
        new("MLKem512", MLKemParameters.MLKem512,
            Seed: "4191d6d3dc3a94cf03a8459a9f93d2024bfccba88abbde9b5846ba7be3f50295a776540c4c0ffe015c9246afe254e02f300a7721ec49d7eff66f2643a50252ed",
            EkSha256: "b007bee5f2dcfd05fc105fd67ab5497202d4a7180f27865d2eef0bdb91f918b9",
            DkSha256: "0c37fe9b09902827b2ccc898d87e10a1603d7e1c5422981550ee08d0e8151352",
            Ciphertext: "c4a8e00edf5168087da46221813c8b81feadd609c9af59f07469d3d943ec16141b5ccf80b89dabd43b9715786f81ddf2d68d1b2f8c36a0e67d19ce59bdad81ace0eb9756feb5220912f80377a5a725473923a04ace7d6293b3dd9032f3970e88871b03f5e823e4c1af8e7546de4270363cb121a157bedc343cdfba933007f0c74f18283616ef4d43380700d5e524a394c13776b8257862c433eae61870c965b1dbe05211db48fcfdc82baa54f221dc4733b0fa6d5ad2d2159a6555e57954609e1195eeab6259283007dfcc7b5908938c999d997be3dd7b190b60d2d99c1b1c4ec8b3ade3bb8a1ab9960be9294861f6d90b24d68abf4ad559833be4b8abeec18ccadf0029f296bdae405276b426e6a6af696720f83d40e7bdb586b392ce690210626b54b11391f016c99ff4d5b20e7bf730316d04b69ee8fe85155801c5bf70aef661ac44a2f123d26fc5e9509083700355349872ef4dc1cf7d79d79be8ac4cfad634c7d86ea45d2d59c1c4edc5de1d091877ecabfacb964924f1c45b639d253c3a90da638a94568208068d63080b2666bedc9f5bfdd8b461ad438ef1a1bd2dd6a2387bc6ae7953b328c449c9cbc2fe2246f4c00d125c7d2ff264c10836e8a22a52425e1e9f6a506ef377b378e07521ad4c596d72cb450433df61bf54362e3b10061cf64aac1cc6aa3888c71c00a109e370e934a61aa795b6d60c9fc248bc0096bd158e7484e14eedcbd734331e54bd78104bbe74573bf7adcfc91cd3bbf2414716918ef782e43061cc6961e604c5696a87659df394c0720d8b4103c9a6cbf651fe5c890faa12f86caf58d5de575786eaf60fca7355c40cf51065ce4801193b3e68f4825a5d1be25ab956523633bffc65b2829a5f5ad75a95f56f551fbd2d1c8d4e76315b0bfbc53fc1a7a83f4991362b4616b9a22c68d395139f0f4ca0c70885e5cf65adf27e6c4222116264751ac242276d4a19f7792f95f36167d3bec17c1435c217bdd027b1514c8a719b3b5460baa39c322642b64f4f921703c0038d575bfcafdcdfbc3881e4bf549108cfb25d00e9f14273310351065f13eabfe5771b26",
            SharedSecret: "8117cd7ea2e7be7546522abf294d2bc70e1283c4833cb57b92aab76f8a1c2fd7",
            RejectionSecret: "9a4193e0b67559510387040b537072f8a50ae2bac1d66822aff6b6915f0aaeeb"),
        new("MLKem768", MLKemParameters.MLKem768,
            Seed: "7017dd6b3eefecbfbc8e2edace50aee01f0510eca5c4e4471ca967bd9adff2c51090920fa5d581d8758c529e74124c160b652b330e6f36bfe4906347217818ac",
            EkSha256: "a3fad0e8eec2af0a4ee980f4253f08c3059dc6b3244910e0cca9d6dbf5128f09",
            DkSha256: "d3f8c8df3f8bce63fc5cca4b8d73b6270d19e53e183cbd9bac5b92d09b00e2e3",
            Ciphertext: "549cf42edd12385294362e51c1cf7d142cdc00ffd958eca23f8e1f4dd094dd392065502b03928cbecd664562ca18f750b6e0ee4fd3b1715c7a43e26f3070be4bbc3e16881f355a3556c3d9a8a0c54dd4045ea01a3e4c8a7fbeeb37e350137c1fcbae4f538f080ff515e8c3ee6821616160df0d5a98c1298b486dbd4f1ad09e7475388a0241ee1d805d8d3a489a7188ded54a81f613b273c18a7e2a1ea14efcdb27a63e9e4c5824b5a409b8264bdc625aa3323108a11909c2a33dfe511972a3ce8d66f7517bb11cd5a13e2f70a77bdf3c04d68989f1e8007bc2ba3d1803b8716e12666ffa8b776707a3f959b6bc6a52979fcb58ede25f705524064ee85691d6a3c6d5545e533ceb3bac3ea091526107e015c9ff9976dabfb4885c8babe5c868c91d6229d3f533c490a40b841e8a493163e7e690cb479a856fcf1edde068e38f22c8cd07183d78ff51af172963e926615f736797edbaa74be0fcd65672a7c0ffd5d6fa18c26283d5b62f1d442229849841011141d7f8ab06793c1e331ea9ffb76ab1801ff3ebbad48d462395359ebf493f30d9f3377e0c7c9a4c3b1eabb2a94b6d89fcab2933c4c4e0fee6f3a86ea8e6a0e65341a20b0f914950e7eb9eaac48024d0988f2dc13a4b7b0cf96a7a90b755d1a364819b9e05e05afca71bdd1e92d67fe27f5e231d96ac90695eeb0d1180fa83e28c49962bbc81d84f3a9a9b18b87f5f41f90dbd3a752b7dfeb1783b7c8872f9be912ef1a94464f3f9723d0e463df393036cebc0e093aface08d61c0e59750162508bcec4ea5762d94be4becfb9595370cae47a5367e2a0501412b7a7a3e76017da0297f0c9e3b5c54434a0f520161db4c224ebfcaa1366e3a28f5e4d77f062a6041d9be5830dc6fb6f04e63df82f73e5ac606b32f8e98f5a1bd070ca141ffe4ddedc53c94f58ac378b2958782bc0912da18e0dfec477c34a08635850cb41a20b18d6ed794d5bd0a4818f1ff6e6cd9e4c8baaf7c665c6651bd319c8c0b806c221a1d81782ab551c57aecd5e0f5ed84b7cea78e7f15fffced818abb2900df3688b6d4fccbf803f48871f41435f788d574e273cf64a02b53c07428fdb87bb41e359520733831d6970c94b69f14ccaba9ce506ed610330300df83e0337f61bfd2d25a08b7f0cec7a4fbddc82b5e1787f9a327bc5afa6e8c2fa4c13d65844201e9ac80471de3b898ac49f02131e53d06c404ed04f86ebe08e54e91951500c3581893fb92f237b9fe9ade50e0587584a4d8cd7785a116a8536d1374ce9227fbe0b7353d55e1d4489995a26616ce5d95b41c3458d89102d3ad2724a09ab6b90ef48a92c4ba23a8d7c02ad77c99a1f5f6a4ec16e6dcf6f590ec5a43e0d03340ec8d9a770f75e7306ca1490424761f88f5ab71482bc741bbaf234f489a871827c954e77455b605db377a5b40df41fe869b253f95dfc320ebaeccd90dbfc2ec068de0b1925f4878111c4bfa297e309f51f993d5bc5fcc0da0d0a43dd3e02d28d7470551360471bbeeb3c92e81f64cbf4133e4d455",
            SharedSecret: "23a31d73f36d5b90a75367cb029aa1553f6deb045837f66ca84587cc434b5955",
            RejectionSecret: "ed1705ee652a10e7ac99b4f098b6e24e32f4aa7c66366da4908c386b5411012e"),
        new("MLKem1024", MLKemParameters.MLKem1024,
            Seed: "7585b2ccce8bbe186e5a89a35e309e539964dc50e097cbbab4ccce823b7b22ea6d0ef844acbc0e2108aabf4a129ecabba2a159b2db07d38f815f5703dcaad050",
            EkSha256: "cf183bc39b537e9d5ee261daf0a400460764cac1b37c95c9567fb38c40bf57ec",
            DkSha256: "17cec670eb17ee6c4479ef155c26b7bf8d7a25203c2a4635cea06b59ad488c38",
            Ciphertext: "806334cce009c01d68739801679a3a03afa996371858d434b701cdc5d91296d607219154556d90e649f06b5a01d91bb06a4a7e24bd008b2aa36c8b08307d90ed096d9761112061b951d976abe66af401f06ed11cd5a72575dc99e8b4d5dd12a3e7851730292794a53761ce1867b9eb3aff0370f90be5240f6ce8afcb550a168960f6709a2684aa2d2356cd50cee206a2f9ef4a53d72f651274c6b414a5c4bc57dbfbc4545b4bcaad1d64a7c724941ea563cfb83d0af16689a5ff0db043aaab0cfec36d613d0d87d6d34825dccb61b9018fd7100e9db3b1b199498d2567ea528eab873d5b3d9c5a51e13062f4643aed68f8d72c506282e300a383c1b5f1fcdd169aac031a822bc02ebd084ade4d8ce0bb572092ebee3b3492ddc3ad07617691d345ba930c19211c4be70aad66b2c1104cb1c6db86641a6a8335bac3719e0d0489775724a10b3d7a3732f9bc599123fd3a06ec751775847bb6f2410398ddd60a99633394e61cbc4bed19f3d862e9574a69eabffb5a51d7bcafe6b7860bdb0efa26f3df98f05efdd6c8ed4248019196dab3c782706105808f552f556061fb0f17e7d99075ab04e5bf40f21480ac8297e94b1d87a925bf0c545441d2dbb88ebfe47a1fcae8543f175db7bd70c0b1d876f34a4613c52e97051904bb6563d2678719bbb042475f4fa9eaec9c4a992d2b6d85037c15f8cb41f8bf64b503f90834690246ebbfe0068ecf769a6982c6ed0e82079bf519f373e64e16a1592ece300abf5041550f71f1c61b1780e3b0873e04eb4cc46f60fc1378fd9e9c0efe00eeb66e0daf6b8e1ef1057f013426ff33b1051b62c2f276867f34c7512809dd2f93c3619d9713deeb56347d0c67e580679e7f8f43536738b9346132da72ebc9384213f3667ec8196cae5443e93d1f39033d49b4665c88e9f2cfa2b7fbc74076f29836e79a3acef3de6118aad818d8e215549bdc102411e0df8244bf6616cf07b5a19cbf676ecefcd9fe43ffeb6b2f332daebdd9f3987e29d7ca259ca34b9b17b27e5b3c3f838639f8ee4205edc2a258b46d46c94009b988eef17f4b07825c2576454275ce00d1d36b938af4c2cbf4814c8c9eae1d05f9acae73c1e89c00d5e94d2cdce9299c9123fbbd9ee2031ab93aec2f399c679ee6a7b28f1e9af8aef214404dcd3f96cdc1871ff39c39fc64d501b62a4f26268f28e212b32b8176caad5251653c4be9e6257e50a32492c26efcf45dc98374bb8f881f680b6576fb32fb3d5ccfc0661ae84ea119caeefd2f3777310395fc0716bb4ec7508f6da15754cd834a1f2b5f659d00a01b089d81804f50d4cfa89e24f57ee8f605052d775ff7177f9b59ad8de992f1493803df898c1ddd9054d7cf756bf7ffbab727590a7ce41d15cda30155308c82b9298972a5b7422e84d080c93f3230bd00cf763b3538d006eaea0a508743f9de58d2190221838156eade53907b6c6aa6588a4d28f6e4fee7d96a9dd043adacce3ce4dbeae6d8b019b2f1c694a1f95d6fb9b755e7369a21537c98d3cb82de8b754176d0077746f0e545342683cdc022e5d7f9392f28bd2f84b278d9ba8c3c4213a3b3df4741a6caf24a1c4da4e68b634e8025e89c87d8e2534baa08c2f0b73abccee8958b7f0b0d1e6af1adf040176b5e6541eb5f263bffca58f9f41590ac59f3ca585b3c14c6a8cf76a26628c5f21c011fe65c52e8656d309d5ff3602be26898ce907fd15b8bdf3133dfa27a2b0e5393d6bc2993fc4f3f5adf3efc98a17f7beb2be97ffb635f824e2f88d196fb0bba35a7d0cfd497bcbf05e7ffbe0df574d11c9f517fc7c4fb8cb4f28f86c5fa9bc28a260b6e4643862e2009f1dc0f5283c31f4c7d38e9638aadbbd0c69899ed75123bfa10ff468c1aa850b7ed342deb25ba1b35907c80fa2fd85317af99242692827f0b6ad091f3e1b0b0edf2715abd7787f249c944994a4975047bd51a0752dabe5ec5cf65b4354aaa49211c8d1cafef69f669858854b4ee57779c728273c2ff0bf2375167b7ced4c47423b6eb403b590a30451083c1ffac034c7c509560d403b1f1535d8c4d1d3b1f32d035305241005f6aa293eb046582bfbc8224dbfa3ac6e3a42ba52f0f58fbcf328e719864a976ba68389dff5f50815abaaf0920387d08665dbbaab9a757edfd67fc202572bb14a68e183104c227c9c408bf8a93e95477ade44139e303c64846d7e4822812ed9a83",
            SharedSecret: "deceff30ce30f252488cd0dc4a2fcb795282b9f4d1274518ccd42e91df8f0b32",
            RejectionSecret: "ad6fece27b3ccdb17f1070d6e365292c080684d94cd2c242c8f3961e35aad627"),
    ];
}
