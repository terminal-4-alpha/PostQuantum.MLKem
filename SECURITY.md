# Security policy

## Reporting a vulnerability

Please report suspected vulnerabilities privately through GitHub's
[private vulnerability reporting](https://github.com/terminal-4-alpha/PostQuantum.MLKem/security/advisories/new)
(Security tab → *Report a vulnerability*). Do not open a public issue.

If that option is not available, open an issue titled "Security contact request" **without any details**, and the
maintainer will set up a private channel.

Please include:

- the affected version and target framework (`net10.0`, `net11.0`, Native AOT)
- the platform and CPU (x64 with or without AVX2, ARM64)
- a description of the impact and, if possible, a minimal reproduction

You can expect an acknowledgement within 7 days. Once the issue is confirmed and fixed, it will be disclosed in a
GitHub security advisory and in `CHANGELOG.md`.

## Supported versions

| Version | Supported |
|---|---|
| Latest 1.x release | ✅ |
| Older releases | Upgrade to the latest 1.x |

## Scope

In scope:

- deviations from FIPS 203
- secret-dependent timing (branches, divisions, memory access) in the managed code paths
- secret material that outlives `Dispose`
- gaps in the FIPS 203 input checks (§7.2 and §7.3)
- the packaging and release pipeline

Known limitations are documented and are not vulnerabilities by themselves. They are listed under
[Known gaps](docs/FIPS203-CONFORMANCE.md#known-gaps), in particular:

- This is not a CMVP-validated module.
- Managed code has no formal constant-time guarantee from the JIT.
- Register spills cannot be wiped.
- There is no protection against power or electromagnetic side channels.
