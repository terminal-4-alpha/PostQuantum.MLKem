# Reviews

Point-in-time review records, newest first. Each describes the code as it was on that date; none describes the
current state, which is in the [FIPS 203 conformance checklist](../FIPS203-CONFORMANCE.md) and the
[verification report](../VERIFICATION.md).

**How these reviews were done.** All were performed with AI assistance: the two reviews of 2026-12-16 by the AI
assistant that wrote the code, the review of PR #1 by three separate AI agents with no access to the authoring
session, and the audit of `main` by an AI assistant with a scratch test harness. No independent human cryptographic review has been done yet; it is listed under
[Known gaps](../FIPS203-CONFORMANCE.md#known-gaps).

"v1", "v2" and "v3" in the older records are internal revisions of the code before its first release, not package
versions.

| Date | Review | Scope | Outcome |
|---|---|---|---|
| 2026-12-17 | [Audit of `main`](2026-12-17-audit-of-main.md) | `main` at `9e8255f`: NIST ACVP vectors, BouncyCastle differential tests, fuzzing, timing, CI and repository settings | No implementation defect; 10 findings in CI, tests, docs and settings: 8 fixed in PRs #2–#8; repository protection and RFC 9935 encodings pending |
| 2026-12-17 | [Independent review of PR #1](2026-12-17-pr-1-independent-review.md) | Crypto core, public API and tests, build/CI/docs; three independent AI agents | 11 findings, all fixed |
| 2026-12-16 | [Code review v3](2026-12-16-code-review.md) | Five-axis review of all shipped code, by the AI assistant that wrote it | Dispose race (critical) found and fixed |
| 2026-12-16 | [Security and performance review](2026-12-16-security-and-performance-review.md) | v1 → v2 rewrite: FIPS 203 §3.3 hygiene, side channels, performance | 4–12× faster, zero allocations, hygiene gaps fixed |
