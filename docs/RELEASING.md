# Releasing PostQuantum.MLKem

Releases are built, verified and published by CI (`.github/workflows/ci.yml`). There is no manual
`dotnet nuget push` and no stored NuGet API key: the workflow obtains a short-lived key from nuget.org through
[Trusted Publishing](https://learn.microsoft.com/nuget/nuget-org/trusted-publishing), which uses GitHub's OIDC
identity token.

## One-time repository setup

1. **nuget.org Trusted Publishing policy.** On nuget.org, open your account, then *Trusted Publishing*, then
   *Add policy*:
   - Repository owner: `terminal-4-alpha`
   - Repository: `PostQuantum.MLKem`
   - Workflow file: `ci.yml`
   - Environment: `release`
2. **Repository secrets** (Settings → Secrets and variables → Actions):
   - `NUGET_USER`: the nuget.org profile name that owns the policy. Use the profile name, not an email address.
   - `FORBIDDEN_TERMS`: newline-separated terms that must never appear in the repository or its history. CI scans
     for them on every push and pull request (pull requests from forks get no secrets and only see a warning), and
     a release fails if this secret is missing.
   - Delete any old `NUGET_API_KEY` secret: nothing uses it any more.
3. **`release` environment** (Settings → Environments → New environment → `release`):
   - Required reviewers: yourself, so every publish waits for an explicit approval.
   - Deployment branches and tags: *Selected branches and tags*, add the tag rule `v*`. (The workflow itself only
     reacts to tags matching `v[0-9]*`; the broader `v*` rule here and in the ruleset below simply covers them.)
4. **Rulesets** (Settings → Rules):
   - Protect `main`: require a pull request and the `linux-x64`, `linux-arm64` and `windows-x64` checks.
   - Protect tags matching `v*`: restrict creation to yourself and block deletion and updates, because a published
     version is permanent.
5. **Private vulnerability reporting** (Settings → Code security → Private vulnerability reporting → Enable), so the
   reporting link in [SECURITY.md](../SECURITY.md) works.

## Cutting a release

1. In a pull request:
   - Set `VersionPrefix` in `Directory.Build.props` to the version you are about to release. CI takes the version
     from the tag and ignores `VersionPrefix`, which only names local builds; keeping the two equal avoids confusion.
   - In `CHANGELOG.md`, rename `[Unreleased]` to `[1.0.0] - <date>` and update the link reference at the bottom.
   - For the first release, remove the "not on nuget.org yet" note from the README's Install section.

   Merge it while signed in as terminal-4-alpha, with a merge commit or a rebase, not a squash, so the reviewed
   commits are the ones on `main` (see [Repository policy checks](#repository-policy-checks)).
2. Tag the merged commit on `main` and push the tag:

   ```bash
   git switch main && git pull
   git tag v1.0.0
   git push origin v1.0.0
   ```

3. CI then does the following:
   1. The **build** job checks the tag format (`v<major>.<minor>.<patch>[-prerelease]`) and checks that the tagged
      commit is on `main`. It then builds the package with the version taken from the tag (`--version 1.0.0`), runs
      every test, the sample and the smoke tests on three platforms, and logs the package SHA-256.
   2. The **publish** job waits for your approval in the `release` environment. It then checks that the artifact is
      exactly `PostQuantum.MLKem.<tag version>.nupkg` with its `.snupkg`, records a build-provenance attestation,
      obtains a one-hour API key through OIDC and pushes both packages.

## What fails a release on purpose

| Situation | Result |
|---|---|
| Tag not on `main` (for example on a feature branch) | Build job fails at the release gate |
| Tag that is not a version (`v1`, `vendor-x`) | `vendor-x` does not match the workflow's `v[0-9]*` filter, so nothing runs; `v1` runs and fails the release gate |
| Version already on nuget.org | Push fails (no `--skip-duplicate`), so the run is red |
| `FORBIDDEN_TERMS` or `NUGET_USER` missing | Guard step or publish job fails |
| Any commit not attributed to terminal-4-alpha | Identity guard fails |

## Pre-releases

Tag `v1.1.0-rc.1` to publish the pre-release `1.1.0-rc.1`. The version always comes from the tag, so a pre-release
tag can never publish a stable version.

## Verify a release

The attestation covers the package exactly as CI built it. Download the `nuget-packages` artifact from the release
run (Actions → the run → Artifacts), then verify it. Workflow artifacts are deleted after the repository's retention
period (90 days by default), so keep a copy of the attested `.nupkg` and `.snupkg` with your release records.

```bash
gh attestation verify PostQuantum.MLKem.1.0.0.nupkg --repo terminal-4-alpha/PostQuantum.MLKem
```

Its SHA-256 also matches the value logged by the build and publish jobs. A package downloaded from nuget.org has a
different SHA-256, because nuget.org adds its repository signature to every package it serves; the files inside
(for example `lib/net10.0/PostQuantum.MLKem.dll`) are identical to the attested package's.

## Repository policy checks

CI enforces two repository policies on every push and pull request (`linux-x64` job):

- **Commit attribution.** Every commit's author must be the terminal-4-alpha account, identified by its GitHub
  no-reply address, under either its login (`terminal-4-alpha`, local commits) or its display name
  (`Terminal 4 Alpha`, merges and squashes made in the web UI). The committer must be the same account or GitHub
  itself, which commits web-UI merges. The check prints only commit IDs.
- **Forbidden terms.** Tracked files and every commit's author, committer and message must not contain any term from
  the private `FORBIDDEN_TERMS` secret (for example personal names). Matches are reported by file name only. Without
  the secret the check is skipped with a warning, except on release tags, where it fails.
