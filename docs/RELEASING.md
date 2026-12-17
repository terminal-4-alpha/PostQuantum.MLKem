# Releasing PostQuantum.MLKem

Releases are built, verified and published by CI. There is no manual `dotnet nuget push` and no stored NuGet API key.

## One-time setup (repository owner)

1. **nuget.org Trusted Publishing policy.** On nuget.org, open your account, then *Trusted Publishing*, then
   *Add policy*:
   - Repository owner: `terminal-4-alpha`
   - Repository: `PostQuantum.MLKem`
   - Workflow file: `ci.yml`
   - Environment: `release`
2. **Repository secrets** (Settings → Secrets and variables → Actions):
   - `NUGET_USER`: the nuget.org profile name that owns the policy. Use the profile name, not an email address.
   - `FORBIDDEN_TERMS`: newline-separated terms that must never appear in the repository or its history. The
     workflow scans for them on every push, and a release fails if this secret is missing.
   - Delete any old `NUGET_API_KEY` secret: nothing uses it any more.
3. **`release` environment** (Settings → Environments → New environment → `release`):
   - Required reviewers: yourself, so every publish waits for an explicit approval.
   - Deployment branches and tags: *Selected branches and tags*, add the tag rule `v*`.
4. **Rulesets** (Settings → Rules):
   - Protect `main`: require a pull request and the `linux-x64`, `linux-arm64` and `windows-x64` checks.
   - Protect tags matching `v*`: restrict creation to yourself and block deletion and updates, because a published
     version is permanent.

## Cutting a release

1. Update `VersionPrefix` in `Directory.Build.props` and add the release to `CHANGELOG.md`, in a pull request.
   Merge it with a merge commit or a rebase, not a squash, so the reviewed commits are the ones on `main`.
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
| Tag that is not a version (`v1`, `vendor-x`) | `vendor-x` never triggers the workflow; `v1` fails the release gate |
| Version already on nuget.org | Push fails (no `--skip-duplicate`), so the run is red |
| `FORBIDDEN_TERMS` or `NUGET_USER` missing | Guard step or publish job fails |
| Any commit not attributed to terminal-4-alpha | Identity guard fails |

## Pre-releases

Tag `v1.1.0-rc.1` to publish the pre-release `1.1.0-rc.1`. The version always comes from the tag, so a pre-release
tag can never publish a stable version.

## Verify a published package

```bash
gh attestation verify PostQuantum.MLKem.1.0.0.nupkg --repo terminal-4-alpha/PostQuantum.MLKem
```

Compare the SHA-256 with the value logged by the build and publish jobs of the release run.
