# CI and releases

Every change reaches `main` through a pull request. The pull request's checks
are the gate: `main` requires the **CI result** check against an up-to-date
branch, for administrators too. A merge whose version is new publishes the
release; nothing else is dispatched by hand.

## Pull request checks

| Job | Checks |
|---|---|
| Select checks | Whether the pull request changes the product, the website, or only the public documents |
| Source checks | Zig formatting, whitespace, workflow and issue-template YAML, the installer's shell, Ruby syntax, license headers, and the routing of the select job |
| Workflow security | actionlint and zizmor, each pinned by SHA-256, over the workflows and actions |
| Build (x86_64, aarch64) | A stripped, baseline musl ReleaseSafe executable per target, with no diagnostic build markers, no program interpreter and no shared library; the x86_64 executable must report the in-tree version |
| Contract tests | The documented command, configuration, lifecycle and operations behaviour, run against the x86_64 executable the build job produced |
| Website | The website's locked install, type check, lint, unused-code check and build, which fails on broken links, metadata or content-security-policy violations |
| CI result | Requires every selected job to pass |

A pull request that changes only `docs/*.md`, `README.md`, `CONTRIBUTING.md`,
`CODE_OF_CONDUCT.md`, `SECURITY.md`, `CHANGELOG.md` or files under `website/`
skips the builds and contract tests. A change under `website/` runs the Website
job; the website is never built into the executable. Any other path, including a
file the list does not name and either side of a rename, selects the full checks.
A newer push to the pull request cancels the older run.

Each build job uploads its executable as `fail2zig-<target>`, kept for 30 days.
These are test candidates, not releases.

Weekly workflow security checks and Dependabot updates run separately, because
advisories change without a commit. They do not scan the vendored SQLite or the
Zig compiler.

## Publish a release

1. Open a pull request that sets the new plain version (`MAJOR.MINOR.PATCH`) in
   `build.zig.zon` and writes `RELEASE_NOTES.md`.
2. Merge it once CI passes.

For a release that changes a security guarantee, refresh its threat-model
pages during preparation. Once the tag exists, record its exact commit in
the model and verify the source and proof links against that revision.

Every push to `main` runs **Release**. When the in-tree version already has a
tag it stops there, which is the case for every merge that does not change the
version. When the version is new it:

1. builds both executables from a clean cache, with the same checks as the pull
   request;
2. runs the contract tests against the x86_64 executable it is about to publish;
3. assembles the package (the two executables, `LICENSE`, `SQLITE-NOTICE.md`,
   both manual pages, the systemd unit, the example configuration and
   `install.sh`) with its `SHA256SUMS`, and attests every file's build
   provenance;
4. publishes the release with the notes from `RELEASE_NOTES.md` and creates the
   `v<version>` tag at the merged commit.

Only the publishing job can write to the repository. Pull request jobs have
read-only permissions and no secrets.

## Retry

Use **Re-run failed jobs** after an infrastructure failure. A failed attempt
leaves at most an unpublished draft and no tag; the next attempt replaces the
draft. If a run is gone, dispatch **Release** from `main`: it again releases only
when the version has no tag.

## Verify a download

```bash
sha256sum --check --strict --ignore-missing SHA256SUMS
gh attestation verify fail2zig-v<version>-x86_64-linux-musl --repo ul0gic/fail2zig
```

The checksum detects damaged bytes; the attestation shows which workflow run
and commit built them.
