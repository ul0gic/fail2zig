#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig contributors
# Does:  Releases the merged main commit when its in-tree version has no tag yet: plans, packages and publishes it.
# Holds: A release becomes public only with the fixed package complete, and its tag is created at the commit that was built and tested.

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TARGETS = ("x86_64-linux-musl", "aarch64-linux-musl")
# Why: The installer and the operations guide name these files, so the package carries exactly this set.
PAYLOADS = {"LICENSE": "LICENSE", "SQLITE-NOTICE.md": "SQLITE-NOTICE.md", "fail2zig.1": "docs/man/fail2zig.1",
            "fail2zig.toml.5": "docs/man/fail2zig.toml.5", "fail2zig.service": "deploy/fail2zig.service",
            "fail2zig.toml.example": "deploy/fail2zig.toml.example", "install.sh": "scripts/install.sh"}


def fail(message):
    sys.exit(f"release: {message}")


def in_tree_version():
    return re.search(r'^\s*\.version\s*=\s*"([^"]+)"', (ROOT / "build.zig.zon").read_text(), re.M).group(1)


# Why: Only a plain MAJOR.MINOR.PATCH version is a release; the -dev version between releases never publishes.
def releasable(found):
    return re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", found) is not None


def tag():
    found = in_tree_version()
    if not releasable(found):
        fail(f"in-tree version {found!r} is not MAJOR.MINOR.PATCH")
    return f"v{found}"


def gh(*words, check=True):
    return subprocess.run(["gh", *words], capture_output=True, text=True, check=check)


def tag_exists(name):
    refs = json.loads(gh("api", f"repos/{os.environ['GITHUB_REPOSITORY']}/git/matching-refs/tags/{name}").stdout)
    return any(ref["ref"] == f"refs/tags/{name}" for ref in refs)


def plan(_args):
    found = in_tree_version()
    name = f"v{found}"
    release = releasable(found) and not tag_exists(name)
    if release and not (ROOT / "RELEASE_NOTES.md").read_text().strip():
        fail("RELEASE_NOTES.md is empty")
    with open(os.environ["GITHUB_OUTPUT"], "a") as output:
        output.write(f"tag={name}\nrelease={str(release).lower()}\n")
    reason = "release" if release else ("already tagged" if releasable(found) else "not a release version")
    print(f"{name}: {reason}")


def package(args):
    name, binaries, out = tag(), Path(args.binaries), Path(args.out)
    out.mkdir()
    for target in TARGETS:
        source = binaries / f"fail2zig-{target}" / "fail2zig"
        if not source.is_file():
            fail(f"missing the {target} executable")
        shutil.copyfile(source, out / f"fail2zig-{name}-{target}")
        (out / f"fail2zig-{name}-{target}").chmod(0o755)
    for packaged, source in PAYLOADS.items():
        shutil.copyfile(ROOT / source, out / packaged)
    lines = [f"{hashlib.sha256((out / f).read_bytes()).hexdigest()}  {f}" for f in sorted(p.name for p in out.iterdir())]
    (out / "SHA256SUMS").write_text("\n".join(lines) + "\n")
    print((out / "SHA256SUMS").read_text(), end="")
    provenance(name, args.predicate)


def provenance(name, path):
    env = os.environ
    repo = f"{env['GITHUB_SERVER_URL']}/{env['GITHUB_REPOSITORY']}"
    zig = json.loads((ROOT / ".github" / "zig.json").read_text())
    predicate = {
        "buildDefinition": {
            "buildType": "https://actions.github.io/buildtypes/workflow/v1",
            "externalParameters": {"workflow": {"ref": env["GITHUB_REF"], "repository": repo, "path": ".github/workflows/release.yml"},
                                   "release_tag": name},
            "internalParameters": {"github": {"event_name": env["GITHUB_EVENT_NAME"], "repository_id": env["GITHUB_REPOSITORY_ID"],
                                              "repository_owner_id": env["GITHUB_REPOSITORY_OWNER_ID"],
                                              "runner_environment": env["RUNNER_ENVIRONMENT"]}},
            "resolvedDependencies": [
                {"uri": f"git+{repo}@{env['GITHUB_REF']}", "digest": {"gitCommit": env["GITHUB_SHA"]}},
                {"uri": f"https://ziglang.org/download/{zig['version']}/zig-x86_64-linux-{zig['version']}.tar.xz",
                 "digest": {"sha256": zig["sha256"]}},
            ],
        },
        "runDetails": {
            "builder": {"id": f"{repo}/.github/workflows/release.yml@{env['GITHUB_REF']}"},
            "metadata": {"invocationId": f"{repo}/actions/runs/{env['GITHUB_RUN_ID']}/attempts/{env['GITHUB_RUN_ATTEMPT']}"},
        },
    }
    Path(path).write_text(json.dumps(predicate, indent=2) + "\n")


def publish(args):
    name, repo, commit = tag(), os.environ["GITHUB_REPOSITORY"], os.environ["GITHUB_SHA"]
    files = sorted(str(p) for p in Path(args.package).iterdir())
    if len(files) != len(TARGETS) + len(PAYLOADS) + 1:
        fail(f"package holds {len(files)} files")
    if tag_exists(name):
        fail(f"{name} was tagged while this run built it")
    # Why: A draft left by a failed attempt has no tag yet, so it is replaced whole rather than patched.
    if gh("release", "view", name, "--repo", repo, check=False).returncode == 0:
        gh("release", "delete", name, "--repo", repo, "--yes")
    gh("release", "create", name, "--repo", repo, "--draft", "--target", commit, "--title", f"fail2zig {name}",
       "--notes-file", str(ROOT / "RELEASE_NOTES.md"), *files)
    # Why: Publishing the draft creates the tag at --target, so the tag and the public assets appear together.
    gh("release", "edit", name, "--repo", repo, "--draft=false", "--latest")
    ref = json.loads(gh("api", f"repos/{repo}/git/ref/tags/{name}").stdout)
    if ref["object"]["sha"] != commit:
        fail(f"{name} points at {ref['object']['sha']}, built {commit}")
    print(f"published {name} at {commit}")


def main():
    parser = argparse.ArgumentParser(description="Release the merged main commit when its version is new.")
    parts = parser.add_subparsers(dest="part", required=True)
    parts.add_parser("plan", help="write tag=vX.Y.Z and release=true|false to GITHUB_OUTPUT")
    package_part = parts.add_parser("package", help="assemble the fixed package, SHA256SUMS and the provenance predicate")
    package_part.add_argument("--binaries", required=True, help="folder holding fail2zig-<target>/fail2zig for each release target")
    package_part.add_argument("--out", required=True, help="new folder for the package")
    package_part.add_argument("--predicate", required=True, help="file for the provenance predicate")
    publish_part = parts.add_parser("publish", help="create the release from the package and its tag at the built commit")
    publish_part.add_argument("--package", required=True, help="the folder package wrote")
    args = parser.parse_args()
    {"plan": plan, "package": package, "publish": publish}[args.part](args)


if __name__ == "__main__":
    main()
