#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig contributors
# Does:  Runs each CI part (select, lint, workflows, website, build, contract) the same way on a GitHub runner and on a development host.
# Holds: A failed check fails its part, and the build records the executable's digest only after all its checks pass.

import argparse
import hashlib
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GITHUB = os.environ.get("GITHUB_ACTIONS") == "true"
# Why: Pinned releases with their published SHA-256, so the workflow linters cannot change underneath a run.
ACTIONLINT = ("https://github.com/rhysd/actionlint/releases/download/v1.7.12/actionlint_1.7.12_linux_amd64.tar.gz",
              "8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8", "actionlint")
ZIZMOR = ("https://github.com/zizmorcore/zizmor/releases/download/v1.25.2/zizmor-x86_64-unknown-linux-gnu.tar.gz",
          "aa1facd105f0d83fe5c55b1adcd9d7417de5d83aa27471f91dc0b66cf3803577", "zizmor")
# Why: A pull request that changes only these documents cannot change the product, so it skips the builds and contract tests.
DOCS_ONLY = re.compile(r"(docs/.*\.md|README\.md|CONTRIBUTING\.md|CODE_OF_CONDUCT\.md|SECURITY\.md|CHANGELOG\.md)")
# Why: The website is never built into the executable, so a change under it runs the website checks instead of the product checks.
WEBSITE = re.compile(r"website/.*")
# Why: Node 26 ships no corepack, so pnpm runs at the version the website's package.json pins.
PNPM = ["npx", "--yes", "pnpm@12.26.0"]
# Why: readelf names the machine this way for the two release targets (binutils elf/common.h EM_X86_64 and EM_AARCH64).
MACHINES = {"x86_64-linux-musl": "Advanced Micro Devices X86-64", "aarch64-linux-musl": "AArch64"}


def zig():
    executable = os.environ.get("F2Z_ZIG", "")
    if not executable:
        sys.exit("ci: set F2Z_ZIG to the Zig compiler")
    wanted = re.search(r'\.minimum_zig_version\s*=\s*"([^"]+)"', (ROOT / "build.zig.zon").read_text()).group(1)
    found = subprocess.run([executable, "version"], capture_output=True, text=True).stdout.strip()
    # Why: A different Zig formats and compiles differently, so a pass under it says nothing about the GitHub run.
    if found != wanted:
        sys.exit(f"ci: F2Z_ZIG is Zig {found or 'unknown'}, the build needs {wanted}")
    return executable


def version():
    return re.search(r'^\s*\.version\s*=\s*"([^"]+)"', (ROOT / "build.zig.zon").read_text(), re.M).group(1)


def ruby_syntax():
    files = sorted(str(path) for path in (ROOT / "tests").rglob("*.rb"))
    bad = [name for name in files if subprocess.run(["ruby", "-c", name], capture_output=True).returncode != 0]
    for name in bad:
        print(f"syntax error: {name}")
    return 1 if bad else 0


def license_headers():
    files = [path for folder in ("engine", "client", "shared", "tests") for path in (ROOT / folder).rglob("*.zig")] + [ROOT / "build.zig"]
    missing = [str(path.relative_to(ROOT)) for path in files if "SPDX-License-Identifier" not in path.read_text(errors="replace")]
    for name in missing:
        print(f"no SPDX line: {name}")
    return 1 if missing else 0


def selected(event, base, head, cwd):
    with tempfile.NamedTemporaryFile("r") as output:
        env = {**os.environ, "GITHUB_EVENT_NAME": event, "PR_BASE": base, "PR_HEAD": head, "GITHUB_OUTPUT": output.name}
        code = subprocess.run([sys.executable, __file__, "select"], cwd=cwd, env=env, capture_output=True).returncode
        return code, output.read().strip()


# Does:  Proves the selector on a scratch repository: only a docs-only pull request skips the product checks.
def select_routing():
    with tempfile.TemporaryDirectory() as scratch:
        def git(*words):
            return subprocess.run(["git", "-C", scratch, *words], capture_output=True, text=True, check=True).stdout.strip()

        git("init", "-q")
        # Why: Scratch commits must not depend on the host's identity, signing setup or hooks.
        for key, value in (("user.name", "CI"), ("user.email", "ci@example.invalid"), ("commit.gpgSign", "false"), ("core.hooksPath", "/dev/null")):
            git("config", key, value)
        for folder in ("docs", "engine", "website"):
            (Path(scratch) / folder).mkdir()
        (Path(scratch) / "docs" / "guide.md").write_text("guide\n")
        (Path(scratch) / "engine" / "example.zig").write_text("source\n")
        (Path(scratch) / "website" / "page.ts").write_text("page\n")
        git("add", ".")
        git("commit", "-qm", "initial")
        base = git("rev-parse", "HEAD")

        def branch(name, change):
            git("checkout", "-q", "-B", name, base)
            change()
            git("add", "-A")
            git("commit", "-qm", name)
            return git("rev-parse", "HEAD")

        cases = [
            ("docs only", "pull_request", branch("docs", lambda: (Path(scratch) / "docs" / "guide.md").write_text("updated\n")), (0, "full=false\nwebsite=false")),
            ("manual run", "workflow_dispatch", base, (0, "full=true\nwebsite=true")),
            ("unknown file", "pull_request", branch("unknown", lambda: (Path(scratch) / "new-build-input").write_text("x\n")), (0, "full=true\nwebsite=false")),
            ("source moved into docs", "pull_request", branch("moved", lambda: git("mv", "engine/example.zig", "docs/example.md")), (0, "full=true\nwebsite=false")),
            ("unlisted top-level document", "pull_request", branch("notes", lambda: (Path(scratch) / "RELEASE_NOTES.md").write_text("x\n")), (0, "full=true\nwebsite=false")),
            ("website only", "pull_request", branch("site", lambda: (Path(scratch) / "website" / "page.ts").write_text("updated\n")), (0, "full=false\nwebsite=true")),
            ("website and source", "pull_request", branch("both", lambda: [(Path(scratch) / name).write_text("updated\n") for name in ("website/page.ts", "engine/example.zig")]), (0, "full=true\nwebsite=true")),
            ("source moved into website", "pull_request", branch("into-site", lambda: git("mv", "engine/example.zig", "website/example.ts")), (0, "full=true\nwebsite=true")),
            ("malformed head", "pull_request", "a" * 39, (1, "")),
        ]
        failed = 0
        for name, event, head, expected in cases:
            found = selected(event, base, head, scratch)
            if found != expected:
                print(f"selector {name}: got {found}, expected {expected}")
                failed += 1
        return 1 if failed else 0


# Does:  Downloads a pinned tool archive, checks its SHA-256 before unpacking, and returns the path of its one executable.
def fetch(scratch, url, digest, name):
    archive = Path(scratch) / f"{name}.tar.gz"
    for attempt in range(3):
        try:
            with urllib.request.urlopen(url, timeout=60) as response:
                archive.write_bytes(response.read())
            break
        except OSError:
            if attempt == 2:
                raise
            time.sleep(2)
    found = hashlib.sha256(archive.read_bytes()).hexdigest()
    if found != digest:
        raise RuntimeError(f"{name}: SHA-256 {found}, pinned {digest}")
    with tarfile.open(archive) as tar:
        tar.extract(name, scratch, filter="data")
    return str(Path(scratch) / name)


def workflow_tools():
    with tempfile.TemporaryDirectory() as scratch:
        actionlint, zizmor = fetch(scratch, *ACTIONLINT), fetch(scratch, *ZIZMOR)
        code = subprocess.run([actionlint, *sorted(str(p) for p in (ROOT / ".github" / "workflows").glob("*.yml"))]).returncode
        return code | subprocess.run([zizmor, "--min-severity", "medium", ".github/workflows/", ".github/actions/"]).returncode


# Does:  Checks the target ELF's machine, static linkage and stripping, and the native build's --version status and output.
def release_shape(binary, target):
    def readelf(flag):
        return subprocess.run(["readelf", flag, "-W", str(binary)], capture_output=True, text=True, check=True).stdout

    problems = []
    if MACHINES[target] not in readelf("-h"):
        problems.append(f"not a {target} executable")
    if "INTERP" in readelf("-l"):
        problems.append("has a program interpreter")
    if "(NEEDED)" in readelf("-d"):
        problems.append("needs a shared library")
    if ".symtab" in readelf("-S"):
        problems.append("not stripped")
    # Why: Only the native build can run here, and its embedded version and the package version are declared separately.
    if target.startswith("x86_64-"):
        result = subprocess.run([str(binary), "--version"], capture_output=True, text=True)
        expected = f"fail2zig {version()}"
        found = result.stdout.strip()
        if result.returncode != 0 or found != expected:
            problems.append(f"--version returned {result.returncode} with {found!r}, expected 0 with {expected!r}")
    for problem in problems:
        print(f"{binary}: {problem}")
    return 1 if problems else 0


def select(_args):
    full = website = True
    if os.environ["GITHUB_EVENT_NAME"] == "pull_request":
        base, head = os.environ["PR_BASE"], os.environ["PR_HEAD"]
        if not re.fullmatch(r"[0-9a-f]{40}", base) or not re.fullmatch(r"[0-9a-f]{40}", head):
            sys.exit(f"ci: PR_BASE and PR_HEAD must be commit SHAs, got {base!r} and {head!r}")
        # Why: --no-renames lists both sides of a rename, so moving source into docs/ still selects full checks.
        changed = subprocess.run(["git", "diff", "--name-only", "--no-renames", "-z", f"{base}...{head}"],
                                 capture_output=True, check=True).stdout.decode().split("\0")
        full = any(path and not DOCS_ONLY.fullmatch(path) and not WEBSITE.fullmatch(path) for path in changed)
        website = any(WEBSITE.fullmatch(path) for path in changed)
    with open(os.environ["GITHUB_OUTPUT"], "a") as output:
        output.write(f"full={str(full).lower()}\nwebsite={str(website).lower()}\n")
    print(f"Full product checks: {str(full).lower()}; website checks: {str(website).lower()}")
    return 0


def lint(args):
    yamllint_templates = "{extends: .yamllint, rules: {line-length: disable}}"
    return [
        ("formatting", [zig(), "fmt", "--check", "build.zig", "build.zig.zon", "engine/", "client/", "shared/", "tests/"]),
        ("whitespace", ["git", "diff", "--check", args.base, "--"]),
        ("workflow YAML", ["yamllint", "-c", ".yamllint", ".github/workflows/", ".github/actions/"]),
        ("issue template YAML", ["yamllint", "-d", yamllint_templates, ".github/ISSUE_TEMPLATE/"]),
        ("installer shell", ["shellcheck", "-S", "warning", "scripts/install.sh"]),
        ("Ruby syntax", ruby_syntax),
        ("license headers", license_headers),
        ("check selection", select_routing),
    ]


def website():
    return [
        ("install", [*PNPM, "--dir", "website", "install", "--frozen-lockfile"]),
        ("type check", [*PNPM, "--dir", "website", "run", "check"]),
        ("lint", [*PNPM, "--dir", "website", "run", "lint"]),
        ("unused code", [*PNPM, "--dir", "website", "run", "knip"]),
        ("build and delivery check", [*PNPM, "--dir", "website", "exec", "vite", "build"]),
    ]


def build(args):
    prefix = Path(args.out).resolve()
    binary = prefix / "bin" / "fail2zig"

    def record():
        print(f"{args.target} {binary} SHA-256 {hashlib.sha256(binary.read_bytes()).hexdigest()}")
        return 0

    compile_step = ("build", [zig(), "build", "install", f"-Dtarget={args.target}", "-Dcpu=baseline", "-Doptimize=ReleaseSafe",
                              "-Dstrip=true", "-j2", "--summary", "new", "--prefix", str(prefix)])
    return ([] if args.check_existing else [compile_step]) + [
        ("no diagnostic build markers", [zig(), "build", "check-no-diag", f"-Dcheck-binary={binary}"]),
        ("static stripped executable", lambda: release_shape(binary, args.target)),
        ("record", record),
    ]


def run(checks, stop_on_first=False):
    failed = []
    for name, action, *extra in checks:
        print(f"::group::{name}" if GITHUB else f"== {name}", flush=True)
        began = time.monotonic()
        if callable(action):
            code = action()
        else:
            env = {**os.environ, **(extra[0] if extra else {})}
            code = subprocess.run(action, cwd=ROOT, env=env).returncode
        if GITHUB:
            print("::endgroup::", flush=True)
        status = "passed" if code == 0 else f"FAILED (exit {code})"
        print(f"{name}: {status} in {time.monotonic() - began:.1f} s", flush=True)
        if code != 0:
            failed.append(name)
            if GITHUB:
                print(f"::error::{name} failed", flush=True)
            if stop_on_first:
                break
    print(f"ci: {len(failed)} failed: {', '.join(failed)}" if failed else "ci: every check passed", flush=True)
    return 1 if failed else 0


def main():
    parser = argparse.ArgumentParser(description="The CI checks, shared by the GitHub workflows and the local run.")
    parts = parser.add_subparsers(dest="part", required=True)
    parts.add_parser("select", help="on GitHub: write full= and website=true|false to GITHUB_OUTPUT for the pull request's changed paths")
    lint_part = parts.add_parser("lint", help="formatting, whitespace, YAML, installer shell, Ruby syntax, license headers, check selection")
    lint_part.add_argument("--base", default="HEAD^1", help="revision the whitespace check compares against (default: HEAD^1)")
    parts.add_parser("workflows", help="actionlint and zizmor, pinned by SHA-256, over the workflows and actions")
    build_part = parts.add_parser("build", help="one release executable, checked for diagnostic markers and its static stripped shape")
    build_part.add_argument("--target", required=True, choices=sorted(MACHINES), help="Zig target triple")
    build_part.add_argument("--out", required=True, help="install prefix; the executable lands in <out>/bin/fail2zig")
    build_part.add_argument("--check-existing", action="store_true", help="check a restored pull-request executable")
    parts.add_parser("website", help="the website's locked install, type check, lint, unused-code check and build")
    contract_part = parts.add_parser("contract", help="the Ruby contract tests against one executable")
    contract_part.add_argument("--binary", required=True, help="the executable to test")
    args = parser.parse_args()
    # Why: select diffs the repository it is run in, as GitHub's checkout is, so it runs before the move to ROOT.
    if args.part == "select":
        sys.exit(select(args))
    os.chdir(ROOT)
    if args.part == "lint":
        sys.exit(run(lint(args)))
    if args.part == "workflows":
        sys.exit(run([("workflow security", workflow_tools)]))
    if args.part == "website":
        # Why: Every later check needs the installed dependencies, so a failed install ends the part there.
        sys.exit(run(website(), stop_on_first=True))
    if args.part == "build":
        # Why: Each later check reads the executable the build produced, so a failed step ends the part there.
        sys.exit(run(build(args), stop_on_first=True))
    sys.exit(run([("contract tests", ["ruby", "tests/contract/run.rb"], {"F2Z_BIN": str(Path(args.binary).resolve())})]))


if __name__ == "__main__":
    main()
