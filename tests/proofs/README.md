# Control proofs

Each script runs against an installed fail2zig and reports what it observed. The [proof index](index.yaml) links scripts to the [threat model](../../docs/security/threat-model.md).

- `id` selects the script's primary control. `also_covers` lists other controls that share evidence. For example, `--check CTL-095` runs the second reload case for CTL-107. CTL-107 has no separate script or selector.
- `threats` lists the threats those controls address. Follow each ID in [Threats](../../docs/security/threats.md) to find its adversary, trust boundary and treatment. `boundaries` also includes other boundaries the script crosses.
- `cases` names what the script checks. The [control register](../../docs/security/control-register.md#reading-a-proof) gives the recorded results and their limits. A passing case can support several controls. It counts once in a full run.

## Proof host

Run proofs only on a disposable machine: a Debian 13 virtual machine with fail2zig installed by [`scripts/install.sh`](../../scripts/install.sh) and the service running. The scripts create and remove temporary users' sockets, files and listeners under `/var/tmp`. They refuse to start unless `FAIL2ZIG_PROOF_HOST=1` is set and they run as root.

Proofs are Ruby scripts using only Ruby's standard library (`apt install ruby` on Debian). Each lists what else it needs in `index.yaml`; the host tools used are coreutils `timeout` and `setpriv` from util-linux.

## Run

For release evidence, get the expected checksum from the latest published
release. On an x86_64 or aarch64 proof host with the GitHub CLI, run

```bash
tag=$(gh release view --repo ul0gic/fail2zig --json tagName --jq .tagName)
sha=$(gh release download "$tag" --repo ul0gic/fail2zig --pattern SHA256SUMS --output - |
  awk -v name="fail2zig-$tag-$(uname -m)-linux-musl" '$2 == name { print $1 }')
sudo FAIL2ZIG_PROOF_HOST=1 FAIL2ZIG_PROOF_SHA256="$sha" ruby tests/proofs/run.rb --check CTL-082
```

Omit `--check CTL-082` to run every proof. On an offline proof host, supply the
published SHA-256 from the machine that fetched the release. For an unreleased
candidate, supply the checksum from its build. `FAIL2ZIG_BIN` selects the
executable and defaults to `/usr/local/bin/fail2zig`. Every proof checks the
expected digest and prints the version and digest before its cases. Proofs that
use the installed service also check the installed file and the running process.

For proofs that use diagnostic stop points, set `FAIL2ZIG_DIAG_BIN` to an
executable built with `-Ddiag` from the same revision. The service account
must be able to execute it. CTL-027, for example, observes a new revision
after the kernel change and before the daemon records confirmation.

CTL-009, CTL-015, CTL-025 and CTL-110, and the firewall layout change under CTL-062, use `f2z-load-fixture` built from the candidate tree. Set `FAIL2ZIG_LOAD_FIXTURE` to the helper's absolute path on the proof host, or place it at `/usr/local/bin/f2z-load-fixture`. The `fail2zig` service account must be able to execute it. The CTL-024 capacity case needs two GiB free under `/var/tmp`. [Build the fixture generator](../tools/load_fixture/README.md).

`enforcement-storage/firewall-layout-change.rb` prepares 32 timed ranges. Set `FAIL2ZIG_PROOF_TIMED_RANGES` to run it with more, up to 16,384. It and the published-port cases of CTL-116 need `strace`, which fails or delays one of the daemon's netlink sends.

CTL-026 and CTL-112 take a fresh schema-29 database and configuration under
`FAIL2ZIG_UPGRADE_FIXTURES/small-0414/`. Release 0.4.14 creates this input.
The selected proof executable performs the upgrade, the restart and every
observation of the resulting state.

The runner prints each script's position, control ID and name before it starts. Cases appear as they finish, with elapsed time and the observation under a failed case. Polls with a deadline of at least 10 seconds announce the reason and deadline when they need to wait. Commands with a timeout over 10 seconds announce their limit before starting.

Each script ends with its case count and elapsed time. The runner lists failed scripts first in the final summary, followed by the five slowest scripts and the run totals. A pass requires a nonempty selection, a successful exit from each script and one passing result for every indexed case in that script. Missing, duplicate, unexpected or malformed results fail the script. A wait never counts as a result. Color is enabled on terminals and can be disabled with `NO_COLOR`.

## Adding a proof

- Name each script for what it proves and put it in the folder for its area. A control can have several scripts. Selecting its ID runs all of them. The four areas are [`ingestion-detection/`](ingestion-detection/), [`operator-surfaces/`](operator-surfaces/), [`enforcement-storage/`](enforcement-storage/) and [`supply-config-migration/`](supply-config-migration/). Each folder introduces its main boundaries. The index gives the boundaries for each script.
- Start with `require_relative "../proof"` and wrap the cases in `Proof.run "CTL-NNN" do ... end`; `proof.rb` checks the proof host before any case runs.
- Write the accepted case first. Return the complete command result. `accepts` requires exit 0. Pair `without:` with `with:` to identify the expected content in that same read. `refuses` requires the reason in `with:` and exit 1 by default. Specify `exit_code:` for validation (2) or connection (3) failures. Use `holds` for compound observations and check each command's outcome.
- Leave the host as it was: create directories with `scratch_dir` and stand-in listeners with `listen`; both are removed when the proof ends.
- Add the script to `index.yaml` with its primary control, any shared controls, their threats, the relevant boundaries, needs and exact case names. Give each iteration of a parameterized case its own name.
