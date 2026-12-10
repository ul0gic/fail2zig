# Control proofs

Each script here shows one control of the [threat model](../../docs/security/threat-model.md) holding on a real host. It runs the accepted case first, then the attacks the control must refuse, and prints what it observed. [`index.yaml`](index.yaml) maps every script to its control, the threats that control stands against, and the trust boundaries they cross.

## Proof host

Run proofs only on a disposable machine: a Debian 13 virtual machine with fail2zig installed by [`scripts/install.sh`](../../scripts/install.sh) and the service running. The scripts create and remove temporary users' sockets, files and listeners under `/var/tmp`. They refuse to start unless `FAIL2ZIG_PROOF_HOST=1` is set and they run as root.

Proofs are Ruby scripts using only Ruby's standard library (`apt install ruby` on Debian). Each lists what else it needs in `index.yaml`; the host tools used are coreutils `timeout` and `setpriv` from util-linux.

## Run

```bash
sudo FAIL2ZIG_PROOF_HOST=1 ruby tests/proofs/run.rb                  # every proof
sudo FAIL2ZIG_PROOF_HOST=1 ruby tests/proofs/run.rb --check CTL-082  # one proof
```

`FAIL2ZIG_BIN` selects another executable; the default is `/usr/local/bin/fail2zig`.

CTL-124 and CTL-131 need the `-Ddiag` build of the same candidate. CTL-124 stops the daemon between the steps of a move. CTL-131 pauses it after restoring the expected host entries and before recording their confirmation. Set `FAIL2ZIG_DIAG_BIN` to its absolute path. The `fail2zig` service account must be able to execute it.

CTL-009, CTL-022 and CTL-025 also use `f2z-load-fixture` built from the candidate tree. Set `FAIL2ZIG_LOAD_FIXTURE` to the helper's absolute path on the proof host, or place it at `/usr/local/bin/f2z-load-fixture`. The `fail2zig` service account must be able to execute it. The CTL-022 capacity case needs two GiB free under `/var/tmp`. [Build the fixture generator](../tools/load_fixture/README.md).

The CTL-009 legacy custom-jail case uses the fail2zig 0.4.8 release to create its original binding. Set `FAIL2ZIG_LEGACY_CUSTOM_BIN` to that executable's absolute path, or place it at `/usr/local/bin/fail2zig-0.4.8`.

The runner prints each script's position, control ID and name before it starts. Cases appear as they finish, with elapsed time and the observation under a failed case. Polls with a deadline of at least 10 seconds announce the reason and deadline when they need to wait. Commands with a timeout over 10 seconds announce their limit before starting.

Each script ends with its case count and elapsed time. The runner lists failed scripts first in the final summary, followed by the five slowest scripts and the run totals. It exits non-zero if a case fails or a script exits unsuccessfully. Color is enabled on terminals and can be disabled with `NO_COLOR`.

## Adding a proof

- One script per control, in the folder of its threat-model area, named for what it proves. The four areas are [`ingestion-detection/`](ingestion-detection/), [`operator-surfaces/`](operator-surfaces/), [`enforcement-storage/`](enforcement-storage/) and [`supply-config-migration/`](supply-config-migration/); each folder's README lists its boundaries.
- Start with `require_relative "../proof"` and wrap the cases in `Proof.run "CTL-NNN" do ... end`; `proof.rb` checks the proof host before any case runs.
- Write the accepted case first (`accepts`), then each attack (`refuses ..., with: "<refusal text>"`). Each block returns the result of `fail2zig ...`.
- Leave the host as it was: create directories with `scratch_dir` and stand-in listeners with `listen`; both are removed when the proof ends.
- Add the script to `index.yaml` with its control, boundaries, threats, needs and case names.
