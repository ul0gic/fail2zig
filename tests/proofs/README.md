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

Each case prints one tab-separated line: the control id, `PASS` or `FAIL`, the case, and what was observed. A summary line per proof follows. The exit status is non-zero when any case fails.

## Adding a proof

- One script per control, in the folder of its threat-model area, named for what it proves. The four areas are [`ingestion-detection/`](ingestion-detection/), [`operator-surfaces/`](operator-surfaces/), [`enforcement-storage/`](enforcement-storage/) and [`supply-config-migration/`](supply-config-migration/); each folder's README lists its boundaries.
- Start with `require_relative "../proof"` and wrap the cases in `Proof.run "CTL-NNN" do ... end`; `proof.rb` checks the proof host before any case runs.
- Write the accepted case first (`accepts`), then each attack (`refuses ..., with: "<refusal text>"`). Each block returns the result of `fail2zig ...`.
- Leave the host as it was: create directories with `scratch_dir` and stand-in listeners with `listen`; both are removed when the proof ends.
- Add the script to `index.yaml` with its control, boundaries, threats, needs and case names.
