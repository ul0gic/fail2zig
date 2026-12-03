# fail2zig tests

```bash
zig build test -Doptimize=ReleaseSafe
```

This builds the executable and runs the contract tests against it, without root.
Pull-request CI runs the same suite on the build it publishes.

Each folder answers one question:

- `contract/`: the product does what its documentation says. Runs without root, locally and in CI.
- `proofs/`: each threat-model control holds, including against the attacks it must refuse. Runs on the lab target; see its README.
- `fuzz/`: the parsers of untrusted bytes survive hostile input. Runs on a development host.
- `dast/`: the running daemon survives hostile use of its interfaces. Runs on the lab target.
- `qualification/`: release gate, sustained load and the largest supported state. Runs on the lab target.
- `e2e/`: the release gate's privileged lifecycle helper and status check.
- `fixtures/`: shared input data: service log corpora, rule-test inputs and original fail2ban configuration.
- `tools/`: developer tooling, not tests: `local-ci` (the local CI run), `diag/` (diagnostic runs), the state fixture generator, the effect recovery verifier, the system-call probe and the manual `ssh_brute.sh`.

Proofs, fuzzing, hostile-use runs, qualification and load run on purpose, on the
host each names; they are not part of hosted CI.
