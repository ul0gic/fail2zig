# fail2zig tests

Start with the behavior you changed. The default is small:

```bash
zig build test -Doptimize=ReleaseSafe  # alias: test-smoke
```

This starts the real daemon and checks the delivered client's status, jails,
version and decision deadlines. It does not run a load campaign.

| Need | Entry point |
|---|---|
| Actual daemon startup/restart | `test-startup` / `test-native-daemon` |
| One-executable entry points | `test-cli-entry` |
| Live kernel enforcement or sustained load | [Independent acceptance modules](qualification/acceptance/README.md) |
| Full local qualification | The step below |

```bash
zig build test-ci-assembled -Doptimize=ReleaseSafe -j2
```

`test-ci-assembled` runs every suite in
`integration/`. Do not also invoke their member steps. Kernel-gated skips are
not live backend evidence; run them on the lab target.

## Layout and isolation

Each folder answers one question:

- `proofs/`: each threat-model control holds, including against the attacks it must refuse. Runs on the lab target; see its README.
- `contract/`: the product does what its documentation says. Runs without root, locally and in CI.
- `fuzz/`: the parsers of untrusted bytes survive hostile input. Runs on a development host.
- `dast/`: the running daemon survives hostile use of its interfaces. Runs on the lab target.
- `qualification/`: release gate, sustained load and the largest supported state. Runs on the lab target.
- `fixtures/`: shared input data: service log corpora, rule-test inputs and original fail2ban configuration.
- `tools/`: developer tooling, not tests: `local-ci` (the local CI run), `diag/` (diagnostic runs), the state fixture generator, the effect recovery verifier, the system-call probe and the manual `ssh_brute.sh`.

These folders are moving into that layout:

- `integration/`: assembled CLI/IPC/daemon behavior in Zig, being replaced by `proofs/` and `contract/`; see its README.
- `e2e/`: the release gate's lifecycle helper and status check, waiting for their `contract/` rewrite.

The native integration harness accepts absolute `F2Z_TEST_DAEMON` for an already
built candidate. Its native-daemon client subprocesses use that same path.
Other integration entry points still use `zig-out/bin/fail2zig`; serialize their
build/install consumers. A different cache or install prefix alone does not
change those implicit paths. Compile-only target steps and the acceptance runner
avoid that ambiguity.

A pull request with code changes builds the candidate, runs `test-ci-assembled`,
the contract tests once `contract/index.yaml` exists, and the admin and daemon
kernel cases in private network namespaces; docs-only changes stay light. Proofs,
fuzzing, hostile-use runs, qualification and load are explicit and do not run in
hosted CI.
