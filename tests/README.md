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
- `qualification/`: the release gate and the sustained-load run. Runs on a disposable lab host.
- `tools/`: the state fixture generator, a Zig tool built against the engine's store.

Proofs, fuzzing, hostile-use runs, qualification and load run on purpose, on the
host each names; they are not part of hosted CI.
