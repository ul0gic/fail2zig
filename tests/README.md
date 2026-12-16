# fail2zig tests

## Contract test prerequisites

Run the contract tests as a regular user on Linux with Ruby installed. Two
startup cases also need an OpenSSH server executable at a
[trusted standard path](../docs/reference/config.md#source-and-time-contracts).
On Debian, the `openssh-server` package supplies `/usr/sbin/sshd`. The tests
check executable discovery and can run with the SSH service stopped.

## Run the contract tests

```bash
zig build test -Doptimize=ReleaseSafe
```

This builds the executable and runs the contract tests against it.
Pull-request CI runs the same suite on its x86_64 build. The release workflow
runs it again on the x86_64 executable it publishes.

Each folder answers one question:

- `contract/`: the product does what its documentation says. Runs without root, locally and in CI.
- `proofs/`: each threat-model control holds, including against the attacks it must refuse. Runs on the lab target; see its README.
- [`fuzz/`](fuzz/README.md) describes planned parser fuzzing on a development host.
- [`dast/`](dast/README.md) describes planned runtime testing on a lab host.
- `qualification/`: the sustained-load run. Runs on a lab host.
- `tools/`: the state fixture generator, a Zig tool built against the engine's store.

Proofs, qualification and load tests run separately from hosted CI.
