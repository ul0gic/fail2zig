# Contract tests

Each test checks one documented behaviour of the product through its real
interface: a configuration diagnostic, a client command, an exit class, a status
field, a signal. The expected result comes from the documentation
(`docs/reference/`, `docs/man/`), never from the code.

Contract tests run without root, on a development host and in CI on every pull
request. Behaviour that needs the kernel firewall or the installed service is
proven in `../proofs/` on the lab target.

Register each script and its exact case names in [the index](index.yaml).
The runner requires a nonempty selection and a successful exit from every
script. Each registered case must report a pass exactly once. A wait does
not count. Missing, duplicate, unexpected or malformed results fail the script.

`operations-protection` starts enforcing jails that find no usable firewall. On a
host where an enforcing fail2zig already runs, that daemon owns the network
namespace and the scratch daemon is refused (`NativeNamespaceAlreadyRunning`), so
run that script in its own namespace there:

```bash
F2Z_BIN=/path/to/fail2zig unshare --user --map-current-user --net \
  ruby tests/contract/run.rb --check operations-protection
```
