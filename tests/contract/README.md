# Contract tests

Each test checks one documented behaviour of the product through its real
interface: a configuration diagnostic, a client command, an exit class, a status
field, a signal. The expected result comes from the documentation
(`docs/reference/`, `docs/man/`), never from the code.

Contract tests run without root, on a development host and in CI on every pull
request. Behaviour that needs the kernel firewall or the installed service is
proven in `../proofs/` on the lab target.
