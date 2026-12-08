# State fixture generator

`fixture.zig` builds schema-30 daemon state files through the production Store
methods, for scale scenarios and their verifiers. It links engine code, so it is
development tooling, not a black-box test, and it never ships.

```bash
zig build build-load-fixture -Doptimize=ReleaseFast --prefix .zig-cache/load-fixture-bin
```

Each shape writes `fail2zig.sqlite` and `manifest.json` into a new directory,
created owner-only, and refuses to overwrite either file.

| Shape | Arguments | What it writes |
|-------|-----------|----------------|
| `active` | `count=N [jail=NAME sync=full\|off]` | Up to 16,384 confirmed strike-1 detection bans of one jail (default `sshd`), with 1-hour deadlines and sequential addresses in 198.19.0.0/16. The manifest gives the rows written and bytes per ban. |
| `records` | `count=N\|fill=1 age=DURATION [step_ms=N match=BYTES jail=NAME sync=full\|off]` | `N` closed strike-1 records ending `step_ms` apart (default 1,000) from `age` ago, with sequential addresses in 10.0.0.0/8. For `fill=1`, the available steps (`age` in milliseconds divided by `step_ms`) must hold enough complete batches to reach store capacity. Larger `match` values use more space per record. |
| `standing` | `count=N [family=ipv4\|ipv6 kind=host\|range origin=manual\|config\|import\|detection sync=full\|off]` | `N` standing single entries of one family (default `ipv4`), kind (default `host`) and origin (default `manual`; `config` and `detection` are placed by jail `sshd`, `detection` at strike 4, `import` by an all-zero run id with no migration row). Hosts are written published (`standing`), ranges pending (`standing_pending`), since only a range build publishes a range. Nothing is written to the kernel, so a daemon started on the state reloads every set. Addresses are sequential: IPv4 hosts from 240.0.0.0, IPv4 /30 ranges from 244.0.0.0, IPv6 hosts from `2001:db8::`, IPv6 /64 ranges from `2001:db8::/64`. `N` is at most 16,777,216, the largest `standing_ceiling`; a state past the capacity line is refused |

`sync=off` turns off synchronous writes on the generator's connection only; it
speeds construction and says nothing about durability or timing.

```bash
f2z-load-fixture active .zig-cache/active-1000 count=1000
f2z-load-fixture records .zig-cache/records-1000 count=1000 age=100d
f2z-load-fixture standing .zig-cache/standing-1048576 count=1048576 sync=off
```
