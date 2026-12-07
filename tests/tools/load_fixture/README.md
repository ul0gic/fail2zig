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
| `active` | `count=N [jail=NAME sync=full\|off]` | `N` confirmed strike-1 detection bans of one jail (default `sshd`), 1-hour deadlines from now, addresses sequential in 198.19.0.0/16 (`N` at most 65,536); the manifest gives the rows written and the bytes per ban |
| `records` | `count=N\|fill=1 age=DURATION [step_ms=N match=BYTES jail=NAME sync=full\|off]` | `N` closed strike-1 records ending `step_ms` apart (default 1,000) from `age` ago, each with `match` bytes of matched text (at most the store's matched-text limit), addresses sequential in 10.0.0.0/8; `fill=1` writes until the next frame would be held at the capacity line |

`sync=off` turns off synchronous writes on the generator's connection only; it
speeds construction and says nothing about durability or timing.

```bash
f2z-load-fixture active .zig-cache/active-1000 count=1000
f2z-load-fixture records .zig-cache/records-1000 count=1000 age=100d
```
