# Support bundle

`fail2zig support-bundle` writes one redacted JSON file that you attach to a GitHub
issue. It answers the questions a maintainer would otherwise ask one by one: versions,
daemon status and jails, continuity loss events, configuration hashes, state file size
per table, kernel readback counts, memory and the recent warnings and errors.

## Produce a bundle

Run it as root to collect every section:

```bash
sudo fail2zig support-bundle
```

Which sections you get depends on the account that runs the command:

| Run as | Collects |
|---|---|
| root | every section; only the journal is read as root, everything else as `fail2zig` |
| `fail2zig`, the daemon's user | every section except a journal log (`log_target = "stderr"`, the default), which needs journal access such as membership in `systemd-journal` or `adm`; a file `log_target` is readable by that user |
| any other account | no state section: only its owner or root may open the state file. It reaches the socket (mode 0660) only through the socket's group, and then not as an administrator, so the firewall observation is refused |

A section that cannot be read records an error instead of its contents.

### What a root run does as root

Run as root, the command does as little as possible with root's privileges:

1. It looks up the `fail2zig` account in `/etc/passwd`.
2. It runs `journalctl` for the `fail2zig.service` journal, as described under the `log`
   section below. It does this whenever `--log-lines` is above 0, because choosing
   between the journal and a log file needs the configuration, which root does not read.
   When `log_target` is a file, the journal text is discarded.
3. It starts a child process. The child clears its supplementary groups, sets its group
   and user ids to the `fail2zig` account's, and checks that it can no longer become
   root. It then reads the configuration, the state file, the socket, the log file and
   the host details, parses and redacts everything, including the journal text, and
   passes the finished bundle back.
4. The root process writes the bundle to the output file or stdout, so an output
   directory such as `/root` works even though `fail2zig` cannot write there. It exits
   with the child's status.

The child runs with the `fail2zig` account's primary group only, so a file that the
account can read only through another group, or only root can read, records an error.
The installer makes the configuration readable by that group.

If the `fail2zig` account does not exist, a root run collects nothing and exits 1:

```text
support-bundle: run as root, the bundle is collected as the fail2zig account, which cannot be found (UserNotFound); run it as an account that can read the state file
```

If the child cannot drop to the account, or fails in any other way, it prints its reason,
the root process prints `support-bundle: CollectorFailed`, no file is written, and the
command exits 1:

```text
support-bundle: cannot drop to the fail2zig account: RootRegained
support-bundle: CollectorFailed
```

The root process copies at most 2180841472 bytes (about 2 GiB) from the child. That is
four times the most the child can collect: 512 continuity pages and six other daemon
replies of at most 1 MiB each, plus 2000 log lines of at most 1024 bytes. The factor
covers the bundle's indentation. A child that sends more is killed, the temporary file
is removed, and the command exits 1. With `--out -`, the bytes already sent to stdout
are an incomplete bundle.

```text
support-bundle: the collector sent more than 2180841472 bytes, more than any bundle can hold; it was stopped and no complete bundle was written
```

### Where the bundle goes

Without `--out`, the bundle is written to `./fail2zig-support-<UTC time>.json` with mode
0600 and the path is printed. With `--out -` the bundle goes to stdout:

```bash
sudo fail2zig support-bundle --out - > fail2zig-support.json
```

The named file appears only when the whole bundle is in it. The command first writes a
temporary file beside it, named `<name>.<16 hex digits>.partial` with mode 0600, and
renames it to the requested name after the last write succeeds. The rename never
replaces an existing file. If a write fails, or a file with the requested name already
exists, the command removes the temporary file, prints the reason on stderr and exits 1:

```text
support-bundle: cannot create fail2zig-support.json: PathAlreadyExists
```

A filesystem without no-replace renames (`renameat2` with `RENAME_NOREPLACE`) reports
`OperationUnsupported`; use `--out -` there. A run killed by a signal while writing can
leave the `.partial` file behind; delete it.

The command prints nothing else when every section was collected and exits 0. When a
section could not be read it still writes the bundle, names each incomplete section on
stderr and exits 4:

```text
support-bundle: incomplete section log: AccessDenied
```

A bundle also works while the daemon is stopped: the daemon sections then record
`Cannot connect` errors, and the configuration, state, log and host sections are still
collected.

The `log` section reads the `log_target` file, or the `fail2zig.service` journal when
`log_target = "stderr"`. Reading the journal needs journal access (on Debian, membership
in `systemd-journal` or `adm`); without it the section records the `journalctl` failure.
Journal lines are read with `--no-hostname`, so they carry no host name field.
`--log-lines <n>` sets how many warning and error lines to keep (default 200, at most
2000, 0 to skip).

From a log file, the section keeps warning and error lines in both `log_format` values,
whichever is set now, so a file that changed format keeps both kinds of line:

- `text`: lines that start with `warning:`, `warning(`, `error:` or `error(`.
- `json`: lines that are JSON objects whose `level` is `warn` or `err`.

The section reads at most the last 1 MiB of the file and keeps at most 1024 bytes of
each line.

The `host` section records `nft --version` by running `/usr/sbin/nft`, the path where
Debian's `nftables` package installs it. The command never searches `PATH` for it. When
that file does not exist, `nft` is `"not installed"` and the section is still complete;
any other failure to run it marks `host.nft` incomplete.

The command waits for `journalctl` and `nft` with no time limit; `--timeout` applies
only to the daemon socket. If a run stalls on a hung host tool, interrupt it with
Ctrl-C and collect what you need one piece at a time, for example `sudo fail2zig
status`, `journalctl -u fail2zig.service` and `/usr/sbin/nft --version`.

The `memory` section holds the configured `native_memory_ceiling_mb` and
`native_fd_ceiling`, the daemon's planned memory admission
(`memory_admission_bytes`, the same figure as in `fail2zig status`), and the daemon
process's `VmRSS_kib`, `VmHWM_kib`, `VmSize_kib` and `Threads`.

## Standing protection in the bundle

The bundle includes the standing and records status, per-set confirmation, and
each list's state, entry count and load time. It uses a per-bundle list label
such as `list-1`. List names, hashes and member addresses are omitted.

## What is redacted

An address becomes `v4-<hash>` or `v6-<hash>`. The hash uses a key drawn for this bundle
only, so the same address keeps the same label everywhere in the bundle (counts and
repeats stay readable) and labels cannot be matched across two bundles. Addresses in
`0.0.0.0/8` and `127.0.0.0/8`, `::` and `::1` are kept. A `/prefix` or `:port` after an
address is kept, so `10.0.0.0/8` becomes `v4-<hash>/8`.

Fields that hold a path or an address are replaced as whole values, whatever they
contain:

| Field | Becomes |
|---|---|
| `socket_path`, `state_file`, `timezone_root`, `ignore_file`, `path`, `logpath` | `<path>`, unless the value is a configured `logpath` or a file it expands to, which is kept |
| `ignoreip`, `dns_server`, `metrics_bind`, `address` | the address label; a value that is not an address, such as a host name, becomes `<host>` |

So `/srv/private data/fail2zig.sqlite` in `state_file` becomes `<path>`, spaces and all,
and an `ignoreip` entry of `203.0.113.0/24` becomes `v4-<hash>/24`.

Every other string is free text: log lines, error messages, filter and jail names,
status values. It is split into words at whitespace and at ``" ' ` , ; ( ) [ ] { } < > = | @``,
and each word is checked:

- A word that starts with `/` becomes `<path>`, unless it is a configured log path.
- A word that is an address, with an optional `/prefix` or `:port` and trailing `.`,
  `,` or `:`, becomes its label.
- A word equal to this host's name (the kernel's node name, as `uname -n` prints it)
  becomes `<host>`.

Free text can still contain:

- The rest of a path after a space or one of the split characters:
  `open /srv/my data/x: denied` becomes `open <path> data/x: denied`.
- A path that does not start a word, such as `file:/etc/x`.
- An address joined to other characters, such as `addr203.0.113.9` or
  `203.0.113.9:22/tcp`.
- Other host and domain names, including this host's fully qualified name when the
  node name is the short one, user names, and anything else a log message quotes.

The bundle contains no ban list. Read the `log` lines before you attach the bundle.

`--include-addresses` keeps addresses as they are, in fields and in free text. Paths and
host names are still redacted. Use it only when a maintainer asks for a specific address
and you accept publishing it.

## Before you attach it

Open the file and read it; it is plain JSON. Then attach it to the issue, or paste it
inside a collapsed block:

````markdown
<details><summary>support bundle</summary>

```json
...
```
</details>
````

Every option is listed in `fail2zig help support-bundle` and in fail2zig(1).
