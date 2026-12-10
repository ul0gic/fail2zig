# Threat model

fail2zig reads logs that remote clients write into, decides bans and changes the kernel firewall. This page says what it protects, where untrusted input reaches it, what can go wrong at each of those crossings, and what stands against each threat. To report a vulnerability, use a private [security advisory](https://github.com/ul0gic/fail2zig/security/advisories/new).

## Scope

| Field | Detail |
|---|---|
| Product | fail2zig: the daemon, the administrative client, the migration and repair tools, the installer and the release process. |
| Evidence | The 2026-12-03 assessment covered the earlier release. This update describes the schema 30 implementation for 0.5.0. The control register distinguishes dated proof from pending qualification. |
| Method | STRIDE over every trust boundary. Each threat is controlled, accepted as a risk, or outside a stated limit of what fail2zig promises. |
| Upgrade source | Schema 29 (0.4.14). Upgrade an older database to and start 0.4.14 first. |
| Platform | Debian 13 x86_64 is the only platform with live qualification ([GUAR-044](guarantees.md#guar-044)). |

This is the maintainers' own assessment. It is not a third-party audit, and it claims no certification. Where this page and the code disagree, the code is right and the page has a bug; please report it.

The model covers one daemon per host, running under the shipped systemd unit as the `fail2zig` user, the client that talks to it over a local Unix socket, the state file, and the path a release takes from the build to an installed host. What it does not cover is listed under [Out of scope](#out-of-scope).

## How to read this model

The model is one chain. fail2zig makes a promise (a guarantee). The promise can fail where less trusted input reaches the product (a trust boundary). Someone can make it fail there in a particular way (a threat). Something stands against that (a control), or the gap is left open knowingly (an accepted risk). The control was seen to hold (its proof).

| Page | Holds |
|---|---|
| Threat model (this page) | Scope, assets, adversaries, trust boundaries and a summary of the rest. |
| [Guarantees](guarantees.md) | 63 guarantees, 15 non-guarantees and 19 assumptions about the deployment. |
| [Threats](threats.md) | 209 threats, by trust boundary and STRIDE category, each with its treatment. |
| [Controls](control-register.md) | 128 controls: what each does, what you see when it acts, its proof and its limits. |
| [Accepted risks](risks.md) | 33 accepted risks, the declined controls a reader would look for, and open limits. |

The pages are split because the registers are long: one page holding 209 threats and 128 controls would bury the scope and boundaries a reader needs first.

Every entry has an id that an issue or a report can cite. An id is never reused or renumbered.

| Id | Names | Defined in |
|---|---|---|
| `GUAR-NNN` | A guarantee, or a non-guarantee: something fail2zig does or does not promise | [Guarantees](guarantees.md) |
| `ASM-NNN` | An assumption: something the deployment must provide | [Guarantees](guarantees.md#assumptions) |
| `ADV-NNN` | An adversary | [Adversaries](#adversaries) |
| `BND-NNN` | A trust boundary | [Trust boundaries](#trust-boundaries) |
| `THR-NNN` | A threat | [Threats](threats.md) |
| `CTL-NNN` | A control | [Controls](control-register.md) |
| `RSK-NNN` | An accepted risk | [Accepted risks](risks.md) |
| `DEC-NNN` | A control that was considered and declined | [Accepted risks](risks.md#declined-controls) |

Each guarantee says which kind of claim it is. The three are not interchangeable:

- **Enforced.** fail2zig prevents the outcome.
- **Detected and reported.** fail2zig notices the outcome and tells the operator; it does not prevent it.
- **Operator-dependent.** The claim holds only while the operator does their part, which the entry names.

A few terms recur. A *jail* is a named unit of configuration that pairs log sources with a filter and a ban policy. A *source* is a log file or journal stream a jail reads, and its *position* is how far it has read. A *generation* is one accepted version of the configuration. A *readback* is the daemon reading its own objects back from the kernel to compare them with what it believes. The *state file* is the SQLite database that holds positions, counted failures, bans and history.

## Assets

| Asset | Why it matters |
|---|---|
| Correct ban decisions | A wrong ban blocks a legitimate user, a customer or the operator. A missed one lets an attacker keep going. |
| The firewall rules the daemon owns, and its knowledge of them | The kernel's rules are the protection. A daemon that believes a ban is installed when the kernel does not hold it reports protection that is not there. |
| The state file | It holds source positions, counted failures, bans and their deadlines, and history. Everything the daemon believes at start comes from it. |
| The operator's access to the host | A ban of the operator's own address, or of the host's addresses, locks the operator out. |
| The accepted configuration | It decides what is read, banned, ignored and enforced. |
| The daemon's capacity to keep working | A daemon that is stalled, exhausted or refusing to start admits no new bans. |
| Addresses, log paths and log text in outputs | Banned and ignored addresses are personal data of the people behind them; paths and log lines are host detail. |
| The daemon's own authority | The service account holds three capabilities and the admin socket, and the installer runs as root. Whoever gains either gains that authority. |

Confidentiality, integrity and availability have specific meanings here:

- **Confidentiality** is what fail2zig must not reveal: banned and ignored addresses, log paths, host identity and configuration contents, in outputs, logs, support bundles and errors.
- **Integrity** means stored data is what was written, and the daemon's knowledge matches what it controls: the kernel's sets, the log files' positions, the state file's rows. A belief that differs from the kernel is an integrity loss even when nothing was corrupted.
- **Availability** means protection is delivered in time: the daemon starts, stays up, enforces a decision promptly and answers the operator. A refusal to start, a paused source and a growing backlog are availability losses, even when the refusal is correct.

## Adversaries

| Id | Who | Starts with | Wants | In scope |
|---|---|---|---|---|
| <span id="adv-001"></span>ADV-001 | A remote client of a watched service, with no account on the host | Network reach to sshd, a web or mail server or another watched service; chooses user names, request paths, headers and timing, and so much of the text those services log. | To avoid being banned, to get someone else banned (the operator, a customer, a monitoring peer), or to stall or crash the daemon. | Yes |
| <span id="adv-002"></span>ADV-002 | A local user without privilege, not in the fail2zig group | A shell on the host; can write journal entries, connect to loopback ports, list /run and /proc, and create files where their permissions allow. | To change bans, read banned addresses, lock out another user or the operator, or gain the daemon's capabilities. | Yes |
| <span id="adv-003"></span>ADV-003 | A member of the fail2zig group (a monitoring user) | Everything [ADV-002](#adv-002) has, plus a connection to the admin socket classed monitor and read access to the configuration file as installed. | To perform a mutation, or to read ban addresses, history and firewall detail reserved for administrators. | Yes |
| <span id="adv-004"></span>ADV-004 | Anyone who can reach the metrics listener | A TCP connection to metrics_bind:metrics_port: every local user on the default 127.0.0.1, and remote parties when the operator binds it wider. | To read host and protection detail, or to tie up the daemon's main thread and connection slots. | Yes |
| <span id="adv-005"></span>ADV-005 | Another administrator or firewall tool on the same host | Root or CAP_NET_ADMIN in the same network namespace: nft, firewalld, ufw, a container runtime or a second operator. Usually not hostile; flushes and rebuilds rulesets as its normal work. | Its own ruleset in place; as a side effect it removes, shadows or reorders fail2zig's rules. | Yes |
| <span id="adv-006"></span>ADV-006 | A non-root account that can write a file the daemon reads | Ownership of, or write access to, a watched log file or its directory (a web server account, a log shipper), or to a configuration, rule or zone file an operator left writable. | To feed the daemon chosen records, to make it read a file it should not, to pause a jail, or to change policy. | Yes |
| <span id="adv-007"></span>ADV-007 | A DNS server or a party on the network path to it | The ability to answer, or forge answers to, the daemon's A and AAAA queries for hostname ignore entries. | To get an attacking address ignored, or a trusted host no longer ignored. | Yes |
| <span id="adv-008"></span>ADV-008 | Whoever can alter what the installer downloads or what the build compiles | Control of the GitHub release assets or the account that publishes them, of the connection the installer uses, or of an upstream the build takes in (the Zig toolchain, the SQLite amalgamation, a pinned workflow action). | Code execution as root at install time, or as the daemon afterwards. | Yes |
| <span id="adv-009"></span>ADV-009 | A compromised daemon account | Code running as user fail2zig inside the unit's sandbox: admin on the socket, owner of the state file, CAP_NET_ADMIN, CAP_NET_RAW and CAP_DAC_READ_SEARCH. | Root, persistence, or files outside its role. | Yes |
| <span id="adv-010"></span>ADV-010 | The operator making a mistake | Root or the daemon uid; a typo in the configuration, a ban of their own address, a metrics listener bound to every interface, a state file copied from another host. | Nothing hostile; the harm is self-lockout, a silently different policy or lost state. | Yes |
| <span id="adv-011"></span>ADV-011 | An attacker who already controls root or the kernel | Full control of the host. | Anything. | No ([GUAR-034](guarantees.md#guar-034)) |
| <span id="adv-012"></span>ADV-012 | An attacker who has compromised a watched service itself | Code execution inside sshd, the web server or another watched service, with that service's identity and its log files. | To use the service's own privileges; fail2zig is incidental. | No ([GUAR-035](guarantees.md#guar-035)) |
| <span id="adv-013"></span>ADV-013 | The author or publisher of a block list an operator loads, or anyone who can alter that list before it is loaded | No host access. Supplies the list content an administrator chooses to load. | To have a chosen address or range banned for good, to cut the operator or a required peer off, or to break or exhaust the loader. | Yes |

## Trust boundaries

A trust boundary is a place where input from a less trusted party reaches fail2zig. The arrows below point the way that input flows.

```mermaid
flowchart LR
    remote["Remote client"] --> service["Watched service"]
    service --> logs["Log files"]
    service --> journal["Journal"]
    writer["Local log writer"] --> logs
    local["Local user"] --> journal
    logs -->|"BND-001, BND-008"| daemon(["fail2zig daemon"])
    journal -->|"BND-001, BND-007"| daemon
    local -->|"BND-002 admin socket"| daemon
    http["HTTP caller"] -->|"BND-003"| daemon
    config["Configuration, rule, ignore and zone files"] -->|"BND-004"| daemon
    state[("State file")] -->|"BND-005"| daemon
    kernel["Kernel firewall, shared with other tools"] -->|"BND-006 readback and events"| daemon
    daemon -->|"bans"| kernel
    dns["DNS server"] -->|"BND-009"| daemon
    host["systemd, clock and host environment"] -->|"BND-013"| daemon
    daemon -->|"BND-010"| client["Client and operator's terminal"]
    daemon -->|"BND-014"| bundle["Support bundle and its reader"]
    fail2ban["fail2ban configuration and database"] -->|"BND-011"| migrate["Migration tools"]
    migrate --> state
    list["Blocklist file"] -->|"BND-015"| client
    client -->|"BND-002 load chunks"| daemon
    release["Release channel"] -->|"BND-012"| installer["Installer, as root"]
    installer -.->|"installs"| daemon
```

The table lists the established boundaries by exposure and adds the blocklist file boundary at the end.

| Id | Crossing | On the untrusted side | What crosses | Worst credible outcome |
|---|---|---|---|---|
| <span id="bnd-001"></span>BND-001 | Log records written by remote clients | A remote client of a watched service ([ADV-001](#adv-001)), through what that service logs. Local writers reach the same path through [BND-007](#bnd-007) and [BND-008](#bnd-008). | The bytes of each log line or journal message: its length, encoding, timestamp text and the address or name inside it; the rate of records and the number of distinct addresses. | The operator's or a third party's address is banned, an attacker is never banned, or a flood stalls the daemon so nothing new is banned. |
| <span id="bnd-002"></span>BND-002 | The admin socket | Local users: a member of the `fail2zig` group ([ADV-003](#adv-003)), any other local user if directory permissions ever admit one ([ADV-002](#adv-002)), a compromised daemon account ([ADV-009](#adv-009)), and the operator ([ADV-010](#adv-010)). | A length-framed command: a tag byte, a request id for mutations, and a JSON body of at most 16 KiB. The kernel supplies the peer's pid, uid and gid. | A local user withdraws every rule, bans any address or unbans themselves. |
| <span id="bnd-006"></span>BND-006 | Kernel firewall state shared with other tools | Other firewall administrators and tools in the same network namespace ([ADV-005](#adv-005)). | What the kernel reports back: netlink replies, dumps and change events for nftables; the output and exit status of `iptables`, `ip6tables` and `ipset`; the presence, order and content of tables, chains, sets, rules and elements. | Protection is absent while status reports it. A ruleset flush by another firewall manager is routine, not exotic. |
| <span id="bnd-012"></span>BND-012 | The release channel and the installer | Whoever can alter what the installer downloads or what the build compiles ([ADV-008](#adv-008)), and local users on the installing host ([ADV-002](#adv-002)). | The release tag name, the checksum manifest, the executable, the unit, the example configuration, manual pages and notices; and the `FAIL2ZIG_*` and `TMPDIR` environment variables. | Code runs as root on every host that installs or upgrades. |
| <span id="bnd-004"></span>BND-004 | The configuration and the files it names | Whoever can write the configuration, rule, ignore or zone files: the operator ([ADV-010](#adv-010)), and a non-root account where a file or directory was left writable ([ADV-006](#adv-006)). | The bytes of `config.toml` at start and at every reload; the rule files, ignore files and time-zone files it names; and their owner, mode and path. | Someone other than the operator decides what is banned, ignored and read. |
| <span id="bnd-005"></span>BND-005 | The state file read back from disk | Earlier supported releases, restored copies, offline tools, the service account ([ADV-009](#adv-009)) and the operator ([ADV-010](#adv-010)). A local user who fills the volume can affect availability without access to the file ([ADV-002](#adv-002)). | Every page and row SQLite reads: schema version, stored bans and their deadlines, source positions, counters and timestamps; and the file's owner, mode, identity and size. | A wrong row accepted as valid bans or releases the wrong addresses. More likely the daemon refuses to start, which leaves the kernel's rules in place and stops new bans. |
| <span id="bnd-007"></span>BND-007 | The journal | Any local process that can write to the journal ([ADV-002](#adv-002)). | What `journalctl` returns: the message, the trusted origin fields, the cursor, repeated and non-UTF-8 fields; and the tool's exit status, error output and run time. | A local user gets any address banned by forging a service's message. |
| <span id="bnd-008"></span>BND-008 | Watched log paths | Whoever can write or replace a watched log path: the logging service's account, log rotation, and a non-root account with write access ([ADV-006](#adv-006)). | What the path names and its metadata: device, inode, size, type, link target, the first bytes, the directory entries a glob matches, and the timing of rotation, truncation and removal. | Evidence is skipped, a jail is paused until the operator acts, or the daemon reads a file its capability reaches and the writer's account does not. |
| <span id="bnd-003"></span>BND-003 | The HTTP monitoring listener | Any caller that can reach the port ([ADV-004](#adv-004)): every local user on the default loopback address, and remote parties when the operator binds it wider. | One HTTP/1.1 request of at most 8 KiB (method, target and headers) and the connection's timing. | Host and protection detail is shown to every local user, or to the network when bound wider, and connection slots or event-loop time are taken from the daemon. |
| <span id="bnd-011"></span>BND-011 | A fail2ban installation read by the migration tools | The fail2ban configuration tree and database, the plan file and the staging directory, and any account able to alter them ([ADV-006](#adv-006)); the operator running the steps ([ADV-010](#adv-010)). | INI files under `/etc/fail2ban`, filter and action files, the rows of fail2ban's SQLite database, and a plan file and staging directory between steps. | Imported bans or policy differ from what fail2ban held, or the fail2ban database is damaged on rollback. |
| <span id="bnd-009"></span>BND-009 | DNS answers | The configured DNS server and the network path to it ([ADV-007](#adv-007)). Where a custom rule has a host-name subject, the remote client who writes the log line chooses the name looked up ([ADV-001](#adv-001)). | Outbound host-name questions and inbound UDP or TCP answers: aliases, addresses, TTLs and response status. | A ban lands on the wrong address, an exclusion covers the wrong address, or a jail waits on a resolver. |
| <span id="bnd-013"></span>BND-013 | The service manager and host environment | systemd and root; in practice the operator's own deviation ([ADV-010](#adv-010)), and the daemon account for signals to its own process ([ADV-009](#adv-009)). | The effective uid and capabilities, `NOTIFY_SOCKET` and `PATH`, signals with their sender uid, the wall and monotonic clocks, `/etc/machine-id`, the network namespace and the file-descriptor limit. | The daemon runs without its confinement, two daemons enforce at once, or bans are timed by a wrong clock. |
| <span id="bnd-010"></span>BND-010 | The client and the operator's terminal | The daemon's replies, which carry text from log lines an attacker wrote ([ADV-001](#adv-001)); whoever sets the client's environment or can place a socket at the path it connects to ([ADV-002](#adv-002)). | Reply frames of at most 1 MiB with JSON payloads (jail names, matched lines, reasons, addresses); the `SSH_CONNECTION` variable and the socket path. | The terminal shows the operator something false, or the lockout guard misses the operator's address. |
| <span id="bnd-014"></span>BND-014 | The support bundle | The reader the operator sends the bundle to; a local user who could influence which host tool the collector runs ([ADV-002](#adv-002)); remote clients whose text is in the logs ([ADV-001](#adv-001)). | Status and configuration, filesystem statistics, aggregate firewall information, host-command output and selected daemon log text, written to a JSON file or standard output. | Banned and ignored addresses, host paths or log text reach a recipient who should not have them. |
| <span id="bnd-015"></span>BND-015 | Blocklist files | A list publisher, anyone able to change the supplied list ([ADV-013](#adv-013)), and local writers with access to the file or its directory ([ADV-006](#adv-006)). | A regular file of addresses and CIDRs, read in the client. The daemon receives bounded chunks of canonical entries from an administrator. | A list blocks the operator or a required peer, or exhausts the available standing capacity. |

The host’s own addresses come from the kernel, which the model trusts. The rule-test tool and command-line arguments act with the authority of whoever runs them.

## Threats and controls

STRIDE was applied to every boundary: spoofing, tampering, repudiation, information disclosure, denial of service and elevation of privilege. That gave 209 threats. 164 are met by a control, 33 are accepted as risks, and 11 fall outside a stated limit of what fail2zig promises. 1 await qualification.

| Boundary | Crossing | Threats | Controlled | Accepted | Outside the promise | Pending | Detail |
|---|---|---|---|---|---|---|---|
| BND-001 | Log records written by remote clients | 18 | 14 | 2 | 2 | 0 | [Threats](threats.md#bnd-001-log-records-written-by-remote-clients) |
| BND-002 | The admin socket | 19 | 16 | 3 | 0 | 0 | [Threats](threats.md#bnd-002-the-admin-socket) |
| BND-006 | Kernel firewall state shared with other tools | 26 | 16 | 7 | 2 | 1 | [Threats](threats.md#bnd-006-kernel-firewall-state-shared-with-other-tools) |
| BND-012 | The release channel and the installer | 15 | 14 | 1 | 0 | 0 | [Threats](threats.md#bnd-012-the-release-channel-and-the-installer) |
| BND-004 | The configuration and the files it names | 17 | 15 | 2 | 0 | 0 | [Threats](threats.md#bnd-004-the-configuration-and-the-files-it-names) |
| BND-005 | The state file read back from disk | 32 | 22 | 7 | 3 | 0 | [Threats](threats.md#bnd-005-the-state-file-read-back-from-disk) |
| BND-007 | The journal | 5 | 5 | 0 | 0 | 0 | [Threats](threats.md#bnd-007-the-journal) |
| BND-008 | Watched log paths | 9 | 7 | 2 | 0 | 0 | [Threats](threats.md#bnd-008-watched-log-paths) |
| BND-003 | The HTTP monitoring listener | 7 | 6 | 0 | 1 | 0 | [Threats](threats.md#bnd-003-the-http-monitoring-listener) |
| BND-011 | A fail2ban installation read by the migration tools | 14 | 12 | 2 | 0 | 0 | [Threats](threats.md#bnd-011-a-fail2ban-installation-read-by-the-migration-tools) |
| BND-009 | DNS answers | 7 | 4 | 2 | 1 | 0 | [Threats](threats.md#bnd-009-dns-answers) |
| BND-013 | The service manager and host environment | 14 | 10 | 3 | 1 | 0 | [Threats](threats.md#bnd-013-the-service-manager-and-host-environment) |
| BND-010 | The client and the operator's terminal | 9 | 8 | 0 | 1 | 0 | [Threats](threats.md#bnd-010-the-client-and-the-operators-terminal) |
| BND-014 | The support bundle | 10 | 9 | 1 | 0 | 0 | [Threats](threats.md#bnd-014-the-support-bundle) |
| BND-015 | Blocklist files | 7 | 6 | 1 | 0 | 0 | [Threats](threats.md#bnd-015-blocklist-files) |

[Threats](threats.md) gives every threat with its adversary and treatment, and says why a STRIDE category has no threat at a boundary where that is so. [Controls](control-register.md) gives each control.

## How controls are proven

A proof is a script under [`tests/proofs/`](../../tests/proofs/README.md) that runs against an installed fail2zig on a disposable Debian 13 host. It runs the accepted case first, then the attacks the control must refuse, and checks documented behaviour and kernel state from outside the product. [`index.yaml`](../../tests/proofs/index.yaml) maps each script to its control, threats and boundaries.

A proof shows the cases it runs, on the day it ran. Each control names its script, the date of its last recorded run and the number of cases that passed.

| Evidence | Controls |
|---|---|
| A proof script with a dated run | 81 |
| One recorded showing on an earlier release, with no repeatable script | 3 |
| Not yet shown | 44 |

Where part of a control cannot be observed from outside the product, its entry says which part and why.

## Accepted risks

33 risks are accepted. Each entry in [Accepted risks](risks.md) says what can happen, why it is accepted, what you can do about it and what would reopen the decision.

| Id | In short |
|---|---|
| [RSK-001](risks.md#rsk-001) | A foreign firewall change in the interval after a lost event feed |
| [RSK-002](risks.md#rsk-002) | One kind of database count costs more than its budget shows |
| [RSK-003](risks.md#rsk-003) | A replayed log line can be counted twice |
| [RSK-004](risks.md#rsk-004) | A full filesystem pauses intake or refuses a start |
| [RSK-005](risks.md#rsk-005) | A crash at one point of an upgrade needs operator action |
| [RSK-006](risks.md#rsk-006) | An upgrade needs free disk space for its backup |
| [RSK-007](risks.md#rsk-007) | A host-name exclusion can hold a jail while DNS fails |
| [RSK-008](risks.md#rsk-008) | The log's own writer is trusted |
| [RSK-009](risks.md#rsk-009) | The support bundle can wait on a host command |
| [RSK-010](risks.md#rsk-010) | The service account can rewrite its own state |
| [RSK-011](risks.md#rsk-011) | A forward clock step ends bans early |
| [RSK-012](risks.md#rsk-012) | Repeated firewall tool start failures can leave resources charged |
| [RSK-013](risks.md#rsk-013) | The build environment is trusted |
| [RSK-014](risks.md#rsk-014) | Rollback trusts the operator's confirmation |
| [RSK-015](risks.md#rsk-015) | The `fail2zig` group can read the configuration |
| [RSK-016](risks.md#rsk-016) | Migration cutover does not carry source positions over |
| [RSK-017](risks.md#rsk-017) | The configured resolver is trusted and learns names |
| [RSK-018](risks.md#rsk-018) | Some expired rules outlive a stopped daemon |
| [RSK-019](risks.md#rsk-019) | Replaying a full pool of bans takes minutes |
| [RSK-020](risks.md#rsk-020) | The memory ceiling refuses large jail counts |
| [RSK-021](risks.md#rsk-021) | An active ban can expire before its pending promotion reaches the standing set. |
| [RSK-022](risks.md#rsk-022) | Standing assurance applies to the set as a whole. Other firewall tools can change individual members between checks. |
| [RSK-023](risks.md#rsk-023) | The state file can shed old records under pressure, shortening both history and strike memory. |
| [RSK-024](risks.md#rsk-024) | A shared or reassigned address can reach a permanent fourth strike. |
| [RSK-025](risks.md#rsk-025) | A list can block a required peer that is outside the standing exemptions. |
| [RSK-026](risks.md#rsk-026) | Independent firewall management can change standing exemptions between checks. |
| [RSK-027](risks.md#rsk-027) | A jail-specific exclusion can leave independently owned standing coverage in place. |
| [RSK-028](risks.md#rsk-028) | Standing detections can keep blocking after a jail is removed. |
| [RSK-029](risks.md#rsk-029) | List replacement discards the old edition's members. |
| [RSK-030](risks.md#rsk-030) | A staged list chunk has no audit record of its own. |
| [RSK-031](risks.md#rsk-031) | A 0.4.14 installation over 16,384 temporary bans must wait to upgrade. |
| [RSK-032](risks.md#rsk-032) | Restoring one standing set can leave state and kernel rules out of sync. |
| [RSK-033](risks.md#rsk-033) | An ipset save during publication can preserve inconsistent standing state. |

## What the deployment must provide

fail2zig relies on 19 [assumptions](guarantees.md#assumptions) about the host. It checks some of them. These it does not check, and a deployment that breaks one runs with no error:

- [ASM-001](guarantees.md#asm-001): The root account, the kernel and the host's own tools (`journalctl`, `iptables` and `ipset` under `/usr/bin` and `/usr/sbin`) are not compromised.
- [ASM-002](guarantees.md#asm-002): The daemon is started through the shipped systemd unit, as user `fail2zig`.
- [ASM-009](guarantees.md#asm-009): The operator keeps the metrics listener on loopback, or restricts who can reach it.
- [ASM-013](guarantees.md#asm-013): The configured DNS server answers truthfully, and the path to it cannot be spoofed.
- [ASM-015](guarantees.md#asm-015): The service's environment is set by systemd alone: `NOTIFY_SOCKET` names systemd's socket and `PATH` lists system directories.
- [ASM-016](guarantees.md#asm-016): Members of the `fail2zig` group are trusted with everything in the configuration file.
- [ASM-019](guarantees.md#asm-019): The project's GitHub account, repository and release workflow are under the maintainer's control.

## Out of scope

- A host whose root account or kernel is already compromised ([ADV-011](#adv-011), [GUAR-034](guarantees.md#guar-034)).
- The services fail2zig watches. A flaw in sshd, a web or mail server, or the kernel is outside the product ([ADV-012](#adv-012), [GUAR-035](guarantees.md#guar-035)).
- A daemon started by hand outside the shipped unit. It inherits the caller's privileges ([GUAR-046](guarantees.md#guar-046)).
- A metrics listener the operator exposes beyond loopback. It has no authentication ([GUAR-036](guarantees.md#guar-036)).
- Platforms other than Debian 13 x86_64, for live behaviour ([GUAR-044](guarantees.md#guar-044)).
- What happens to a packet in the rest of the host's ruleset. A confirmed ban shows fail2zig's rule exists, not that no earlier rule accepts the traffic ([GUAR-070](guarantees.md#guar-070)).
- Parity with fail2ban's own actions, filters and extensions during migration. Protection fail2zig cannot carry over blocks the cutover ([GUAR-047](guarantees.md#guar-047)).

The full list of what is not promised is under [Non-guarantees](guarantees.md#non-guarantees).

## Reporting

Report a vulnerability through a private [security advisory](https://github.com/ul0gic/fail2zig/security/advisories/new), as the [security policy](../../SECURITY.md) describes. Report a mistake on these pages as an ordinary issue.
