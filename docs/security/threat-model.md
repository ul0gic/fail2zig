# Threat model

fail2zig reads logs that remote clients write into, decides bans and changes the kernel firewall. This page gives what it protects, who might attack it, where untrusted input reaches it and how many threats were found at each of those points. To report a vulnerability, use a private [security advisory](https://github.com/ul0gic/fail2zig/security/advisories/new), as the [security policy](../../SECURITY.md) describes. Report a mistake on these pages as an ordinary issue.

## Scope

| Field | Detail |
|---|---|
| Product | fail2zig: the daemon, the administrative client, the migration and repair tools, the installer and the release process. |
| Method | STRIDE over every trust boundary. Each threat is controlled, accepted as a risk, or outside what fail2zig promises. |
| Platform | Linux. The proofs run on Debian 13 x86_64 ([GUAR-044](guarantees.md#guar-044)). |

The model covers one daemon per host, running under the shipped systemd unit as the `fail2zig` user, the client that talks to it over a local Unix socket, the state file, and the path a release takes from the build to an installed host. What it does not cover is listed under [Out of scope](#out-of-scope).

## How to read this model

The model is one chain. fail2zig makes a promise (a guarantee). The promise can fail where less trusted input reaches the product (a trust boundary). Someone can make it fail there in a particular way (a threat). A control prevents or reports that, or the gap is left open on purpose (an accepted risk). Each control lists the evidence that it works (its proof).

| Page | Holds | Ids |
|---|---|---|
| Threat model (this page) | Scope, assets, adversaries and trust boundaries, with a summary of the other pages. | `ADV-NNN`, `BND-NNN` |
| [Guarantees](guarantees.md) | 67 guarantees, 15 non-guarantees and 20 assumptions about the deployment. | `GUAR-NNN`, `ASM-NNN` |
| [Threats](threats.md) | 210 threats, by trust boundary and STRIDE category, each with its treatment. | `THR-NNN` |
| [Controls](control-register.md) | 129 controls: what each does, what you see when it acts, its proof and its limits. | `CTL-NNN` |
| [Accepted risks](risks.md) | 34 accepted risks, the controls that were considered and declined, and open limits. | `RSK-NNN`, `DEC-NNN` |

Every entry has an id that an issue or a report can cite. An id is never reused or renumbered.

Each guarantee says which kind of claim it is:

- **Enforced.** fail2zig prevents the outcome.
- **Detected and reported.** fail2zig notices the outcome and tells the operator; it does not prevent it.
- **Operator-dependent.** The claim holds only while the operator does their part, which the entry names.

Terms used throughout:

- **Jail.** A named unit of configuration that pairs log sources with a filter and a ban policy.
- **Source.** A log file or journal stream a jail reads. Its *position* is how far it has read.
- **Generation.** One accepted version of the configuration.
- **Readback.** The daemon reading its own objects back from the kernel to compare them with what it believes.
- **State file.** The SQLite database that holds positions, counted failures, bans and history.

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

Each threat is weighed against three properties:

- **Confidentiality.** fail2zig must not reveal banned and ignored addresses, log paths, host identity or configuration contents in its outputs, logs, support bundles and errors.
- **Integrity.** Stored data is what was written, and what the daemon believes matches the kernel's sets, the log positions and the state file.
- **Availability.** The daemon starts, stays up, enforces a decision promptly and answers the operator. A refusal to start is a loss of availability even when the refusal is correct.

## Adversaries

An adversary that is out of scope says so in its row, with the guarantee that excludes it.

| Id | Who | Starts with | Wants |
|---|---|---|---|
| <span id="adv-001"></span>ADV-001 | A remote client of a watched service, with no account on the host | Network reach to sshd, a web or mail server or another watched service; chooses user names, request paths, headers and timing, and so much of the text those services log. | To avoid being banned, to get someone else banned (the operator, a customer, a monitoring peer), or to stall or crash the daemon. |
| <span id="adv-002"></span>ADV-002 | A local user without privilege, not in the fail2zig group | A shell on the host; can write journal entries, connect to loopback ports, list /run and /proc, and create files where their permissions allow. | To change bans, read banned addresses, lock out another user or the operator, or gain the daemon's capabilities. |
| <span id="adv-003"></span>ADV-003 | A member of the fail2zig group (a monitoring user) | Everything [ADV-002](#adv-002) has, plus a connection to the admin socket with monitor rights and read access to the configuration file as installed. | To perform a mutation, or to read ban addresses, history and firewall detail reserved for administrators. |
| <span id="adv-004"></span>ADV-004 | Anyone who can reach the metrics listener | A TCP connection to metrics_bind:metrics_port: every local user on the default 127.0.0.1, and remote parties when the operator binds it wider. | To read host and protection detail, or to tie up the daemon's main thread and connection slots. |
| <span id="adv-005"></span>ADV-005 | Another administrator or firewall tool on the same host | Root or CAP_NET_ADMIN in the same network namespace: nft, firewalld, ufw, a container runtime or a second operator. Usually not hostile; flushes and rebuilds rulesets as its normal work. | Its own ruleset in place; as a side effect it removes, shadows or reorders fail2zig's rules. |
| <span id="adv-006"></span>ADV-006 | A non-root account that can write a file the daemon reads | Ownership of, or write access to, a watched log file or its directory (a web server account, a log shipper), or to a configuration, rule or zone file an operator left writable. | To feed the daemon chosen records, to make it read a file it should not, to pause a jail, or to change policy. |
| <span id="adv-007"></span>ADV-007 | A DNS server or a party on the network path to it | The ability to answer, or forge answers to, the daemon's A and AAAA queries for hostname ignore entries. | To get an attacking address ignored, or a trusted host no longer ignored. |
| <span id="adv-008"></span>ADV-008 | Whoever can alter what the installer downloads or what the build compiles | Control of the GitHub release assets or the account that publishes them, of the connection the installer uses, or of an upstream the build takes in (the Zig toolchain, the SQLite amalgamation, a pinned workflow action). | Code execution as root at install time, or as the daemon afterwards. |
| <span id="adv-009"></span>ADV-009 | A compromised daemon account | Code running as user fail2zig inside the unit's sandbox: admin on the socket, owner of the state file, CAP_NET_ADMIN, CAP_NET_RAW and CAP_DAC_READ_SEARCH. | Root, persistence, or files outside its role. |
| <span id="adv-010"></span>ADV-010 | The operator making a mistake | Root or the daemon uid; a typo in the configuration, a ban of their own address, a metrics listener bound to every interface, a state file copied from another host. | Nothing hostile; the harm is self-lockout, a silently different policy or lost state. |
| <span id="adv-011"></span>ADV-011 | An attacker who already controls root or the kernel. Out of scope ([GUAR-034](guarantees.md#guar-034)). | Full control of the host. | Anything. |
| <span id="adv-012"></span>ADV-012 | An attacker who has compromised a watched service itself. Out of scope ([GUAR-035](guarantees.md#guar-035)). | Code execution inside sshd, the web server or another watched service, with that service's identity and its log files. | To use the service's own privileges; fail2zig is incidental. |
| <span id="adv-013"></span>ADV-013 | The author or publisher of a block list an operator loads, or anyone who can alter that list before it is loaded | No host access. Supplies the list content an administrator chooses to load. | To have a chosen address or range banned for good, to cut the operator or a required peer off, or to break or exhaust the loader. |

## Trust boundaries

A trust boundary is a place where input from a less trusted party reaches fail2zig. The arrows below point the way that input flows. [Threats](threats.md) lists what crosses each boundary.

```mermaid
flowchart LR
    remote["Remote<br/>client"] --> service["Watched<br/>service"]
    service --> logs["Log<br/>files"]
    service --> journal["Journal"]
    writer["Local log<br/>writer"] --> logs
    local["Local<br/>user"] --> journal
    logs -->|"BND-001, BND-008"| daemon(["fail2zig<br/>daemon"])
    journal -->|"BND-001, BND-007"| daemon
    local -->|"BND-002"| daemon
    http["HTTP<br/>caller"] -->|"BND-003"| daemon
    config["Configuration, rule,<br/>ignore and zone files"] -->|"BND-004"| daemon
    state[("State<br/>file")] -->|"BND-005"| daemon
    kernel["Kernel firewall,<br/>shared with<br/>other tools"] -->|"BND-006"| daemon
    daemon -->|"bans"| kernel
    dns["DNS<br/>server"] -->|"BND-009"| daemon
    host["systemd, clock<br/>and host<br/>environment"] -->|"BND-013"| daemon
    daemon -->|"BND-010"| client["Client and<br/>operator's<br/>terminal"]
    daemon -->|"BND-014"| bundle["Support bundles<br/>and exports"]
    fail2ban["fail2ban<br/>configuration<br/>and database"] -->|"BND-011"| migrate["Migration<br/>tools"]
    migrate --> state
    list["Blocklist<br/>file"] -->|"BND-015"| client
    client -->|"BND-002"| daemon
    release["Release<br/>channel"] -->|"BND-012"| installer["Installer,<br/>as root"]
    installer -.->|"installs"| daemon
```

| Id | Crossing | On the untrusted side | Worst credible outcome |
|---|---|---|---|
| <span id="bnd-001"></span>BND-001 | Log records written by remote clients | A remote client ([ADV-001](#adv-001)) supplies text through a watched service. Local users ([ADV-002](#adv-002)) and file writers ([ADV-006](#adv-006)) can supply records through [BND-007](#bnd-007) and [BND-008](#bnd-008). | The operator's or a third party's address is banned, an attacker is never banned, or a flood stalls the daemon so nothing new is banned. |
| <span id="bnd-002"></span>BND-002 | The admin socket | Local users: a member of the `fail2zig` group ([ADV-003](#adv-003)), any other local user if directory permissions ever admit one ([ADV-002](#adv-002)), a compromised daemon account ([ADV-009](#adv-009)), and the operator ([ADV-010](#adv-010)). | A local user withdraws every rule, bans any address or unbans themselves. |
| <span id="bnd-003"></span>BND-003 | The HTTP monitoring listener | Anyone who can reach the port ([ADV-004](#adv-004)), including local users on loopback ([ADV-002](#adv-002)). The operator ([ADV-010](#adv-010)) chooses where the listener binds. | Host and protection detail is shown to every local user, or to the network when bound wider, and connection slots or event-loop time are taken from the daemon. |
| <span id="bnd-004"></span>BND-004 | The configuration and the files it names | The operator ([ADV-010](#adv-010)) and anyone with write access to a policy input, including a local file writer ([ADV-006](#adv-006)) or the service account ([ADV-009](#adv-009)) where permissions allow it. | Someone other than the operator decides what is banned, ignored and read. |
| <span id="bnd-005"></span>BND-005 | The state file read back from disk | The service account ([ADV-009](#adv-009)) or an operator restoring a copy ([ADV-010](#adv-010)) supplies state. A local user can fill the volume ([ADV-002](#adv-002)). The reader also depends on the SQLite build ([ADV-008](#adv-008)). | A wrong row accepted as valid bans or releases the wrong addresses. More likely the daemon refuses to start, which leaves the kernel's rules in place and stops new bans. |
| <span id="bnd-006"></span>BND-006 | Kernel firewall state shared with other tools | Other firewall administrators or tools ([ADV-005](#adv-005)) and the operator ([ADV-010](#adv-010)) share the network namespace. | Protection is absent while status reports it. Other firewall managers flush the ruleset as routine work. |
| <span id="bnd-007"></span>BND-007 | The journal | Local processes can write journal entries ([ADV-002](#adv-002)). Remote clients ([ADV-001](#adv-001)) influence what a watched service writes. | A local user gets any address banned by forging a service's message. |
| <span id="bnd-008"></span>BND-008 | Watched log paths | The operator ([ADV-010](#adv-010)) chooses the paths. A service, log rotation job or other local writer ([ADV-006](#adv-006)) can change the files. | Evidence is skipped, a jail is paused until the operator acts, or the daemon reads a file its capability reaches and the writer's account does not. |
| <span id="bnd-009"></span>BND-009 | DNS answers | The configured DNS server and the network path to it ([ADV-007](#adv-007)). Where a custom rule has a host-name subject, the remote client who writes the log line chooses the name looked up ([ADV-001](#adv-001)). | A ban lands on the wrong address, an exclusion covers the wrong address, or a jail waits on a resolver. |
| <span id="bnd-010"></span>BND-010 | The client and the operator's terminal | The operator ([ADV-010](#adv-010)) chooses the socket. A local user ([ADV-002](#adv-002)) can influence the environment or socket where permissions allow. Replies can include log text from remote clients ([ADV-001](#adv-001)). | The terminal shows the operator something false, or the lockout guard misses the operator's address. |
| <span id="bnd-011"></span>BND-011 | A fail2ban installation read by the migration tools | The fail2ban configuration tree and database, the plan file and the staging directory, and any account able to alter them ([ADV-006](#adv-006)); the operator running the steps ([ADV-010](#adv-010)). | Imported bans or policy differ from what fail2ban held, or the fail2ban database is damaged on rollback. |
| <span id="bnd-012"></span>BND-012 | The release channel and the installer | The release provider and build inputs ([ADV-008](#adv-008)), the operator choosing what to install ([ADV-010](#adv-010)), local users ([ADV-002](#adv-002)) and the service account ([ADV-009](#adv-009)) on the installing host. | Code runs as root on every host that installs or upgrades. |
| <span id="bnd-013"></span>BND-013 | The service manager and host environment | systemd and root; in practice the operator's own deviation ([ADV-010](#adv-010)), and the daemon account for signals to its own process ([ADV-009](#adv-009)). | The daemon runs without its confinement, two daemons enforce at once, or bans are timed by a wrong clock. |
| <span id="bnd-014"></span>BND-014 | Support bundles and exports | The operator ([ADV-010](#adv-010)) selects the recipient. A local user ([ADV-002](#adv-002)) can influence the caller's environment. Remote clients ([ADV-001](#adv-001)) supply text in the logs. | Banned and ignored addresses, host paths or log text reach a recipient who should not have them. |
| <span id="bnd-015"></span>BND-015 | Blocklist files | A list publisher or anyone able to alter the supplied list ([ADV-013](#adv-013)), local file writers ([ADV-006](#adv-006)) and the operator choosing the file and options ([ADV-010](#adv-010)). | A list blocks the operator or a required peer, or exhausts the available standing capacity. |

The host’s own addresses come from the kernel, which the model trusts. The rule-test tool and command-line arguments act with the authority of whoever runs them.

## Threats and controls

STRIDE was applied to every boundary: spoofing, tampering, repudiation, information disclosure, denial of service and elevation of privilege. That gave 210 threats. 166 are met by a control, 33 are accepted as risks, and 11 are outside what fail2zig promises.

| Boundary | Crossing | Threats | Controlled | Accepted | Outside the promise | Detail |
|---|---|---|---|---|---|---|
| BND-001 | Log records written by remote clients | 18 | 14 | 2 | 2 | [Threats](threats.md#bnd-001-log-records-written-by-remote-clients) |
| BND-002 | The admin socket | 19 | 16 | 3 | 0 | [Threats](threats.md#bnd-002-the-admin-socket) |
| BND-003 | The HTTP monitoring listener | 7 | 6 | 0 | 1 | [Threats](threats.md#bnd-003-the-http-monitoring-listener) |
| BND-004 | The configuration and the files it names | 17 | 15 | 2 | 0 | [Threats](threats.md#bnd-004-the-configuration-and-the-files-it-names) |
| BND-005 | The state file read back from disk | 32 | 22 | 7 | 3 | [Threats](threats.md#bnd-005-the-state-file-read-back-from-disk) |
| BND-006 | Kernel firewall state shared with other tools | 26 | 17 | 7 | 2 | [Threats](threats.md#bnd-006-kernel-firewall-state-shared-with-other-tools) |
| BND-007 | The journal | 5 | 5 | 0 | 0 | [Threats](threats.md#bnd-007-the-journal) |
| BND-008 | Watched log paths | 9 | 7 | 2 | 0 | [Threats](threats.md#bnd-008-watched-log-paths) |
| BND-009 | DNS answers | 7 | 4 | 2 | 1 | [Threats](threats.md#bnd-009-dns-answers) |
| BND-010 | The client and the operator's terminal | 10 | 9 | 0 | 1 | [Threats](threats.md#bnd-010-the-client-and-the-operators-terminal) |
| BND-011 | A fail2ban installation read by the migration tools | 14 | 12 | 2 | 0 | [Threats](threats.md#bnd-011-a-fail2ban-installation-read-by-the-migration-tools) |
| BND-012 | The release channel and the installer | 15 | 14 | 1 | 0 | [Threats](threats.md#bnd-012-the-release-channel-and-the-installer) |
| BND-013 | The service manager and host environment | 14 | 10 | 3 | 1 | [Threats](threats.md#bnd-013-the-service-manager-and-host-environment) |
| BND-014 | Support bundles and exports | 10 | 9 | 1 | 0 | [Threats](threats.md#bnd-014-support-bundles-and-exports) |
| BND-015 | Blocklist files | 7 | 6 | 1 | 0 | [Threats](threats.md#bnd-015-blocklist-files) |

[Threats](threats.md) gives every threat with its adversary and treatment, and says why a STRIDE category has no threat at a boundary where that is so. [Controls](control-register.md) gives each control.

## How controls are proven

Most controls have a Ruby proof that runs against an installed fail2zig. [`index.yaml`](../../tests/proofs/index.yaml) lists each script's primary control, any controls that share its cases, the related threats and the boundaries involved. Follow a threat ID to [Threats](threats.md) for its adversary and treatment. The case names and the [control register](control-register.md#reading-a-proof) describe what the run actually checked.

The scripts are public so that you can run them. The [README](../../tests/proofs/README.md) gives the host a proof needs and the one command that runs one proof or all of them.

| Evidence | Controls |
|---|---|
| A proof script with a recorded run | 124 |
| A recorded release workflow run | 1 |
| Shown once, with no repeatable script | 4 |
| No recorded run | 0 |

Where part of a control cannot be observed from outside the product, its entry says which part and why.

## Accepted risks

34 risks are accepted. Each entry in [Accepted risks](risks.md) says what can happen, why it is accepted, what you can do about it and what would reopen the decision.

## What the deployment must provide

fail2zig relies on 20 [assumptions](guarantees.md#assumptions) about the host. It checks some of them. These it does not check, and a deployment that breaks one runs with no error:

- [ASM-001](guarantees.md#asm-001): The root account, the kernel and the host's own tools (`journalctl`, `iptables` and `ipset` under `/usr/bin` and `/usr/sbin`) are not compromised.
- [ASM-002](guarantees.md#asm-002): The daemon is started through the shipped systemd unit, as user `fail2zig`.
- [ASM-009](guarantees.md#asm-009): The operator keeps the metrics listener on loopback, or restricts who can reach it.
- [ASM-013](guarantees.md#asm-013): The configured DNS server answers truthfully, and the path to it cannot be spoofed.
- [ASM-015](guarantees.md#asm-015): The service's environment is set by systemd alone: `NOTIFY_SOCKET` names systemd's socket and `PATH` lists system directories.
- [ASM-016](guarantees.md#asm-016): Members of the `fail2zig` group are trusted with everything in the configuration file.
- [ASM-019](guarantees.md#asm-019): The project's GitHub account, repository and release workflow are under the maintainer's control.
- [ASM-020](guarantees.md#asm-020): The operator or designated updater controls the blocklist file and its directory.

## Out of scope

- A host whose root account or kernel is already compromised ([ADV-011](#adv-011), [GUAR-034](guarantees.md#guar-034)).
- The services fail2zig watches. A flaw in sshd, a web or mail server, or the kernel is outside the product ([ADV-012](#adv-012), [GUAR-035](guarantees.md#guar-035)).
- A daemon started by hand outside the shipped unit. It inherits the caller's privileges ([GUAR-046](guarantees.md#guar-046)).
- A metrics listener the operator exposes beyond loopback. It has no authentication ([GUAR-036](guarantees.md#guar-036)).
- Enforcement on platforms other than Debian 13 x86_64 ([GUAR-044](guarantees.md#guar-044)).
- What happens to a packet in the rest of the host's ruleset. A confirmed ban shows fail2zig's rule exists, not that no earlier rule accepts the traffic ([GUAR-070](guarantees.md#guar-070)).
- Parity with fail2ban's own actions, filters and extensions during migration. Protection fail2zig cannot carry over blocks the cutover ([GUAR-047](guarantees.md#guar-047)).

The full list of what is not promised is under [Non-guarantees](guarantees.md#non-guarantees).
