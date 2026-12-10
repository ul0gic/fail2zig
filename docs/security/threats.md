# Threats

This page lists every threat in the [threat model](threat-model.md). The threats are grouped by [trust boundary](threat-model.md#trust-boundaries) and within each boundary by STRIDE category.

Each row names the [adversary](threat-model.md#adversaries) who can mount the threat and its treatment:

- **Controlled by** a [control](control-register.md). The control's entry says what fail2zig does, what you see when it acts, how it was proven and what it leaves open.
- **Accepted as** a [risk](risks.md). The entry says what can happen and what you can do.
- **Outside the promise.** The linked [guarantee or non-guarantee](guarantees.md) states a limit.
- **Qualification pending.** This case awaits evidence from the candidate.

A row that reads "No threat" records why a STRIDE category does not apply at that boundary.

| Boundary | Crossing | Threats | Controlled | Accepted | Outside the promise | Pending |
|---|---|---|---|---|---|---|
| BND-001 | Log records written by remote clients | 18 | 14 | 2 | 2 | 0 |
| BND-002 | The admin socket | 19 | 16 | 3 | 0 | 0 |
| BND-006 | Kernel firewall state shared with other tools | 26 | 16 | 7 | 2 | 1 |
| BND-012 | The release channel and the installer | 15 | 14 | 1 | 0 | 0 |
| BND-004 | The configuration and the files it names | 17 | 15 | 2 | 0 | 0 |
| BND-005 | The state file read back from disk | 32 | 22 | 7 | 3 | 0 |
| BND-007 | The journal | 5 | 5 | 0 | 0 | 0 |
| BND-008 | Watched log paths | 9 | 7 | 2 | 0 | 0 |
| BND-003 | The HTTP monitoring listener | 7 | 6 | 0 | 1 | 0 |
| BND-011 | A fail2ban installation read by the migration tools | 14 | 12 | 2 | 0 | 0 |
| BND-009 | DNS answers | 7 | 4 | 2 | 1 | 0 |
| BND-013 | The service manager and host environment | 14 | 10 | 3 | 1 | 0 |
| BND-010 | The client and the operator's terminal | 9 | 8 | 0 | 1 | 0 |
| BND-014 | The support bundle | 10 | 9 | 1 | 0 | 0 |
| BND-015 | Blocklist files | 7 | 6 | 1 | 0 | 0 |
| Total |  | 209 | 164 | 33 | 11 | 1 |

## BND-001 Log records written by remote clients

- **On the untrusted side:** A remote client of a watched service ([ADV-001](threat-model.md#adv-001)), through what that service logs. Local writers reach the same path through [BND-007](threat-model.md#bnd-007) and [BND-008](threat-model.md#bnd-008).
- **What crosses:** The bytes of each log line or journal message: its length, encoding, timestamp text and the address or name inside it; the rate of records and the number of distinct addresses.
- **Worst credible outcome:** The operator's or a third party's address is banned, an attacker is never banned, or a flood stalls the daemon so nothing new is banned.
- **Properties, most important first:** integrity, then availability, then confidentiality.

| Id | Category | What can go wrong | Adversary | Treatment |
|---|---|---|---|---|
| <span id="thr-395"></span>THR-395 | Spoofing | A shared or spoofed address reaches its fourth strike and a required peer is blocked permanently. | [ADV-001](threat-model.md#adv-001) | Accepted as [RSK-024](risks.md#rsk-024) |
| <span id="thr-001"></span>THR-001 | Spoofing | Client-supplied text may be mistaken for the peer field by a service filter that searches for field markers. | [ADV-001](threat-model.md#adv-001) | Controlled by [CTL-100](control-register.md#ctl-100) |
| <span id="thr-002"></span>THR-002 | Spoofing | A remote SSH client supplies address-like text that could be mistaken for the connection peer. | [ADV-001](threat-model.md#adv-001) | Controlled by [CTL-032](control-register.md#ctl-032) |
| <span id="thr-003"></span>THR-003 | Spoofing | A client supplies extra addresses in access-log or sensor fields that could displace the peer address the service recorded. | [ADV-001](threat-model.md#adv-001) | Controlled by [CTL-033](control-register.md#ctl-033) |
| <span id="thr-383"></span>THR-383 | Spoofing | Forged log lines or spoofed-source traffic, or the earlier holder of a shared or reassigned address, drive an unrelated party's address to a permanent ban at the fourth strike. | [ADV-001](threat-model.md#adv-001) | Controlled by [CTL-122](control-register.md#ctl-122) |
| <span id="thr-004"></span>THR-004 | Tampering | Text reaching a custom rule can select a local interface address that the jail's self exclusion promises to protect. | [ADV-001](threat-model.md#adv-001) | Controlled by [CTL-090](control-register.md#ctl-090) |
| <span id="thr-005"></span>THR-005 | Tampering | Failure records naming an address in the jail's effective ignore list could contribute to a ban. | [ADV-001](threat-model.md#adv-001) | Controlled by [CTL-034](control-register.md#ctl-034) |
| <span id="thr-011"></span>THR-011 | Tampering | Under tracking pressure a slow client can lose its partial failure count when idle tracked addresses are evicted. | [ADV-001](threat-model.md#adv-001) | Outside the promise: [GUAR-040](guarantees.md#guar-040) |
| <span id="thr-013"></span>THR-013 | Tampering | Malformed text could yield a candidate from a damaged address or from a prefix of an over-limit decoded record. | [ADV-001](threat-model.md#adv-001) | Controlled by [CTL-035](control-register.md#ctl-035) |
| None | Repudiation | No threat. The service reports events about remote clients. This interface promises neither authenticated user attribution nor a non-repudiation record for a client's denial. |  |  |
| None | Information disclosure | No threat. A remote client supplies log data and receives no daemon response on this path. Local evidence readers cross separate file and operator boundaries. |  |  |
| <span id="thr-007"></span>THR-007 | Denial of service | When a service can write an oversized record to a log file, later valid records in that source can stop being read. | [ADV-001](threat-model.md#adv-001) | Controlled by [CTL-115](control-register.md#ctl-115) |
| <span id="thr-008"></span>THR-008 | Denial of service | A client using many addresses can delay new decisions by filling the tracking pool and adding work to each admission. | [ADV-001](threat-model.md#adv-001) | Controlled by [CTL-013](control-register.md#ctl-013) |
| <span id="thr-009"></span>THR-009 | Denial of service | Many distinct addresses can grow the per-address memory tables beyond the ceiling stated to operators. | [ADV-001](threat-model.md#adv-001) | Outside the promise: [GUAR-050](guarantees.md#guar-050) |
| <span id="thr-012"></span>THR-012 | Denial of service | A busy, growing log can strand a record that was refused earlier if that record's stored identity changes when it is retried. | [ADV-001](threat-model.md#adv-001) | Controlled by [CTL-019](control-register.md#ctl-019) |
| <span id="thr-014"></span>THR-014 | Denial of service | A busy source can consume the time the worker needs to read another jail's records. | [ADV-001](threat-model.md#adv-001) | Controlled by [CTL-036](control-register.md#ctl-036) |
| <span id="thr-015"></span>THR-015 | Denial of service | A continuing stream of new addresses can consume storage needed for future decisions. | [ADV-001](threat-model.md#adv-001) | Controlled by [CTL-024](control-register.md#ctl-024), [CTL-025](control-register.md#ctl-025) |
| <span id="thr-384"></span>THR-384 | Denial of service | Many attacking addresses fill the ban records until the oldest are shed and their strikes forgotten early. | [ADV-001](threat-model.md#adv-001) | Accepted as [RSK-023](risks.md#rsk-023) |
| <span id="thr-388"></span>THR-388 | Denial of service | A continuing stream of offenders under long bans fills the 16,384-entry active pool until new bans wait. | [ADV-001](threat-model.md#adv-001) | Controlled by [CTL-123](control-register.md#ctl-123) |
| <span id="thr-010"></span>THR-010 | Elevation of privilege | A remote client could obtain the daemon's execution privileges if log text were interpreted as a command. | [ADV-001](threat-model.md#adv-001) | Controlled by [CTL-037](control-register.md#ctl-037) |

## BND-002 The admin socket

- **On the untrusted side:** Local users: a member of the `fail2zig` group ([ADV-003](threat-model.md#adv-003)), any other local user if directory permissions ever admit one ([ADV-002](threat-model.md#adv-002)), a compromised daemon account ([ADV-009](threat-model.md#adv-009)), and the operator ([ADV-010](threat-model.md#adv-010)).
- **What crosses:** A length-framed command: a tag byte, a request id for mutations, and a JSON body of at most 16 KiB. The kernel supplies the peer's pid, uid and gid.
- **Worst credible outcome:** A local user withdraws every rule, bans any address or unbans themselves.
- **Properties, most important first:** integrity, then confidentiality, then availability.

| Id | Category | What can go wrong | Adversary | Treatment |
|---|---|---|---|---|
| <span id="thr-100"></span>THR-100 | Spoofing | A monitoring account presents an administrator identity in a request to the local socket. | [ADV-003](threat-model.md#adv-003) | Controlled by [CTL-045](control-register.md#ctl-045) |
| <span id="thr-359"></span>THR-359 | Spoofing | A local user could replace or remove the admin socket in a directory left open to others, so operators' clients reach something other than the daemon. | [ADV-002](threat-model.md#adv-002) | Controlled by [CTL-118](control-register.md#ctl-118) |
| <span id="thr-101"></span>THR-101 | Tampering | An operator repeats a source repair after losing the first response and could advance the source twice. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-046](control-register.md#ctl-046) |
| <span id="thr-111"></span>THR-111 | Tampering | An administrator could see an incomplete list of live bans if rebuilding it from the state file stops partway through the stored rows. | [ADV-009](threat-model.md#adv-009) | Controlled by [CTL-015](control-register.md#ctl-015) |
| <span id="thr-112"></span>THR-112 | Tampering | An operator requesting a reload could see the new configuration generation paired with the readiness state from before the change. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-016](control-register.md#ctl-016) |
| <span id="thr-358"></span>THR-358 | Tampering | An operator who retries a mutation after a lost, partial or uncertain reply could apply it twice or lose track of what was applied. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-117](control-register.md#ctl-117) |
| <span id="thr-361"></span>THR-361 | Tampering | An operator unbanning or disabling one jail could remove a kernel rule that another jail still holds, silently ending that jail's protection or cutting its deadline. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-119](control-register.md#ctl-119) |
| <span id="thr-368"></span>THR-368 | Tampering | An admin peer repeats, reorders or miscounts list chunks, or sends an entry that is not canonical, to change an edition or have half a list enforced. | [ADV-009](threat-model.md#adv-009) | Controlled by [CTL-125](control-register.md#ctl-125) |
| <span id="thr-391"></span>THR-391 | Repudiation | An auditor cannot attribute each staging chunk to a separate mutation audit line. | [ADV-010](threat-model.md#adv-010) | Accepted as [RSK-030](risks.md#rsk-030) |
| <span id="thr-390"></span>THR-390 | Repudiation | A retired list edition cannot supply its old member rows for an audit. | [ADV-010](threat-model.md#adv-010) | Accepted as [RSK-029](risks.md#rsk-029) |
| <span id="thr-102"></span>THR-102 | Repudiation | An administrator denies issuing an audited mutation for which the service logged a peer and an outcome. | [ADV-009](threat-model.md#adv-009) | Controlled by [CTL-047](control-register.md#ctl-047) |
| <span id="thr-103"></span>THR-103 | Repudiation | An administrator can dispute an unaudited withdrawal or migration operation because the record lacks the promised peer attribution. | [ADV-009](threat-model.md#adv-009) | Controlled by [CTL-106](control-register.md#ctl-106) |
| <span id="thr-104"></span>THR-104 | Information disclosure | A monitoring account asks the socket for private ban details, matched history or configured source paths. | [ADV-003](threat-model.md#adv-003) | Controlled by [CTL-048](control-register.md#ctl-048) |
| <span id="thr-105"></span>THR-105 | Information disclosure | The monitoring user can read configured paths and addresses directly from the installed configuration. | [ADV-003](threat-model.md#adv-003) | Accepted as [RSK-015](risks.md#rsk-015) |
| <span id="thr-106"></span>THR-106 | Denial of service | A permitted monitor leaves an unfinished frame or an undrained reply in the shared client pool. | [ADV-003](threat-model.md#adv-003) | Controlled by [CTL-049](control-register.md#ctl-049) |
| <span id="thr-107"></span>THR-107 | Denial of service | An administrator's request that waits for the storage worker delays other socket, HTTP, signal and timer handling. | [ADV-009](threat-model.md#adv-009) | Controlled by [CTL-114](control-register.md#ctl-114) |
| <span id="thr-110"></span>THR-110 | Denial of service | A monitoring user repeatedly asks for expensive views, competing with status publication and other callers. | [ADV-003](threat-model.md#adv-003) | Controlled by [CTL-050](control-register.md#ctl-050) |
| <span id="thr-369"></span>THR-369 | Denial of service | An administrator's client opens a list load and stalls, is killed or declares more than it sends, holding the one load slot, staged rows and the writer. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-125](control-register.md#ctl-125) |
| <span id="thr-108"></span>THR-108 | Elevation of privilege | A connected monitoring user requests a protected mutation through the administrative protocol. | [ADV-003](threat-model.md#adv-003) | Controlled by [CTL-045](control-register.md#ctl-045) |

## BND-006 Kernel firewall state shared with other tools

- **On the untrusted side:** Other firewall administrators and tools in the same network namespace ([ADV-005](threat-model.md#adv-005)).
- **What crosses:** What the kernel reports back: netlink replies, dumps and change events for nftables; the output and exit status of `iptables`, `ip6tables` and `ipset`; the presence, order and content of tables, chains, sets, rules and elements.
- **Worst credible outcome:** Protection is absent while status reports it. A ruleset flush by another firewall manager is routine, not exotic.
- **Properties, most important first:** availability, then integrity.

| Id | Category | What can go wrong | Adversary | Treatment |
|---|---|---|---|---|
| <span id="thr-230"></span>THR-230 | Spoofing | Another firewall administrator places an object under a reserved name and the daemon could mistake it for its own installation. | [ADV-005](threat-model.md#adv-005) | Controlled by [CTL-062](control-register.md#ctl-062) |
| <span id="thr-231"></span>THR-231 | Spoofing | An event for an unrelated nftables address family can be applied to the daemon's own picture of its sets. | [ADV-005](threat-model.md#adv-005) | Controlled by [CTL-087](control-register.md#ctl-087) |
| <span id="thr-397"></span>THR-397 | Tampering | A privileged change on ipset or iptables adds a foreign ignore entry and bypasses standing protection until a rebuild. | [ADV-005](threat-model.md#adv-005) | Accepted as [RSK-026](risks.md#rsk-026) |
| <span id="thr-394"></span>THR-394 | Tampering | Saving ipset during a load and restoring the torn copy can leave content inconsistent with the marker. | [ADV-005](threat-model.md#adv-005) | Accepted as [RSK-033](risks.md#rsk-033) |
| <span id="thr-393"></span>THR-393 | Tampering | Restoring one content set while preserving the current marker can leave obsolete or missing standing members indefinitely. | [ADV-005](threat-model.md#adv-005) | Accepted as [RSK-032](risks.md#rsk-032) |
| <span id="thr-232"></span>THR-232 | Tampering | A change overlapping an installation could cause an unconfirmed kernel result to be recorded as an applied ban. | [ADV-005](threat-model.md#adv-005) | Controlled by [CTL-001](control-register.md#ctl-001), [CTL-005](control-register.md#ctl-005) |
| <span id="thr-233"></span>THR-233 | Tampering | A foreign removal of a live host element could remain absent without event reconciliation or a subsequent audit. | [ADV-005](threat-model.md#adv-005) | Controlled by [CTL-002](control-register.md#ctl-002), [CTL-003](control-register.md#ctl-003) |
| <span id="thr-234"></span>THR-234 | Tampering | A structural firewall change can leave status reporting fresh protection until another observation reveals the change. | [ADV-005](threat-model.md#adv-005) | Controlled by [CTL-102](control-register.md#ctl-102) |
| <span id="thr-235"></span>THR-235 | Tampering | Echoes of the daemon's own acknowledged batches could be mistaken for independent changes during other firewall activity. | [ADV-005](threat-model.md#adv-005) | Controlled by [CTL-004](control-register.md#ctl-004) |
| <span id="thr-236"></span>THR-236 | Tampering | A foreign addition inside an owned set could be silently adopted or removed as though the daemon owned it. | [ADV-005](threat-model.md#adv-005) | Controlled by [CTL-063](control-register.md#ctl-063) |
| <span id="thr-237"></span>THR-237 | Tampering | An expired ban could stay in the daemon's picture of the kernel, or expiry work could crowd out new bans, if preparation, removal and settlement lose their turn. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-006](control-register.md#ctl-006), [CTL-010](control-register.md#ctl-010) |
| <span id="thr-238"></span>THR-238 | Tampering | A finite rule requiring daemon-driven deletion can keep blocking after its deadline while the service is stopped. | [ADV-010](threat-model.md#adv-010) | Accepted as [RSK-018](risks.md#rsk-018) |
| <span id="thr-354"></span>THR-354 | Tampering | A restart or reconciliation could re-install a finite ban with a fresh kernel timeout or a new deadline, extending enforcement past the deadline the operator was shown. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-112](control-register.md#ctl-112) |
| <span id="thr-239"></span>THR-239 | Tampering | An operator could infer from the architecture guide that one kernel batch corresponds to one commit in the state file. | [ADV-010](threat-model.md#adv-010) | Outside the promise: [GUAR-011](guarantees.md#guar-011) |
| <span id="thr-357"></span>THR-357 | Tampering | A backend the operator named in the configuration, or with auto the backend recorded for the installation, could be replaced by another one when it is unusable, so bans land in firewall objects the operator did not choose and the recorded ones go unmanaged. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-116](control-register.md#ctl-116) |
| <span id="thr-362"></span>THR-362 | Tampering | A ban acknowledged by the kernel or read back could sit in a table, chain, hook or address family the banned peer's packets never pass, so the address keeps connecting while status reports it banned. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-120](control-register.md#ctl-120) |
| <span id="thr-376"></span>THR-376 | Tampering | Another tool deletes or empties a standing set, removes the jump or reorders the standing chain while status reports the set loaded. | [ADV-005](threat-model.md#adv-005) | Controlled by [CTL-102](control-register.md#ctl-102), [CTL-002](control-register.md#ctl-002), [CTL-003](control-register.md#ctl-003) |
| <span id="thr-377"></span>THR-377 | Tampering | Another tool removes one member of a standing set that otherwise stays intact, and the entry is reported as blocking. | [ADV-005](threat-model.md#adv-005) | Accepted as [RSK-022](risks.md#rsk-022) |
| <span id="thr-378"></span>THR-378 | Tampering | Restoring saved standing firewall state can leave protection out of date. Let fail2zig rebuild its standing sets from its SQLite state. | [ADV-005](threat-model.md#adv-005) | Qualification pending |
| <span id="thr-379"></span>THR-379 | Tampering | Another tool adds an address to an ignore set, which bypasses every standing ban, or to a standing set, which blocks an address nobody banned. | [ADV-005](threat-model.md#adv-005) | Controlled by [CTL-063](control-register.md#ctl-063) |
| None | Repudiation | No threat. The product records what the kernel acknowledged or what a readback showed. It does not promise to identify which external administrator made a change. |  |  |
| None | Information disclosure | No threat. That party already administers this network namespace and can inspect its firewall state. Private API readers are assessed under [BND-002](threat-model.md#bnd-002) and [BND-003](threat-model.md#bnd-003). |  |  |
| <span id="thr-240"></span>THR-240 | Denial of service | A change after event loss can remain unnoticed until a complete audit finishes. | [ADV-005](threat-model.md#adv-005) | Accepted as [RSK-001](risks.md#rsk-001) |
| <span id="thr-241"></span>THR-241 | Denial of service | Repeated ruleset changes can interrupt readbacks and postpone confirmation or redispatch. | [ADV-005](threat-model.md#adv-005) | Controlled by [CTL-003](control-register.md#ctl-003) |
| <span id="thr-242"></span>THR-242 | Denial of service | An operator restoring many active bans into an empty kernel can have a long interval before enforcement is complete. | [ADV-010](threat-model.md#adv-010) | Accepted as [RSK-019](risks.md#rsk-019) |
| <span id="thr-356"></span>THR-356 | Denial of service | A host missing its firewall tools, kernel support or capability could run enforcing jails that ban nothing while the operator believes it is protected. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-116](control-register.md#ctl-116) |
| <span id="thr-382"></span>THR-382 | Denial of service | A large list load, a set reload or tens of thousands of bans ending together makes the daemon change its sets in bulk, holding the one writer or overflowing its own event buffer, so new bans are delayed and audits forced. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-128](control-register.md#ctl-128) |
| <span id="thr-243"></span>THR-243 | Elevation of privilege | The host's owner might treat confirmation of the daemon's own objects as proof that every packet path is protected. | [ADV-005](threat-model.md#adv-005) | Outside the promise: [GUAR-070](guarantees.md#guar-070) |

## BND-012 The release channel and the installer

- **On the untrusted side:** Whoever can alter what the installer downloads or what the build compiles ([ADV-008](threat-model.md#adv-008)), and local users on the installing host ([ADV-002](threat-model.md#adv-002)).
- **What crosses:** The release tag name, the checksum manifest, the executable, the unit, the example configuration, manual pages and notices; and the `FAIL2ZIG_*` and `TMPDIR` environment variables.
- **Worst credible outcome:** Code runs as root on every host that installs or upgrades.
- **Properties, most important first:** integrity, then availability, then confidentiality.

| Id | Category | What can go wrong | Adversary | Treatment |
|---|---|---|---|---|
| <span id="thr-300"></span>THR-300 | Spoofing | An installer can accept an untrusted release when the identity of the package is inferred only from the channel it was downloaded from. | [ADV-008](threat-model.md#adv-008) | Controlled by [CTL-031](control-register.md#ctl-031) |
| <span id="thr-301"></span>THR-301 | Tampering | An unrelated CI result or an altered package could pass as a release that differs from the source the build checks tested. | [ADV-008](threat-model.md#adv-008) | Controlled by [CTL-031](control-register.md#ctl-031) |
| <span id="thr-302"></span>THR-302 | Tampering | An altered release file could reach installation although the authentic manifest lists a different digest. | [ADV-008](threat-model.md#adv-008) | Controlled by [CTL-069](control-register.md#ctl-069) |
| <span id="thr-303"></span>THR-303 | Tampering | An ambiguous tag or manifest entry can undermine the correspondence between the requested artifact and its checked filename. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-092](control-register.md#ctl-092) |
| <span id="thr-307"></span>THR-307 | Tampering | An upgrade could modify a live state file while another process is writing it. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-070](control-register.md#ctl-070) |
| <span id="thr-311"></span>THR-311 | Tampering | A compromised build runner or toolchain, or a malicious change to the reviewed workflow, can publish a package that passes the workflow's own checks. | [ADV-008](threat-model.md#adv-008) | Accepted as [RSK-013](risks.md#rsk-013) |
| <span id="thr-304"></span>THR-304 | Repudiation | A published release could lack evidence linking the package to the source and build that were checked. | [ADV-008](threat-model.md#adv-008) | Controlled by [CTL-031](control-register.md#ctl-031) |
| <span id="thr-314"></span>THR-314 | Repudiation | An operator can authorize a dry run believing it will only print actions while the installer executes a staged tool for an existing configuration. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-109](control-register.md#ctl-109) |
| <span id="thr-305"></span>THR-305 | Information disclosure | An install could leave the private state readable outside the service identity because of unsafe file or account permissions. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-071](control-register.md#ctl-071) |
| <span id="thr-306"></span>THR-306 | Denial of service | An unrelated visible process name can cause an otherwise safe upgrade to refuse. | [ADV-002](threat-model.md#adv-002) | Controlled by [CTL-085](control-register.md#ctl-085) |
| <span id="thr-310"></span>THR-310 | Denial of service | A slow or oversized distribution response can hold the installer or exhaust space before verification. | [ADV-008](threat-model.md#adv-008) | Controlled by [CTL-092](control-register.md#ctl-092) |
| <span id="thr-312"></span>THR-312 | Denial of service | An operator could install an executable for an unsupported architecture and lose startup availability. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-072](control-register.md#ctl-072) |
| <span id="thr-313"></span>THR-313 | Denial of service | An operator using a custom state or socket path could lose service after installation without the required unit permission or a diagnostic. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-018](control-register.md#ctl-018) |
| <span id="thr-308"></span>THR-308 | Elevation of privilege | A party controlling a custom staging parent can invalidate the identity of a previously checked installer input. | [ADV-002](threat-model.md#adv-002) | Controlled by [CTL-086](control-register.md#ctl-086) |
| <span id="thr-309"></span>THR-309 | Elevation of privilege | A less-trusted writer with access to an installation destination can change which object receives a privileged metadata update. | [ADV-009](threat-model.md#adv-009) | Controlled by [CTL-086](control-register.md#ctl-086) |

## BND-004 The configuration and the files it names

- **On the untrusted side:** Whoever can write the configuration, rule, ignore or zone files: the operator ([ADV-010](threat-model.md#adv-010)), and a non-root account where a file or directory was left writable ([ADV-006](threat-model.md#adv-006)).
- **What crosses:** The bytes of `config.toml` at start and at every reload; the rule files, ignore files and time-zone files it names; and their owner, mode and path.
- **Worst credible outcome:** Someone other than the operator decides what is banned, ignored and read.
- **Properties, most important first:** integrity, then availability, then confidentiality.

| Id | Category | What can go wrong | Adversary | Treatment |
|---|---|---|---|---|
| <span id="thr-320"></span>THR-320 | Spoofing | Whoever controls the configuration path can supply the policy in place of the operator. | [ADV-006](threat-model.md#adv-006) | Controlled by [CTL-095](control-register.md#ctl-095) |
| <span id="thr-321"></span>THR-321 | Tampering | A reload whose committed outcome is uncertain, or already committed, can be described as keeping the previous generation. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-114](control-register.md#ctl-114) |
| <span id="thr-324"></span>THR-324 | Tampering | An isolated log-level edit can return a no-op while the previous logging level remains active. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-095](control-register.md#ctl-095) |
| <span id="thr-326"></span>THR-326 | Tampering | The configured daemon log destination can alias a writable state or watched file before path checks run. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-095](control-register.md#ctl-095) |
| <span id="thr-328"></span>THR-328 | Tampering | A malformed or unsafe rule, ignore or named-zone file could replace input that the policy compiler expects to come from a protected file. | [ADV-006](threat-model.md#adv-006) | Controlled by [CTL-074](control-register.md#ctl-074) |
| <span id="thr-329"></span>THR-329 | Tampering | An unchanged or failed host-address refresh can leave a built-in jail with outdated self-exclusions. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-090](control-register.md#ctl-090) |
| <span id="thr-330"></span>THR-330 | Tampering | A newly added watched path can enter a live jail without the collision check used at initial startup. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-095](control-register.md#ctl-095) |
| <span id="thr-331"></span>THR-331 | Tampering | A rejected reload could expose a mixture of old and new settings before the state file commits the generation. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-075](control-register.md#ctl-075), [CTL-016](control-register.md#ctl-016) |
| <span id="thr-334"></span>THR-334 | Tampering | At start, a configuration whose state, socket or watched paths collide could confuse which file holds protected data. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-076](control-register.md#ctl-076) |
| <span id="thr-385"></span>THR-385 | Tampering | A separately owned standing claim still blocks a peer that only some jails exclude. | [ADV-010](threat-model.md#adv-010) | Accepted as [RSK-027](risks.md#rsk-027) |
| <span id="thr-386"></span>THR-386 | Tampering | An operator removes or disables a jail expecting its bans to end, and the standing bans its detections placed keep blocking. | [ADV-010](threat-model.md#adv-010) | Accepted as [RSK-028](risks.md#rsk-028) |
| <span id="thr-322"></span>THR-322 | Repudiation | After a reload times out, its final outcome can lack attribution to the request and generation that produced it. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-114](control-register.md#ctl-114) |
| None | Information disclosure | No threat. Configuration read permissions and the monitor's separate filesystem access are assessed in [THR-105](#thr-105). Parsing a file does not itself disclose it to an operator peer. |  |  |
| <span id="thr-325"></span>THR-325 | Denial of service | A configuration path that names something other than a regular file can block start-up or reload before any bounded parsing begins. | [ADV-006](threat-model.md#adv-006) | Controlled by [CTL-095](control-register.md#ctl-095) |
| <span id="thr-332"></span>THR-332 | Denial of service | An oversized configuration or an out-of-range value could be accepted and prevent predictable operation. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-073](control-register.md#ctl-073) |
| <span id="thr-333"></span>THR-333 | Denial of service | A second reload can be refused while storage is still recovering from the previous change. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-107](control-register.md#ctl-107) |
| <span id="thr-381"></span>THR-381 | Denial of service | Standing sets filled to a ceiling the operator raised, or left at a default too large for the host, take kernel memory until the host or its cgroup is starved. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-121](control-register.md#ctl-121) |
| <span id="thr-327"></span>THR-327 | Elevation of privilege | Write access delegated to a configuration path gives the writer control over policy applied with the daemon's privileges. | [ADV-006](threat-model.md#adv-006) | Controlled by [CTL-095](control-register.md#ctl-095) |

## BND-005 The state file read back from disk

- **On the untrusted side:** Earlier supported releases, restored copies, offline tools, the service account ([ADV-009](threat-model.md#adv-009)) and the operator ([ADV-010](threat-model.md#adv-010)). A local user who fills the volume can affect availability without access to the file ([ADV-002](threat-model.md#adv-002)).
- **What crosses:** Every page and row SQLite reads: schema version, stored bans and their deadlines, source positions, counters and timestamps; and the file's owner, mode, identity and size.
- **Worst credible outcome:** A wrong row accepted as valid bans or releases the wrong addresses. More likely the daemon refuses to start, which leaves the kernel's rules in place and stops new bans.
- **Properties, most important first:** integrity, then availability, then confidentiality.

| Id | Category | What can go wrong | Adversary | Treatment |
|---|---|---|---|---|
| <span id="thr-200"></span>THR-200 | Spoofing | A restored state file could be used despite unsafe ownership, a file swapped during the open, or a conflict with the saved installation. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-059](control-register.md#ctl-059) |
| <span id="thr-201"></span>THR-201 | Spoofing | A legacy custom policy could be assigned a new executable identity without proving that its stored records match. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-012](control-register.md#ctl-012) |
| <span id="thr-202"></span>THR-202 | Tampering | A restart between reading a record and acknowledging it could lose an acknowledged decision or apply the staged change twice. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-060](control-register.md#ctl-060) |
| <span id="thr-203"></span>THR-203 | Tampering | A malformed stored ban could be treated as a valid address or network when the daemon rebuilds enforcement from the state file. | [ADV-009](threat-model.md#adv-009) | Controlled by [CTL-061](control-register.md#ctl-061) |
| <span id="thr-204"></span>THR-204 | Tampering | A restored source position with an unexpected SQLite storage type can pass the application's checks after conversion. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-096](control-register.md#ctl-096) |
| <span id="thr-205"></span>THR-205 | Tampering | An operator repeats a committed repair after a lost response and could change the restored position twice. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-046](control-register.md#ctl-046) |
| <span id="thr-206"></span>THR-206 | Tampering | Old evidence that a rule is absent could settle a pending ban outcome, or leave a damaged state unable to recover. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-027](control-register.md#ctl-027) |
| <span id="thr-207"></span>THR-207 | Tampering | A retired ban owner could be mistaken for a current one across a restart and re-admission. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-028](control-register.md#ctl-028), [CTL-014](control-register.md#ctl-014) |
| <span id="thr-208"></span>THR-208 | Tampering | Cleaning retained records could discard a source or history anchor that is still needed for recovery. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-021](control-register.md#ctl-021) |
| <span id="thr-209"></span>THR-209 | Tampering | An upgrade could cross a schema fence without leaving the operator a verified recovery copy. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-026](control-register.md#ctl-026) |
| <span id="thr-210"></span>THR-210 | Tampering | An operator following the architecture reference could select the wrong schema or mistake a later startup refusal for rollback of an earlier upgrade. | [ADV-010](threat-model.md#adv-010) | Outside the promise: [GUAR-015](guarantees.md#guar-015) |
| <span id="thr-370"></span>THR-370 | Tampering | A kill or a late kernel answer in the middle of a move from active to standing leaves the address unblocked or recorded twice. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-124](control-register.md#ctl-124) |
| <span id="thr-371"></span>THR-371 | Tampering | A promoted address's active ban ends before its standing entry is published, and the address is reachable until publication succeeds. | [ADV-010](threat-model.md#adv-010) | Accepted as [RSK-021](risks.md#rsk-021) |
| <span id="thr-372"></span>THR-372 | Tampering | An interrupted upgrade can lose or duplicate a ban, advance the cut instant, lose a receipt so a mutation runs twice, or leave an obsolete history consumer that prevents startup. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-129](control-register.md#ctl-129) |
| <span id="thr-373"></span>THR-373 | Tampering | An altered ban record changes the length or permanence of an address's next ban. | [ADV-009](threat-model.md#adv-009) | Controlled by [CTL-061](control-register.md#ctl-061) |
| <span id="thr-211"></span>THR-211 | Repudiation | A writer acting as the state file's owner can alter history in a way that stays internally consistent; the daemon holds no independent record of it. | [ADV-009](threat-model.md#adv-009) | Accepted as [RSK-010](risks.md#rsk-010) |
| <span id="thr-212"></span>THR-212 | Information disclosure | An operator could expose state or its backup through inappropriate file ownership or permissions. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-059](control-register.md#ctl-059) |
| <span id="thr-392"></span>THR-392 | Denial of service | More than 16,384 temporary bans delay the upgrade until the operator reduces the count on 0.4.14. | [ADV-010](threat-model.md#adv-010) | Accepted as [RSK-031](risks.md#rsk-031) |
| <span id="thr-389"></span>THR-389 | Denial of service | A schema-29 state holds more temporary bans than the active pool can retain. Partial admission would end existing protection. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-133](control-register.md#ctl-133) |
| <span id="thr-213"></span>THR-213 | Denial of service | Repeated tally and statement work on retained state could delay progress within the storage work budget. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-007](control-register.md#ctl-007), [CTL-008](control-register.md#ctl-008) |
| <span id="thr-355"></span>THR-355 | Denial of service | A stale persisted count could admit too many active bans or refuse them too early. The daemon calculates startup counts from the stored rows. | [ADV-010](threat-model.md#adv-010) | Outside the promise: [GUAR-021](guarantees.md#guar-021) |
| <span id="thr-214"></span>THR-214 | Denial of service | A costly remaining database count can exceed the work suggested by its VM instruction charge. | [ADV-010](threat-model.md#adv-010) | Accepted as [RSK-002](risks.md#rsk-002) |
| <span id="thr-215"></span>THR-215 | Denial of service | Spent or retired rows could keep growing and displace active work if maintenance cannot release them. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-009](control-register.md#ctl-009), [CTL-029](control-register.md#ctl-029) |
| <span id="thr-216"></span>THR-216 | Denial of service | Growth in the state file could leave too little working space for settling outcomes, expiry or cleanup. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-024](control-register.md#ctl-024), [CTL-025](control-register.md#ctl-025) |
| <span id="thr-217"></span>THR-217 | Denial of service | Another user of the filesystem consumes space outside the database's own page budget. | [ADV-002](threat-model.md#adv-002) | Accepted as [RSK-004](risks.md#rsk-004) |
| <span id="thr-218"></span>THR-218 | Denial of service | An interrupted upgrade can leave a published backup beside an old schema, which needs the operator before a retry. | [ADV-010](threat-model.md#adv-010) | Accepted as [RSK-005](risks.md#rsk-005) |
| <span id="thr-219"></span>THR-219 | Denial of service | Insufficient free space for the required schema backup prevents an upgrade. | [ADV-010](threat-model.md#adv-010) | Accepted as [RSK-006](risks.md#rsk-006) |
| <span id="thr-220"></span>THR-220 | Denial of service | A second process tries to write a state file that is already in use. | [ADV-009](threat-model.md#adv-009) | Controlled by [CTL-059](control-register.md#ctl-059) |
| <span id="thr-221"></span>THR-221 | Denial of service | Retained diagnostic rows could keep growing and bring intake to its capacity limit despite cleanup of log records. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-110](control-register.md#ctl-110) |
| <span id="thr-374"></span>THR-374 | Denial of service | Closed ban records or staged list rows take the pages needed to admit, confirm or release a ban. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-024](control-register.md#ctl-024), [CTL-025](control-register.md#ctl-025), [CTL-110](control-register.md#ctl-110) |
| <span id="thr-375"></span>THR-375 | Denial of service | The upgrade check's read of the live state file delays the running daemon's checkpoint, or its preview shows counts the upgrade will not match. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-130](control-register.md#ctl-130) |
| <span id="thr-222"></span>THR-222 | Elevation of privilege | A process already running as the service account can use that account's existing privileges on the host. | [ADV-009](threat-model.md#adv-009) | Outside the promise: [GUAR-038](guarantees.md#guar-038) |

## BND-007 The journal

- **On the untrusted side:** Any local process that can write to the journal ([ADV-002](threat-model.md#adv-002)).
- **What crosses:** What `journalctl` returns: the message, the trusted origin fields, the cursor, repeated and non-UTF-8 fields; and the tool's exit status, error output and run time.
- **Worst credible outcome:** A local user gets any address banned by forging a service's message.
- **Properties, most important first:** integrity, then availability.

| Id | Category | What can go wrong | Adversary | Treatment |
|---|---|---|---|---|
| <span id="thr-020"></span>THR-020 | Spoofing | A local journal writer can claim a service tag and supply a plausible failure message under its own identity. | [ADV-002](threat-model.md#adv-002) | Controlled by [CTL-038](control-register.md#ctl-038) |
| <span id="thr-021"></span>THR-021 | Tampering | A local writer could distort a detection by supplying ambiguous or incomplete journal origin metadata. | [ADV-002](threat-model.md#adv-002) | Controlled by [CTL-038](control-register.md#ctl-038) |
| None | Repudiation | No threat. The selection tag is not an authenticated sender claim. The producer identity decision is covered under spoofing. The daemon does not promise an independent audit of local journal authors. |  |  |
| None | Information disclosure | No threat. A writer submits messages to journald. This ingestion interface returns no journal records, saved evidence or decisions to the writer. |  |  |
| <span id="thr-022"></span>THR-022 | Denial of service | A selected journal record can stop later records in the jail before the daemon decides whether its sender is trusted. | [ADV-002](threat-model.md#adv-002) | Controlled by [CTL-115](control-register.md#ctl-115) |
| <span id="thr-023"></span>THR-023 | Denial of service | A flood of matching journal entries can keep the journal reader busy and delay the worker's other work. | [ADV-002](threat-model.md#adv-002) | Controlled by [CTL-036](control-register.md#ctl-036), [CTL-039](control-register.md#ctl-039) |
| <span id="thr-024"></span>THR-024 | Elevation of privilege | A local journal writer could gain daemon execution privileges if its message became executable text. | [ADV-002](threat-model.md#adv-002) | Controlled by [CTL-037](control-register.md#ctl-037) |

## BND-008 Watched log paths

- **On the untrusted side:** Whoever can write or replace a watched log path: the logging service's account, log rotation, and a non-root account with write access ([ADV-006](threat-model.md#adv-006)).
- **What crosses:** What the path names and its metadata: device, inode, size, type, link target, the first bytes, the directory entries a glob matches, and the timing of rotation, truncation and removal.
- **Worst credible outcome:** Evidence is skipped, a jail is paused until the operator acts, or the daemon reads a file its capability reaches and the writer's account does not.
- **Properties, most important first:** integrity, then availability, then confidentiality.

| Id | Category | What can go wrong | Adversary | Treatment |
|---|---|---|---|---|
| <span id="thr-030"></span>THR-030 | Spoofing | A writer with access to a watched log can impersonate the service that logs there, supplying records that name another address. | [ADV-006](threat-model.md#adv-006) | Controlled by [CTL-084](control-register.md#ctl-084) |
| <span id="thr-031"></span>THR-031 | Tampering | A writer can truncate or replace the file so that unread bytes disappear while the stored position still describes the old file. | [ADV-006](threat-model.md#adv-006) | Controlled by [CTL-040](control-register.md#ctl-040) |
| <span id="thr-032"></span>THR-032 | Tampering | An operator who moves a stored source position backwards can present an already cleaned-up record again and inflate its failure count. | [ADV-010](threat-model.md#adv-010) | Accepted as [RSK-003](risks.md#rsk-003) |
| <span id="thr-038"></span>THR-038 | Tampering | A rewritten prefix can make an active restart-policy source start over without recording the continuity loss. | [ADV-006](threat-model.md#adv-006) | Controlled by [CTL-101](control-register.md#ctl-101) |
| <span id="thr-037"></span>THR-037 | Repudiation | A log writer can change unseen records without leaving a daemon record of the original text or who changed it. | [ADV-006](threat-model.md#adv-006) | Accepted as [RSK-008](risks.md#rsk-008) |
| <span id="thr-033"></span>THR-033 | Information disclosure | A path writer could learn privileged matched text if retained detail were returned to an ordinary local reader. | [ADV-006](threat-model.md#adv-006) | Controlled by [CTL-041](control-register.md#ctl-041) |
| <span id="thr-035"></span>THR-035 | Denial of service | A directory writer can make file discovery consume work across many matching entries. | [ADV-006](threat-model.md#adv-006) | Controlled by [CTL-042](control-register.md#ctl-042) |
| <span id="thr-036"></span>THR-036 | Denial of service | A recreated file can leave an operator's restart-policy jail paused when the filesystem reuses its inode. | [ADV-006](threat-model.md#adv-006) | Controlled by [CTL-101](control-register.md#ctl-101) |
| <span id="thr-034"></span>THR-034 | Elevation of privilege | A writer controlling the watched path can cause the daemon to read a different regular file using its service permissions. | [ADV-006](threat-model.md#adv-006) | Controlled by [CTL-084](control-register.md#ctl-084) |

## BND-003 The HTTP monitoring listener

- **On the untrusted side:** Any caller that can reach the port ([ADV-004](threat-model.md#adv-004)): every local user on the default loopback address, and remote parties when the operator binds it wider.
- **What crosses:** One HTTP/1.1 request of at most 8 KiB (method, target and headers) and the connection's timing.
- **Worst credible outcome:** Host and protection detail is shown to every local user, or to the network when bound wider, and connection slots or event-loop time are taken from the daemon.
- **Properties, most important first:** confidentiality, then availability, then integrity.

| Id | Category | What can go wrong | Adversary | Treatment |
|---|---|---|---|---|
| None | Spoofing | No threat. The HTTP interface assigns the same read-only authority to every connection. It accepts no asserted operator identity. |  |  |
| <span id="thr-121"></span>THR-121 | Tampering | An operator could act on a status report that hides a failed source or presents allocated pages as used space. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-020](control-register.md#ctl-020) |
| None | Repudiation | No threat. Requests perform no mutation and the service makes no promise to attribute monitoring reads to individual people. |  |  |
| <span id="thr-120"></span>THR-120 | Information disclosure | A remote reader obtains monitoring metadata after the operator makes the unauthenticated listener reachable beyond loopback. | [ADV-004](threat-model.md#adv-004) | Outside the promise: [GUAR-036](guarantees.md#guar-036) |
| <span id="thr-122"></span>THR-122 | Information disclosure | A monitoring caller asks HTTP for ban details or private source paths that belong to the administrative view. | [ADV-004](threat-model.md#adv-004) | Controlled by [CTL-051](control-register.md#ctl-051) |
| <span id="thr-123"></span>THR-123 | Denial of service | A caller occupies connection slots or sends more request data than a bounded monitoring service should retain. | [ADV-004](threat-model.md#adv-004) | Controlled by [CTL-052](control-register.md#ctl-052) |
| <span id="thr-124"></span>THR-124 | Denial of service | A burst of connection attempts consumes event-loop time after the connection cap is reached, while silent connections can outlive the stated read deadline. | [ADV-004](threat-model.md#adv-004) | Controlled by [CTL-097](control-register.md#ctl-097) |
| <span id="thr-126"></span>THR-126 | Denial of service | An operator relying on the advertised HTTP events interface could miss a change because that interface does not exist. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-097](control-register.md#ctl-097) |
| <span id="thr-125"></span>THR-125 | Elevation of privilege | A monitoring caller tries to invoke an administrative operation through the privileged daemon's HTTP listener. | [ADV-004](threat-model.md#adv-004) | Controlled by [CTL-051](control-register.md#ctl-051) |

## BND-011 A fail2ban installation read by the migration tools

- **On the untrusted side:** The fail2ban configuration tree and database, the plan file and the staging directory, and any account able to alter them ([ADV-006](threat-model.md#adv-006)); the operator running the steps ([ADV-010](threat-model.md#adv-010)).
- **What crosses:** INI files under `/etc/fail2ban`, filter and action files, the rows of fail2ban's SQLite database, and a plan file and staging directory between steps.
- **Worst credible outcome:** Imported bans or policy differ from what fail2ban held, or the fail2ban database is damaged on rollback.
- **Properties, most important first:** integrity, then availability, then confidentiality.

| Id | Category | What can go wrong | Adversary | Treatment |
|---|---|---|---|---|
| <span id="thr-340"></span>THR-340 | Spoofing | A reviewer can be shown a self-consistent plan whose first-load provenance is not established. | [ADV-006](threat-model.md#adv-006) | Controlled by [CTL-081](control-register.md#ctl-081) |
| <span id="thr-350"></span>THR-350 | Spoofing | An operator can release fail2zig's protection after mistaking the presence of fail2ban's files and process for fail2ban enforcing. | [ADV-010](threat-model.md#adv-010) | Accepted as [RSK-014](risks.md#rsk-014) |
| <span id="thr-341"></span>THR-341 | Tampering | A filter or action dependency can change after planning while its earlier compatibility classification remains in use. | [ADV-006](threat-model.md#adv-006) | Controlled by [CTL-103](control-register.md#ctl-103) |
| <span id="thr-342"></span>THR-342 | Tampering | An imported ban can cover an address or network that the destination jail's ignore policy is expected to protect. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-099](control-register.md#ctl-099) |
| <span id="thr-343"></span>THR-343 | Tampering | Cutover can compute a source position or replay window without installing it for the destination reader. | [ADV-010](threat-model.md#adv-010) | Accepted as [RSK-016](risks.md#rsk-016) |
| <span id="thr-348"></span>THR-348 | Tampering | A staged or superseded imported ban could be treated as live too early, or released outside the rollback run. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-079](control-register.md#ctl-079), [CTL-080](control-register.md#ctl-080) |
| <span id="thr-349"></span>THR-349 | Tampering | The snapshot reopened for staging can differ from the source object validated earlier if its location is writable. | [ADV-006](threat-model.md#adv-006) | Controlled by [CTL-081](control-register.md#ctl-081) |
| <span id="thr-353"></span>THR-353 | Tampering | A resumed operation could use different plan bytes or ordinary jail inputs that have drifted from the checked plan. | [ADV-006](threat-model.md#adv-006) | Controlled by [CTL-078](control-register.md#ctl-078) |
| <span id="thr-344"></span>THR-344 | Repudiation | A resumed migration could lack a stored record of its run and completed steps. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-078](control-register.md#ctl-078) |
| <span id="thr-345"></span>THR-345 | Information disclosure | An operator can expose the migration snapshot or emitted plan if preparation accepts an unsafe staging directory or creates public files. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-077](control-register.md#ctl-077) |
| <span id="thr-346"></span>THR-346 | Denial of service | Oversized ordinary configuration files, source databases or unsupported schemas can consume excessive migration resources. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-077](control-register.md#ctl-077) |
| <span id="thr-351"></span>THR-351 | Denial of service | A rollback can lose its record that the database swap completed and be unable to resume after an interruption. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-111](control-register.md#ctl-111) |
| <span id="thr-352"></span>THR-352 | Denial of service | Reading or hashing a nonregular source during migration can outlast the planned handoff window. | [ADV-006](threat-model.md#adv-006) | Controlled by [CTL-103](control-register.md#ctl-103) |
| <span id="thr-347"></span>THR-347 | Elevation of privilege | A fail2ban action definition could gain the power to run a program if migration translated its command into live daemon policy. | [ADV-006](threat-model.md#adv-006) | Controlled by [CTL-079](control-register.md#ctl-079) |

## BND-009 DNS answers

- **On the untrusted side:** The configured DNS server and the network path to it ([ADV-007](threat-model.md#adv-007)). Where a custom rule has a host-name subject, the remote client who writes the log line chooses the name looked up ([ADV-001](threat-model.md#adv-001)).
- **What crosses:** Outbound host-name questions and inbound UDP or TCP answers: aliases, addresses, TTLs and response status.
- **Worst credible outcome:** A ban lands on the wrong address, an exclusion covers the wrong address, or a jail waits on a resolver.
- **Properties, most important first:** integrity, then availability, then confidentiality.

| Id | Category | What can go wrong | Adversary | Treatment |
|---|---|---|---|---|
| <span id="thr-040"></span>THR-040 | Spoofing | A reply from outside the configured DNS endpoint could impersonate the resolver and alter a decision. | [ADV-007](threat-model.md#adv-007) | Controlled by [CTL-043](control-register.md#ctl-043) |
| <span id="thr-041"></span>THR-041 | Tampering | The configured resolver or network path can supply incorrect addresses for a hostname exclusion. | [ADV-007](threat-model.md#adv-007) | Outside the promise: [GUAR-042](guarantees.md#guar-042) |
| <span id="thr-042"></span>THR-042 | Tampering | A resolver's answer for a custom rule's host-name subject can select an unrelated address as the ban target. | [ADV-007](threat-model.md#adv-007) | Accepted as [RSK-017](risks.md#rsk-017) |
| None | Repudiation | No threat. The daemon consumes answers for a policy decision. It offers no independent record proving which authority originated an unsigned answer. |  |  |
| <span id="thr-044"></span>THR-044 | Information disclosure | A resolver can learn hostnames used by the configured rule or exclusion from the DNS questions it receives. | [ADV-007](threat-model.md#adv-007) | Accepted as [RSK-017](risks.md#rsk-017) |
| <span id="thr-043"></span>THR-043 | Denial of service | A silent resolver can hold a dependent record across retries and delay unrelated log paths in the same file jail. | [ADV-007](threat-model.md#adv-007) | Controlled by [CTL-105](control-register.md#ctl-105) |
| <span id="thr-045"></span>THR-045 | Denial of service | A resolver can send a complex reply that consumes parser work and delays the worker. | [ADV-007](threat-model.md#adv-007) | Controlled by [CTL-044](control-register.md#ctl-044) |
| <span id="thr-360"></span>THR-360 | Denial of service | A remote client who writes a log line can name a host that never resolves, or resolves to an unusable answer, and stop detection in a jail with a host-name subject. | [ADV-001](threat-model.md#adv-001) | Controlled by [CTL-105](control-register.md#ctl-105), [CTL-044](control-register.md#ctl-044) |
| None | Elevation of privilege | No threat. DNS data becomes typed addresses or an unresolved lookup. It cannot select a privileged command, change jail configuration or open a local file. Wrong address decisions are covered under tampering. |  |  |

## BND-013 The service manager and host environment

- **On the untrusted side:** systemd and root; in practice the operator's own deviation ([ADV-010](threat-model.md#adv-010)), and the daemon account for signals to its own process ([ADV-009](threat-model.md#adv-009)).
- **What crosses:** The effective uid and capabilities, `NOTIFY_SOCKET` and `PATH`, signals with their sender uid, the wall and monotonic clocks, `/etc/machine-id`, the network namespace and the file-descriptor limit.
- **Worst credible outcome:** The daemon runs without its confinement, two daemons enforce at once, or bans are timed by a wrong clock.
- **Properties, most important first:** integrity, then availability, then confidentiality.

| Id | Category | What can go wrong | Adversary | Treatment |
|---|---|---|---|---|
| <span id="thr-260"></span>THR-260 | Spoofing | A misdirected service-manager notification can be accepted by a different receiver while the intended manager misses the readiness transition. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-083](control-register.md#ctl-083) |
| <span id="thr-261"></span>THR-261 | Tampering | A backward wall-clock step could give a ban or a stored record a time earlier than the latest time already recorded. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-064](control-register.md#ctl-064) |
| <span id="thr-262"></span>THR-262 | Tampering | A forward wall-clock step can move finite bans past their deadlines with no separate sign that the clock jumped. | [ADV-010](threat-model.md#adv-010) | Accepted as [RSK-011](risks.md#rsk-011) |
| <span id="thr-263"></span>THR-263 | Tampering | A second daemon or wrong namespace selector could send enforcement operations into an unintended namespace. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-065](control-register.md#ctl-065) |
| <span id="thr-264"></span>THR-264 | Tampering | An operator starts the service while enforcement is still recovering and could receive an early readiness notification. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-066](control-register.md#ctl-066) |
| <span id="thr-265"></span>THR-265 | Repudiation | A sender could dispute initiating a configuration reload through a host signal. | [ADV-009](threat-model.md#adv-009) | Controlled by [CTL-067](control-register.md#ctl-067) |
| <span id="thr-266"></span>THR-266 | Information disclosure | An unintended local notification receiver can learn startup phase or paused-source details when the manager endpoint is misconfigured. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-083](control-register.md#ctl-083) |
| <span id="thr-267"></span>THR-267 | Denial of service | A low host descriptor limit could leave an admitted process unable to open the resources it needs. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-017](control-register.md#ctl-017) |
| <span id="thr-268"></span>THR-268 | Denial of service | A failed first readiness send can leave a healthy daemon waiting for service-manager startup to time out. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-091](control-register.md#ctl-091) |
| <span id="thr-269"></span>THR-269 | Denial of service | A pathname metadata check can trigger a terminal automount and make startup or discovery wait for the mount provider. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-088](control-register.md#ctl-088) |
| <span id="thr-270"></span>THR-270 | Denial of service | The shipped memory ceiling can refuse a configuration with many jails even after the file-descriptor check passes. | [ADV-010](threat-model.md#adv-010) | Accepted as [RSK-020](risks.md#rsk-020) |
| <span id="thr-273"></span>THR-273 | Denial of service | Repeated firewall helper startup failures after the access check can leave resources charged to the daemon. | [ADV-010](threat-model.md#adv-010) | Accepted as [RSK-012](risks.md#rsk-012) |
| <span id="thr-271"></span>THR-271 | Elevation of privilege | A manually started daemon inherits the caller's privilege and lacks the installed unit's restrictions. | [ADV-010](threat-model.md#adv-010) | Outside the promise: [GUAR-046](guarantees.md#guar-046) |
| <span id="thr-272"></span>THR-272 | Elevation of privilege | Code running under the daemon identity could obtain privileges beyond the shipped service's capability and sandbox settings. | [ADV-009](threat-model.md#adv-009) | Controlled by [CTL-068](control-register.md#ctl-068) |

## BND-010 The client and the operator's terminal

- **On the untrusted side:** The daemon's replies, which carry text from log lines an attacker wrote ([ADV-001](threat-model.md#adv-001)); whoever sets the client's environment or can place a socket at the path it connects to ([ADV-002](threat-model.md#adv-002)).
- **What crosses:** Reply frames of at most 1 MiB with JSON payloads (jail names, matched lines, reasons, addresses); the `SSH_CONNECTION` variable and the socket path.
- **Worst credible outcome:** The terminal shows the operator something false, or the lockout guard misses the operator's address.
- **Properties, most important first:** integrity, then availability, then confidentiality.

| Id | Category | What can go wrong | Adversary | Treatment |
|---|---|---|---|---|
| <span id="thr-140"></span>THR-140 | Spoofing | A substitute listener at a caller-selected socket path can present a fabricated administrative result. | [ADV-002](threat-model.md#adv-002) | Controlled by [CTL-082](control-register.md#ctl-082) |
| <span id="thr-141"></span>THR-141 | Tampering | A configured string or daemon error can alter the operator's terminal display or invalidate a machine-readable error. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-089](control-register.md#ctl-089) |
| <span id="thr-142"></span>THR-142 | Tampering | A remote client who gets text into a log could change the apparent meaning of a displayed matched line by supplying control characters. | [ADV-001](threat-model.md#adv-001) | Controlled by [CTL-053](control-register.md#ctl-053) |
| <span id="thr-147"></span>THR-147 | Tampering | An operator can unintentionally ban a local interface address omitted from an incomplete host-address list. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-104](control-register.md#ctl-104) |
| <span id="thr-148"></span>THR-148 | Tampering | An operator asks the client to ban a network containing a recognized loopback, host or SSH address. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-054](control-register.md#ctl-054) |
| None | Repudiation | No threat. The client provides a view of the response. The daemon owns mutation attribution under [BND-002](threat-model.md#bnd-002). |  |  |
| <span id="thr-144"></span>THR-144 | Information disclosure | A substitute listener can receive private administrative arguments before the client verifies who received them. | [ADV-002](threat-model.md#adv-002) | Controlled by [CTL-082](control-register.md#ctl-082) |
| <span id="thr-145"></span>THR-145 | Denial of service | A slow peer can keep one CLI invocation pending beyond the advertised command timeout. | [ADV-002](threat-model.md#adv-002) | Controlled by [CTL-108](control-register.md#ctl-108) |
| <span id="thr-149"></span>THR-149 | Denial of service | A substitute peer supplies an oversized response length to consume client memory. | [ADV-002](threat-model.md#adv-002) | Controlled by [CTL-055](control-register.md#ctl-055) |
| <span id="thr-146"></span>THR-146 | Elevation of privilege | An authorized operator bypasses the client lockout guard by forcing the operation or using the privileged protocol directly. | [ADV-010](threat-model.md#adv-010) | Outside the promise: [GUAR-037](guarantees.md#guar-037) |

## BND-014 The support bundle

- **On the untrusted side:** The reader the operator sends the bundle to; a local user who could influence which host tool the collector runs ([ADV-002](threat-model.md#adv-002)); remote clients whose text is in the logs ([ADV-001](threat-model.md#adv-001)).
- **What crosses:** Status and configuration, filesystem statistics, aggregate firewall information, host-command output and selected daemon log text, written to a JSON file or standard output.
- **Worst credible outcome:** Banned and ignored addresses, host paths or log text reach a recipient who should not have them.
- **Properties, most important first:** confidentiality, then integrity, then availability.

| Id | Category | What can go wrong | Adversary | Treatment |
|---|---|---|---|---|
| <span id="thr-160"></span>THR-160 | Spoofing | A local user with influence over the collector's executable search path can substitute the helper that supplies the reported nft version. | [ADV-002](threat-model.md#adv-002) | Controlled by [CTL-094](control-register.md#ctl-094) |
| <span id="thr-161"></span>THR-161 | Tampering | An operator using file-backed JSON logging can send a successful log section that omits genuine warnings and errors. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-094](control-register.md#ctl-094) |
| <span id="thr-168"></span>THR-168 | Tampering | An operator can find a partial output file after a write failure that the manual describes as leaving nothing written. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-094](control-register.md#ctl-094) |
| None | Repudiation | No threat. A bundle is a caller-created diagnostic snapshot. The product makes no promise to authenticate its author or prove custody after export. |  |  |
| <span id="thr-162"></span>THR-162 | Information disclosure | A support recipient could match recognized private addresses across bundles or read complete recognized private paths. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-056](control-register.md#ctl-056) |
| <span id="thr-163"></span>THR-163 | Information disclosure | An operator can share fragments of private paths or embedded addresses while relying on the default redaction promise. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-094](control-register.md#ctl-094) |
| <span id="thr-164"></span>THR-164 | Information disclosure | An operator could unintentionally make private diagnostics readable by another local user when writing a named bundle. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-057](control-register.md#ctl-057) |
| <span id="thr-167"></span>THR-167 | Information disclosure | An operator collecting diagnostics could export private firewall address lists from the daemon's paginated replies. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-058](control-register.md#ctl-058) |
| <span id="thr-387"></span>THR-387 | Information disclosure | An export of ban records or of a list's entries is left readable by another local user, or a cut-off export is taken as complete. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-057](control-register.md#ctl-057) |
| <span id="thr-165"></span>THR-165 | Denial of service | A non-returning host tool can keep the collector waiting despite a configured socket timeout. | [ADV-010](threat-model.md#adv-010) | Accepted as [RSK-009](risks.md#rsk-009) |
| <span id="thr-166"></span>THR-166 | Elevation of privilege | A substituted version helper can run with the privileges of the operator who collects the bundle. | [ADV-002](threat-model.md#adv-002) | Controlled by [CTL-094](control-register.md#ctl-094) |

## BND-015 Blocklist files

- **On the untrusted side:** A list publisher, anyone able to change the supplied list ([ADV-013](threat-model.md#adv-013)), and local writers with access to the file or its directory ([ADV-006](threat-model.md#adv-006)).
- **What crosses:** A regular file of addresses and CIDRs, read in the client. The daemon receives bounded chunks of canonical entries from an administrator.
- **Worst credible outcome:** A list blocks the operator or a required peer, or exhausts the available standing capacity.
- **Properties, most important first:** integrity, then availability, then confidentiality.

| Id | Category | What can go wrong | Adversary | Treatment |
|---|---|---|---|---|
| None | Spoofing | No threat. The product neither fetches a list nor authenticates its author: a list is whatever file the operator names, and the operator decides whom to trust. |  |  |
| <span id="thr-396"></span>THR-396 | Tampering | An administrator loads through a client without the local lockout guard, or a scheduled load has no SSH peer. | [ADV-010](threat-model.md#adv-010) | Accepted as [RSK-025](risks.md#rsk-025) |
| <span id="thr-363"></span>THR-363 | Tampering | A list from a third party names the host's own address, the operator's SSH peer or an address the operator ignores everywhere, and loading it would ban that address for good. | [ADV-013](threat-model.md#adv-013) | Controlled by [CTL-054](control-register.md#ctl-054), [CTL-104](control-register.md#ctl-104), [CTL-034](control-register.md#ctl-034), [CTL-090](control-register.md#ctl-090) |
| <span id="thr-364"></span>THR-364 | Tampering | A malformed or hostile entry is read as a wider range than was written, a header or junk line is skipped in silence, or part of a list is loaded. | [ADV-013](threat-model.md#adv-013) | Controlled by [CTL-126](control-register.md#ctl-126) |
| <span id="thr-365"></span>THR-365 | Tampering | An unnoticed, overly wide entry in a list blocks more addresses than the operator intended. | [ADV-013](threat-model.md#adv-013) | Controlled by [CTL-132](control-register.md#ctl-132) |
| <span id="thr-366"></span>THR-366 | Tampering | A local account that can write the list file changes it between the pass that is checked and the pass that is sent, so entries nobody checked are loaded. | [ADV-006](threat-model.md#adv-006) | Controlled by [CTL-126](control-register.md#ctl-126) |
| <span id="thr-380"></span>THR-380 | Tampering | Two loaded lists nest ranges, the kernel refuses the inner one, and a ban is recorded but never enforced. | [ADV-010](threat-model.md#adv-010) | Controlled by [CTL-127](control-register.md#ctl-127) |
| None | Repudiation | No threat. A list author makes no request to the product. A load is attributed to the administrator who ran it by the audit lines of its begin and commit. |  |  |
| None | Information disclosure | No threat. The file holds only addresses and ranges the operator already has, and the loader returns nothing to the list author. |  |  |
| <span id="thr-367"></span>THR-367 | Denial of service | A list file of unbounded size, line length or entry count exhausts the loader, the state file or kernel memory. | [ADV-013](threat-model.md#adv-013) | Controlled by [CTL-126](control-register.md#ctl-126), [CTL-121](control-register.md#ctl-121) |
| None | Elevation of privilege | No threat. Entries are data, an address or a range: nothing in a list is executed, and the loader runs with the caller's own identity. |  |  |
