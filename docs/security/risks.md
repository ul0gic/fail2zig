# Accepted risks, declined controls and open limits

This page lists what the [threat model](threat-model.md) leaves open on purpose. An accepted risk is a [threat](threats.md) that no control fully answers, left open by decision. Each entry says what that means for you, what you can do, and what would reopen the decision.

An active ban has a deadline, at most seven days away. A standing ban has none and stays until it is released.

## Accepted risks

### RSK-001

| Field | Detail |
|---|---|
| In short | A foreign firewall change in the interval after a lost event feed |
| What can happen | On nftables, when the kernel's change-event feed overflows, a change another tool makes before the follow-up readback finishes goes unseen until that readback completes. In that interval status can report a ban the kernel no longer holds. |
| Why it is accepted | The daemon starts a full readback as soon as it detects the loss. Closing the interval would need a readback before every install, which was declined ([DEC-001](#dec-001)). |
| What you can do | Watch protection freshness in `fail2zig status`, and make sure nothing keeps the readback from completing. |
| Reopens when | An operator reports drift that this interval let through. |
| Threats | [THR-240](threats.md#thr-240) |

### RSK-002

| Field | Detail |
|---|---|
| In short | Some database row counts can delay bans on a large, long-lived state file |
| What can happen | Some row counts in the state file cost more work than the daemon's own work limit accounts for. On a large, long-lived state file such a count can slow new bans. The remaining cost has not been measured. |
| Why it is accepted | The counts on the busy paths are already kept inside the writing transaction ([CTL-007](control-register.md#ctl-007)). |
| What you can do | Watch how quickly bans are enforced on large, long-lived states. |
| Reopens when | A measurement on the largest state file shows the remaining cost matters. |
| Threats | [THR-214](threats.md#thr-214) |

### RSK-003

| Field | Detail |
|---|---|
| In short | A replayed log line can be counted twice |
| What can happen | If a source's stored position moves backwards (a restored older state or a manual edit), or the journal delivers an entry again after its record was cleaned up, the failure is counted a second time. A ban can then arrive one attempt early. |
| Why it is accepted | Keeping a record of every line read cost one stored row per line and scans at start, and was removed ([DEC-008](#dec-008)). The committed source position is the one authority for replay. |
| What you can do | Restore state together with matching positions, and look into repeated counts after a restore. |
| Reopens when | A replay or redelivery is observed, a duplicate appears after recovery, or a new kind of source is added. |
| Threats | [THR-032](threats.md#thr-032) |

### RSK-004

| Field | Detail |
|---|---|
| In short | A full filesystem pauses intake or refuses a start |
| What can happen | When the filesystem under the state directory fills, from anyone's files, the write-ahead log or SQLite's temporary files, the running daemon pauses intake with a storage-full cause, and a start on a full filesystem is refused. Installed rules stay in the kernel. |
| Why it is accepted | The state file's own page budget cannot create free space on the volume ([GUAR-043](guarantees.md#guar-043)). A degraded start on a full filesystem was declined ([DEC-020](#dec-020)). |
| What you can do | Keep free space on the state volume. When intake pauses, free space and read the cause in status. |
| Reopens when | A refused start on a full filesystem is reported, or the write-ahead log is seen to grow without bound. |
| Threats | [THR-217](threats.md#thr-217) |

### RSK-005

| Field | Detail |
|---|---|
| In short | A crash at one point of an upgrade needs operator action |
| What can happen | If the daemon dies after an upgrade's backup is finished and before the schema change commits, the next start finds the old schema beside a finished backup and refuses with `SchemaBackupExists` until the operator follows the documented procedure. |
| Why it is accepted | The backup must exist before the step commits, and refusing an ambiguous leftover keeps the recovery copy intact. |
| What you can do | Follow the recovery procedure in the [upgrading guide](../guides/upgrading.md). |
| Reopens when | The window is reported in the field, or a design makes finishing the backup and the commit one step. |
| Threats | [THR-218](threats.md#thr-218) |

### RSK-006

| Field | Detail |
|---|---|
| In short | An upgrade needs free disk space for its backup |
| What can happen | An upgrade that needs a backup cannot run without free disk space of twice the state file plus 32 MiB. The installation stays on its old state until space is freed. |
| Why it is accepted | An upgrade path without an independent recovery copy was declined ([DEC-023](#dec-023)), as was a separate backup directory ([DEC-024](#dec-024)). |
| What you can do | Free the space on the state volume before upgrading. |
| Reopens when | An operator cannot upgrade for lack of disk, or a backup-free or other-directory path is proposed. |
| Threats | [THR-219](threats.md#thr-219) |

### RSK-007

| Field | Detail |
|---|---|
| In short | A host-name exclusion can hold a jail while DNS fails |
| What can happen | A log line held for a host-name exclusion waits for as long as the resolver keeps failing transiently. The hold has no deadline, and the jail's other log paths wait behind it. |
| Why it is accepted | Counting a line whose exclusion could not be checked could ban an address the operator meant to exclude. The wait is shown in status with its cause and age ([CTL-105](control-register.md#ctl-105)). |
| What you can do | Use literal addresses in exclusions, or restore the configured resolver and the path to it. |
| Reopens when | A DNS wait affects another jail, or status cannot identify the held source. |
| Threats | [THR-043](threats.md#thr-043) |

### RSK-008

| Field | Detail |
|---|---|
| In short | The log's own writer is trusted |
| What can happen | The service that owns a watched log, and its group, can write or rewrite lines before the daemon reads them. The daemon keeps no independent record of what the file said or who changed it, so a false line can cause a ban and a removed line is lost. |
| Why it is accepted | No reader can prove who wrote bytes into a file. Redirection through a symbolic link and logs any user can write are refused ([CTL-084](control-register.md#ctl-084)), so only the writer the operator chose remains. |
| What you can do | Restrict the log directory and its writer, or use a journal source with a checked origin where one exists. |
| Reopens when | Shared writable log directories become supported, or authentication of the writer is promised. |
| Threats | [THR-037](threats.md#thr-037), [THR-030](threats.md#thr-030) |

### RSK-009

| Field | Detail |
|---|---|
| In short | `fail2zig support-bundle` can wait without limit for an optional host command that does not return |
| Why it is accepted | The collector is run by a person who can interrupt it, and it does not affect enforcement. |
| What you can do | Interrupt a stalled collection and gather the diagnostics one at a time. |
| Reopens when | Collection runs unattended, an interrupt cannot stop the helper, or a stall affects protection. |
| Threats | [THR-165](threats.md#thr-165) |

### RSK-010

| Field | Detail |
|---|---|
| In short | The service account can rewrite its own state |
| What can happen | The service account owns the state file and can rewrite its history in a way that stays internally consistent. The daemon has no independent record to compare against. |
| Why it is accepted | That account can already administer the daemon. Independent provenance would need a second authority with its own recovery procedure. |
| What you can do | Restrict access to the service account, and keep separately protected backups. |
| Reopens when | Independent audit is required, or state is imported from a less trusted writer. |
| Threats | [THR-211](threats.md#thr-211) |

### RSK-011

| Field | Detail |
|---|---|
| In short | A forward clock step ends bans early |
| What can happen | A forward step of the host clock makes active bans due early, and the daemon gives no separate sign that the clock jumped. |
| Why it is accepted | Deadlines are absolute wall-clock times, so a restart never extends a ban. A second time source would add state and failure cases of its own. |
| What you can do | Keep host time correct, and check bans after a large correction. |
| Reopens when | An observed correction shortens protection, or a deployment needs an independent clock. |
| Threats | [THR-262](threats.md#thr-262) |

### RSK-012

| Field | Detail |
|---|---|
| In short | Repeated firewall tool start failures can leave resources counted against the daemon |
| What can happen | On the iptables and ipset backends, if starting a firewall tool keeps failing after the daemon's access check passed, resources can stay counted against the daemon. |
| Why it is accepted | The access check covers the ordinary case of a missing tool. |
| What you can do | Restore the packaged tool, and check service health after repeated start errors. |
| Reopens when | Failures repeat, resources build up, or a toolchain change alters process cleanup. |
| Threats | [THR-273](threats.md#thr-273) |

### RSK-013

| Field | Detail |
|---|---|
| In short | The build environment is trusted |
| What can happen | A compromised build runner or toolchain, or a malicious change that passed review of the release workflow, can publish a package that passes the workflow's own checks. |
| Why it is accepted | Releases are built and attested on hosted runners by a reviewed workflow. An offline signing key was declined ([DEC-027](#dec-027)). |
| What you can do | Review changes to the release workflow, and verify artifact attestations with `gh attestation verify`. |
| Reopens when | The runner, the workflow, compiler flags, package contents, publishing permissions or merge rules change. |
| Threats | [THR-311](threats.md#thr-311) |

### RSK-014

| Field | Detail |
|---|---|
| In short | Rollback trusts the operator's confirmation |
| What can happen | During a migration rollback the daemon checks that fail2ban's files and process are present, not that fail2ban is enforcing. An operator who confirms too early releases fail2zig's bans before fail2ban holds them. |
| Why it is accepted | The operator owns the fail2ban installation and can inspect its enforcement before confirming. Rollback is an attended step. |
| What you can do | Keep fail2zig's protection until you have confirmed fail2ban's bans yourself. |
| Reopens when | Rollback becomes unattended, or an early release is observed. |
| Threats | [THR-350](threats.md#thr-350) |

### RSK-015

| Field | Detail |
|---|---|
| In short | The `fail2zig` group can read the configuration |
| What can happen | A member of the `fail2zig` group can read the configuration file directly, so the redaction of configured paths and addresses for monitoring peers does not hide them from that member. |
| Why it is accepted | Separating the socket's audience from the configuration group would change the installer, the unit and group membership on every existing installation, to hide configuration from operators who are already trusted. |
| What you can do | Give `fail2zig` group membership only to people trusted with the whole configuration. Use an account outside the group for read-only monitoring tools. |
| Reopens when | A monitoring role that must not read the configuration is requested, or the installer's group layout changes. |
| Threats | [THR-105](threats.md#thr-105) |

### RSK-016

| Field | Detail |
|---|---|
| In short | Migration cutover does not carry source positions over |
| What can happen | Migration cutover does not carry over the source positions it computed. A dated log file is read from its start, so failures inside `findtime` before cutover count again; an undated file starts at its end, so its old lines are not counted; a journal source starts at cutover time. |
| Why it is accepted | The worst effect is one extra ban of an address that was already failing, at a one-time event. Carrying positions over would add a writer to the migration tool and a schema step. |
| What you can do | Cut over during a quiet period, or check `fail2zig list` after the first start and unban an address whose failures predate the cutover. |
| Reopens when | A user reports a ban from lines before the cutover, or migration gains another reason to write source state. |
| Threats | [THR-343](threats.md#thr-343) |

### RSK-017

| Field | Detail |
|---|---|
| In short | The configured resolver is trusted and learns names |
| What can happen | Host-name rule subjects and host-name exclusions send each name to the configured resolver. The resolver learns the names, and its answer decides the ban target or the exclusion. A lying resolver can direct a ban at an unrelated address within that jail. |
| Why it is accepted | Resolving a name means trusting the resolver's answer and telling it the name; the alternative is not supporting host names. Rules that use literal addresses avoid DNS entirely. |
| What you can do | Point `dns_server` at a resolver you trust on a path you control, or use literal addresses where that trust is unsuitable. |
| Reopens when | Host-name support gains another use, or validated DNS or a different resolver transport is considered. |
| Threats | [THR-042](threats.md#thr-042), [THR-044](threats.md#thr-044) |

### RSK-018

| Field | Detail |
|---|---|
| In short | Some expired rules outlive a stopped daemon |
| What can happen | A timed rule that the daemon must remove stays in the kernel after its deadline while the service is stopped, until the next start removes it. An address stays blocked longer than its ban time. |
| Why it is accepted | Withdrawing every rule at stop would drop protection on every restart and upgrade ([GUAR-014](guarantees.md#guar-014)). |
| What you can do | Keep stops short, or run `fail2zig firewall withdraw` before a long stop when expired bans must not outlive their deadline. |
| Reopens when | The stop behaviour changes, or a backend gains kernel-side expiry for every kind of ban. |
| Threats | [THR-238](threats.md#thr-238) |

### RSK-019

| Field | Detail |
|---|---|
| In short | Replaying a full pool of bans takes minutes |
| What can happen | Restoring active bans into an empty kernel takes time. Addresses in later batches are reachable until their batches finish. At the former 65,536-ban cap, the measured times on an 8-vCPU, 16 GiB host were 218.2 s at cold start and 271.1 s after table loss. Those times describe the old capacity. The current cap is 16,384. |
| Why it is accepted | Faster replay would need larger kernel batches or recording confirmations later, which would weaken the record of what the kernel confirmed. |
| What you can do | Keep the pool well below capacity on hosts that reboot often. Status shows the replay as confirmed counts rising. |
| Reopens when | A cold start or table-loss replay at capacity exceeds 300 s, or the batch or confirmation design changes. |
| Threats | [THR-242](threats.md#thr-242) |

### RSK-020

| Field | Detail |
|---|---|
| In short | The memory ceiling refuses large jail counts |
| What can happen | At startup, the memory estimate can exceed the configured ceiling even if the workload would fit. The daemon reports `NativeMemoryAdmission`. |
| Why it is accepted | The estimate leaves room for the configured workload. With the default 512 MiB ceiling, one 0.5.2-dev run admitted 52 single-file log-only jails with metrics off and refused 53. Different sources, settings and enforcement work change how many fit. |
| What you can do | Reduce the configured workload or raise `native_memory_ceiling_mb` if the host has room. |
| Reopens when | Users report the refusal, or the per-jail reservation is measured again across jail counts. |
| Threats | [THR-270](threats.md#thr-270) |

### RSK-021

| Field | Detail |
|---|---|
| In short | An active ban can expire before the standing ban that replaces it is installed |
| Why it is accepted | The standing ban is saved first, so the daemon can finish installing it after an interruption. |
| What you can do | Check pending promotions in lookup and status. |
| Reopens when | A promotion remains pending past the active deadline. |
| Threats | [THR-371](threats.md#thr-371) |

### RSK-022

| Field | Detail |
|---|---|
| In short | A missing standing entry can go unnoticed |
| What can happen | Another tool can remove one standing entry without changing the shared marker or probe. The set can still appear confirmed while that address is missing. |
| Why it is accepted | Reading every entry on every check would scan the full set. |
| What you can do | Keep other firewall tools out of fail2zig's standing sets. |
| Reopens when | A standing entry is unexpectedly absent. |
| Threats | [THR-377](threats.md#thr-377) |

### RSK-023

| Field | Detail |
|---|---|
| In short | The state file can shed old records under pressure, shortening both history and strike memory |
| Why it is accepted | Shedding permits new protection to be recorded. |
| What you can do | Check the retained window in status and export records that must be kept longer. |
| Reopens when | Actual retention repeatedly falls below the configured target. |
| Threats | [THR-384](threats.md#thr-384) |

### RSK-024

| Field | Detail |
|---|---|
| In short | A shared or reassigned address can reach a fourth strike and a standing ban |
| Why it is accepted | The operator can see the cause and release the address. |
| What you can do | Keep required peers in effective exclusions and release incorrect standing bans. |
| Reopens when | An unintended standing ban is reported. |
| Threats | [THR-395](threats.md#thr-395) |

### RSK-025

| Field | Detail |
|---|---|
| In short | A list can block a required peer that is outside the standing exemptions |
| Why it is accepted | The lockout check uses information available to the calling client. |
| What you can do | Protect the list file, preview it, and put required peers in each jail's effective exclusions. |
| Reopens when | A list blocks a required peer. |
| Threats | [THR-396](threats.md#thr-396) |

### RSK-026

| Field | Detail |
|---|---|
| In short | A foreign exemption can bypass standing bans until the next rebuild |
| What can happen | On ipset and iptables, another firewall manager can add a standing exemption that bypasses protection for that address until the next rebuild. |
| Why it is accepted | The other firewall manager already has permission to alter the kernel's rules. |
| What you can do | Leave fail2zig's standing sets to fail2zig. |
| Reopens when | A standing ban is bypassed on either backend or the way sets are confirmed changes. |
| Threats | [THR-397](threats.md#thr-397) |

### RSK-027

| Field | Detail |
|---|---|
| In short | An exclusion in one jail leaves a standing ban from another source in place |
| Why it is accepted | A jail's policy does not control every standing ban. |
| What you can do | Use a shared effective exclusion or release the standing entry. |
| Reopens when | An excluded address is unexpectedly blocked. |
| Threats | [THR-385](threats.md#thr-385) |

### RSK-028

| Field | Detail |
|---|---|
| In short | A standing ban placed by a detection keeps blocking after its jail is removed |
| Why it is accepted | The standing ban keeps its original jail on record and can be released on its own. |
| What you can do | Inspect standing bans after removing a jail. |
| Reopens when | Removing a jail leaves unexpected protection. |
| Threats | [THR-386](threats.md#thr-386) |

### RSK-029

| Field | Detail |
|---|---|
| In short | Replacing a list discards the old list's entries |
| Why it is accepted | The database reserves space for lists that are in use. |
| What you can do | Archive list files if you need exact past membership. |
| Reopens when | An audit requires past membership. |
| Threats | [THR-390](threats.md#thr-390) |

### RSK-030

| Field | Detail |
|---|---|
| In short | A chunk of a list load has no audit record of its own |
| Why it is accepted | A chunk has no effect on enforcement until the load commits, and the load has a final audit record. |
| What you can do | Use the load's audit record for attribution. |
| Reopens when | Policy requires each chunk to be attributed. |
| Threats | [THR-391](threats.md#thr-391) |

### RSK-031

| Field | Detail |
|---|---|
| In short | A 0.4.14 installation holding more than 16,384 active bans must wait to upgrade |
| Why it is accepted | The fixed pool of active bans limits memory, and the existing bans stay in force on the earlier version. |
| What you can do | Unban the number reported by the check on 0.4.14, or wait for those bans to expire and finish removal. |
| Reopens when | An installation cannot reduce its count. |
| Threats | [THR-392](threats.md#thr-392) |

### RSK-032

| Field | Detail |
|---|---|
| In short | Restoring one standing set can leave the kernel's rules out of step with the state file |
| Why it is accepted | A set is confirmed as a whole, without reading every entry. |
| What you can do | Keep fail2zig's standing sets out of firewall restores. |
| Reopens when | A deployment needs to restore individual standing sets. |
| Threats | [THR-393](threats.md#thr-393) |

### RSK-033

| Field | Detail |
|---|---|
| In short | An ipset save taken while a set is being loaded can capture a half-written set |
| Why it is accepted | The supported restoration path is from the database. |
| What you can do | Exclude standing sets from saved firewall state and let fail2zig rebuild them. |
| Reopens when | An operator needs to restore standing state from an ipset save. |
| Threats | [THR-394](threats.md#thr-394) |

### RSK-034

| Field | Detail |
|---|---|
| In short | A banned client can still reach a container directly if its own address is routable |
| Why it is accepted | Blocking all bridge traffic would also block the client from guest machines behind the host. |
| What you can do | Close direct access in the container tool or the host firewall. Podman and Docker routed mode permit this path. Docker 28 and later close it by default. See [Hosts with containers](../guides/container-hosts.md#what-a-ban-reaches). |
| Reopens when | An operator reports direct access, Docker changes its default, or users ask for bridge coverage. |
| Threats | [THR-362](threats.md#thr-362) |

## Declined controls

These controls were considered and not built.

| Id | Control considered | Why it was declined | What covers the threat |
|---|---|---|---|
| <span id="dec-001"></span>DEC-001 | A full readback of the owned firewall table before every install. | It spent enforcement speed under exactly the case that matters most, a flood, and idle CPU at capacity, for assurance the kernel acknowledgement and change events give more precisely. | [CTL-001](control-register.md#ctl-001), [CTL-002](control-register.md#ctl-002) and [CTL-003](control-register.md#ctl-003). [RSK-001](#rsk-001) is what remains. |
| <span id="dec-008"></span>DEC-008 | A permanent record of every log line already read, to refuse a line presented twice. | It cost one stored row per line and two walks at start, and a hit stopped ingestion. | The committed source position ([CTL-060](control-register.md#ctl-060)). [RSK-003](#rsk-003) is what remains. |
| <span id="dec-019"></span>DEC-019 | A configuration key for the state file's size cap. | One fixed cap was chosen; no one can size such a setting before the budget behind it is validated. | [CTL-024](control-register.md#ctl-024). |
| <span id="dec-020"></span>DEC-020 | A degraded start on a full filesystem. | With no writable space, nothing the daemon decides can be saved. | [RSK-004](#rsk-004). |
| <span id="dec-023"></span>DEC-023 | A schema upgrade path that skips the backup. | It would leave no independent recovery copy and no way back. | [CTL-026](control-register.md#ctl-026). [RSK-006](#rsk-006) is what remains. |
| <span id="dec-024"></span>DEC-024 | A separate directory for the upgrade backup. | A new setting and its validation, for a case free disk space resolves. | [RSK-006](#rsk-006). |
| <span id="dec-025"></span>DEC-025 | A tool that carries bans into a fresh state file and resets the rest. | In-place recovery was chosen, which preserves existing state and one upgrade path. | [CTL-024](control-register.md#ctl-024) and [CTL-026](control-register.md#ctl-026). |
| <span id="dec-027"></span>DEC-027 | An offline maintainer key that signs each release, checked by the installer. | The key needs custody outside GitHub and a manual signing step at every release, and a lost or leaked key forces every user through a rotation. It adds protection only against compromise of the maintainer's own GitHub account, which the project trusts ([ASM-019](guarantees.md#asm-019)). | [CTL-031](control-register.md#ctl-031) and [CTL-069](control-register.md#ctl-069): the release workflow attests every published file and the installer checks the checksum manifest. Users can check provenance with `gh attestation verify`. |

## Open limits

4 controls are shown once, with no repeatable script: [CTL-004](control-register.md#ctl-004), [CTL-008](control-register.md#ctl-008), [CTL-012](control-register.md#ctl-012), [CTL-029](control-register.md#ctl-029). The [evidence table](control-register.md#reading-a-proof) lists them.

The log record decoder, the DNS reply parser, the control-socket frames and the client's reply reader are not fuzzed yet ([CTL-035](control-register.md#ctl-035), [CTL-044](control-register.md#ctl-044), [CTL-049](control-register.md#ctl-049), [CTL-055](control-register.md#ctl-055)).
