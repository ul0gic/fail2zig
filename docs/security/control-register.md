# Controls

This page lists every control in the [threat model](threat-model.md). A control is something fail2zig does that stands against a named [threat](threats.md). The controls are grouped by the [trust boundary](threat-model.md#trust-boundaries) of the first threat each one stops.

Each entry has the same fields:

| Field | Says |
|---|---|
| What fail2zig does | The behaviour, in the product's own terms. |
| Stops | The threats it stands against. |
| Trade | The property it protects (confidentiality, integrity or availability) and the property it spends to do so, if any. |
| Where | The source files that implement it. |
| What you see | What an operator or an attacker observes when the control acts. |
| Proven by | The recorded run or one-time observation supporting the control. |
| Not shown | The part of the control no proof observes, and why. Absent when the proof covers the control. |
| Limits | What the control leaves open, where the entry has a scope limit. |

## Reading a proof

A proof is a Ruby script under [`tests/proofs/`](../../tests/proofs/README.md) that runs against an installed fail2zig: the accepted case first, then the attacks the control must refuse. The scripts are public, and the [README](../../tests/proofs/README.md) says how to run them.

Counts refer to controls. A script may cover more than one control. Each result applies to the build tested.

| Evidence | Controls | Which |
|---|---|---|
| A proof script with a recorded run | 123 | All others |
| A recorded release workflow run | 1 | [CTL-031](#ctl-031) |
| Shown once, with no repeatable script | 4 | [CTL-004](#ctl-004), [CTL-008](#ctl-008), [CTL-012](#ctl-012), [CTL-029](#ctl-029) |
| No recorded run | 0 | None |

## Controls by boundary

| Boundary | Crossing | Controls |
|---|---|---|
| BND-001 | [Log records written by remote clients](#controls-at-bnd-001-log-records-written-by-remote-clients) | [CTL-013](#ctl-013), [CTL-019](#ctl-019), [CTL-024](#ctl-024), [CTL-025](#ctl-025), [CTL-032](#ctl-032), [CTL-033](#ctl-033), [CTL-034](#ctl-034), [CTL-035](#ctl-035), [CTL-036](#ctl-036), [CTL-037](#ctl-037), [CTL-090](#ctl-090), [CTL-093](#ctl-093), [CTL-100](#ctl-100), [CTL-115](#ctl-115), [CTL-122](#ctl-122), [CTL-123](#ctl-123) |
| BND-002 | [The admin socket](#controls-at-bnd-002-the-admin-socket) | [CTL-015](#ctl-015), [CTL-016](#ctl-016), [CTL-045](#ctl-045), [CTL-046](#ctl-046), [CTL-047](#ctl-047), [CTL-048](#ctl-048), [CTL-049](#ctl-049), [CTL-050](#ctl-050), [CTL-106](#ctl-106), [CTL-114](#ctl-114), [CTL-117](#ctl-117), [CTL-118](#ctl-118), [CTL-119](#ctl-119), [CTL-125](#ctl-125) |
| BND-003 | [The HTTP monitoring listener](#controls-at-bnd-003-the-http-monitoring-listener) | [CTL-020](#ctl-020), [CTL-051](#ctl-051), [CTL-052](#ctl-052), [CTL-097](#ctl-097) |
| BND-004 | [The configuration and the files it names](#controls-at-bnd-004-the-configuration-and-the-files-it-names) | [CTL-073](#ctl-073), [CTL-074](#ctl-074), [CTL-075](#ctl-075), [CTL-076](#ctl-076), [CTL-095](#ctl-095), [CTL-107](#ctl-107) |
| BND-005 | [The state file read back from disk](#controls-at-bnd-005-the-state-file-read-back-from-disk) | [CTL-007](#ctl-007), [CTL-008](#ctl-008), [CTL-009](#ctl-009), [CTL-012](#ctl-012), [CTL-014](#ctl-014), [CTL-021](#ctl-021), [CTL-026](#ctl-026), [CTL-027](#ctl-027), [CTL-028](#ctl-028), [CTL-029](#ctl-029), [CTL-059](#ctl-059), [CTL-060](#ctl-060), [CTL-061](#ctl-061), [CTL-096](#ctl-096), [CTL-110](#ctl-110), [CTL-124](#ctl-124), [CTL-129](#ctl-129), [CTL-130](#ctl-130), [CTL-133](#ctl-133) |
| BND-006 | [Kernel firewall state shared with other tools](#controls-at-bnd-006-kernel-firewall-state-shared-with-other-tools) | [CTL-001](#ctl-001), [CTL-002](#ctl-002), [CTL-003](#ctl-003), [CTL-004](#ctl-004), [CTL-005](#ctl-005), [CTL-006](#ctl-006), [CTL-010](#ctl-010), [CTL-062](#ctl-062), [CTL-063](#ctl-063), [CTL-087](#ctl-087), [CTL-102](#ctl-102), [CTL-112](#ctl-112), [CTL-116](#ctl-116), [CTL-120](#ctl-120), [CTL-128](#ctl-128), [CTL-131](#ctl-131) |
| BND-007 | [The journal](#controls-at-bnd-007-the-journal) | [CTL-038](#ctl-038), [CTL-039](#ctl-039) |
| BND-008 | [Watched log paths](#controls-at-bnd-008-watched-log-paths) | [CTL-040](#ctl-040), [CTL-041](#ctl-041), [CTL-042](#ctl-042), [CTL-084](#ctl-084), [CTL-101](#ctl-101) |
| BND-009 | [DNS answers](#controls-at-bnd-009-dns-answers) | [CTL-043](#ctl-043), [CTL-044](#ctl-044), [CTL-105](#ctl-105) |
| BND-010 | [The client and the operator's terminal](#controls-at-bnd-010-the-client-and-the-operators-terminal) | [CTL-053](#ctl-053), [CTL-054](#ctl-054), [CTL-055](#ctl-055), [CTL-082](#ctl-082), [CTL-089](#ctl-089), [CTL-104](#ctl-104), [CTL-108](#ctl-108) |
| BND-011 | [A fail2ban installation read by the migration tools](#controls-at-bnd-011-a-fail2ban-installation-read-by-the-migration-tools) | [CTL-077](#ctl-077), [CTL-078](#ctl-078), [CTL-079](#ctl-079), [CTL-080](#ctl-080), [CTL-081](#ctl-081), [CTL-099](#ctl-099), [CTL-103](#ctl-103), [CTL-111](#ctl-111) |
| BND-012 | [The release channel and the installer](#controls-at-bnd-012-the-release-channel-and-the-installer) | [CTL-018](#ctl-018), [CTL-031](#ctl-031), [CTL-069](#ctl-069), [CTL-070](#ctl-070), [CTL-071](#ctl-071), [CTL-072](#ctl-072), [CTL-085](#ctl-085), [CTL-086](#ctl-086), [CTL-092](#ctl-092), [CTL-109](#ctl-109) |
| BND-013 | [The service manager and host environment](#controls-at-bnd-013-the-service-manager-and-host-environment) | [CTL-017](#ctl-017), [CTL-064](#ctl-064), [CTL-065](#ctl-065), [CTL-066](#ctl-066), [CTL-067](#ctl-067), [CTL-068](#ctl-068), [CTL-083](#ctl-083), [CTL-088](#ctl-088), [CTL-091](#ctl-091) |
| BND-014 | [The support bundle](#controls-at-bnd-014-the-support-bundle) | [CTL-056](#ctl-056), [CTL-057](#ctl-057), [CTL-058](#ctl-058), [CTL-094](#ctl-094), [CTL-098](#ctl-098) |
| BND-015 | [Blocklist files](#controls-at-bnd-015-blocklist-files) | [CTL-121](#ctl-121), [CTL-126](#ctl-126), [CTL-127](#ctl-127), [CTL-132](#ctl-132) |

## Controls at BND-001 Log records written by remote clients

### CTL-013

| Field | Detail |
|---|---|
| What fail2zig does | At 16,384 tracked addresses, admission evicts the oldest detection evidence row. The deciding transaction consumes that address's evidence when it places a detection ban. |
| Stops | [THR-008](threats.md#thr-008) |
| Trade | Protects availability, and spends some availability to do it. |
| Where | [`engine/store/ban_decision.zig`](../../engine/store/ban_decision.zig) |
| What you see | Evictions are counted. The upgrade reports addresses above the carry bound. |
| Proven by | [`tests/proofs/enforcement-storage/tracking-pool-admission.rb`](../../tests/proofs/enforcement-storage/tracking-pool-admission.rb): 1 of 1 case passed on 0.5.1-dev. |
| Limits | Admission refuses a new address when no idle candidate can be evicted. |

### CTL-019

| Field | Detail |
|---|---|
| What fail2zig does | A record refused during a storage wait keeps its identity when its file grows, so it is retried and not stranded. A source that cannot retry while storage is healthy requests recovery. |
| Stops | [THR-012](threats.md#thr-012) |
| Trade | Protects availability; spends integrity. |
| Where | [`engine/source/record_pipeline.zig`](../../engine/source/record_pipeline.zig), [`engine/platform/storage_health.zig`](../../engine/platform/storage_health.zig) |
| What you see | The source resumes after the storage wait, or reports a recovery cause. |
| Proven by | [`tests/proofs/ingestion-detection/receipt-identity-on-growth.rb`](../../tests/proofs/ingestion-detection/receipt-identity-on-growth.rb): 3 of 3 cases passed on 0.5.1-dev. |
| Not shown | The branch where storage is healthy and a source still cannot retry has no supported trigger. |
| Limits | A source position moved backwards can replay a record whose row was already cleaned up ([RSK-003](risks.md#rsk-003)). |

### CTL-024

| Field | Detail |
|---|---|
| What fail2zig does | Admit list intake against state capacity. Keep settlement and reclamation available while intake is paused. |
| Stops | [THR-015](threats.md#thr-015), [THR-216](threats.md#thr-216), [THR-374](threats.md#thr-374) |
| Trade | Protects availability, and spends some availability to do it. |
| Where | [`engine/store/budget.zig`](../../engine/store/budget.zig), [`engine/daemon/admin_list.zig`](../../engine/daemon/admin_list.zig) |
| What you see | Intake shows StorageCapacity while protected work can proceed. |
| Proven by | [`tests/proofs/enforcement-storage/storage-capacity-admission.rb`](../../tests/proofs/enforcement-storage/storage-capacity-admission.rb): 3 of 3 cases passed on 0.5.1-dev. |
| Limits | The state-file admission limit excludes the write-ahead log, temporary files and filesystem space. |

### CTL-025

| Field | Detail |
|---|---|
| What fail2zig does | Shed eligible closed ban records before intake is refused. Preserve live placements and pending work. |
| Stops | [THR-015](threats.md#thr-015), [THR-216](threats.md#thr-216), [THR-374](threats.md#thr-374) |
| Trade | Protects availability; spends integrity. |
| Where | [`engine/daemon/worker.zig`](../../engine/daemon/worker.zig), [`engine/store/record_retention.zig`](../../engine/store/record_retention.zig) |
| What you see | Detail may be reduced and intake can reopen. |
| Proven by | [`tests/proofs/enforcement-storage/retry-detail-shedding.rb`](../../tests/proofs/enforcement-storage/retry-detail-shedding.rb): 3 of 3 cases passed on 0.5.1-dev. |
| Limits | Earlier shedding can shorten retained history and the strike window shown by the surviving records. |

### CTL-032

| Field | Detail |
|---|---|
| What fail2zig does | The sshd filter takes the peer address only from the connection field of sshd's own message forms and rejects a line whose peer is ambiguous. |
| Stops | [THR-002](threats.md#thr-002) |
| Trade | Protects integrity; spends availability. |
| Where | [`engine/filters/sshd.zig`](../../engine/filters/sshd.zig), [`engine/detect/builtin_detector.zig`](../../engine/detect/builtin_detector.zig) |
| What you see | A supported sshd line yields its connection peer, or no match. |
| Proven by | [`tests/proofs/ingestion-detection/ssh-peer-attribution.rb`](../../tests/proofs/ingestion-detection/ssh-peer-attribution.rb): 13 of 13 cases passed on 0.5.1-dev. |
| Limits | A new sshd message form outside the tested set might not match. |

### CTL-033

| Field | Detail |
|---|---|
| What fail2zig does | The access-log filters take the first address field of the line, and the PortSentry filter requires its two address fields to agree. |
| Stops | [THR-003](threats.md#thr-003) |
| Trade | Protects integrity; spends availability. |
| Where | [`engine/filters/access.zig`](../../engine/filters/access.zig), [`engine/filters/portsentry.zig`](../../engine/filters/portsentry.zig) |
| What you see | A supported record supplies its designated address; an unrecognized form does not count. |
| Proven by | [`tests/proofs/ingestion-detection/access-sensor-attribution.rb`](../../tests/proofs/ingestion-detection/access-sensor-attribution.rb): 8 of 8 cases passed on 0.5.1-dev. |
| Limits | A filter cannot check that the service wrote the true peer. |

### CTL-034

| Field | Detail |
|---|---|
| What fail2zig does | Apply exclusions before retry admission. The intersection of every jail's effective ignore ranges precedes standing drop rules. |
| Stops | [THR-005](threats.md#thr-005), [THR-363](threats.md#thr-363) |
| Trade | Protects integrity; spends availability. |
| Where | [`engine/runtime/standing_ignore.zig`](../../engine/runtime/standing_ignore.zig), [`engine/runtime/standing_check.zig`](../../engine/runtime/standing_check.zig) |
| What you see | The detection is ignored and contributes no retry decision. |
| Proven by | [`tests/proofs/ingestion-detection/exclusion-before-retry.rb`](../../tests/proofs/ingestion-detection/exclusion-before-retry.rb): 10 of 10 cases passed on 0.5.1-dev. |

### CTL-035

| Field | Detail |
|---|---|
| What fail2zig does | The decoder rejects a record whose decoded text exceeds the limit before any matching, and damaged address bytes cannot form a valid peer. |
| Stops | [THR-013](threats.md#thr-013) |
| Trade | Protects integrity; spends availability. |
| Where | [`engine/source/source_processor.zig`](../../engine/source/source_processor.zig), [`engine/source/source_text.zig`](../../engine/source/source_text.zig), [`engine/detect/builtin_detector.zig`](../../engine/detect/builtin_detector.zig) |
| What you see | A malformed record is recorded as rejected and makes no decision. |
| Proven by | [`tests/proofs/ingestion-detection/decoder-peer-boundary.rb`](../../tests/proofs/ingestion-detection/decoder-peer-boundary.rb): 4 of 4 cases passed on 0.5.1-dev. |
| Not shown | Decoded expansion exactly at the limit. Fuzzing of the record decoder is planned and not in place. |
| Limits | No documented bound exists on decoded size after invalid bytes are replaced. |

### CTL-036

| Field | Detail |
|---|---|
| What fail2zig does | Each source gets at most four polling turns per visit, and a source that is waiting lets the worker move on to other jails. |
| Stops | [THR-014](threats.md#thr-014), [THR-023](threats.md#thr-023) |
| Trade | Protects availability. Spends nothing. |
| Where | [`engine/daemon/daemon.zig`](../../engine/daemon/daemon.zig), [`engine/daemon/worker.zig`](../../engine/daemon/worker.zig) |
| What you see | Other jails keep banning while one source is flooded or unhealthy. |
| Proven by | [`tests/proofs/ingestion-detection/jail-flood-isolation.rb`](../../tests/proofs/ingestion-detection/jail-flood-isolation.rb): 1 of 1 case passed on 0.5.1-dev. A second jail's ban reached the kernel 0.48 s into a 61,000-record flood of the first. No time budget is set for this case. |
| Limits | A turn has no time bound, so fairness in elapsed time is not measured. |

### CTL-037

| Field | Detail |
|---|---|
| What fail2zig does | A detection hands enforcement a typed address or network. Log text is never a command: nftables changes are netlink messages, and the iptables and ipset tools are run from argument lists with no shell. |
| Stops | [THR-010](threats.md#thr-010), [THR-024](threats.md#thr-024) |
| Trade | Protects integrity. Spends nothing. |
| Where | [`engine/detect/builtin_detector.zig`](../../engine/detect/builtin_detector.zig), [`engine/detect/rules.zig`](../../engine/detect/rules.zig), [`engine/effect/effect.zig`](../../engine/effect/effect.zig), [`engine/firewall/command.zig`](../../engine/firewall/command.zig) |
| What you see | A line with an invalid subject produces nothing to enforce. |
| Proven by | [`tests/proofs/ingestion-detection/typed-file-enforcement.rb`](../../tests/proofs/ingestion-detection/typed-file-enforcement.rb): 5 of 5 cases passed on 0.5.1-dev. |
| Limits | The claim covers the path from log text to the firewall. |

### CTL-090

| Field | Detail |
|---|---|
| What fail2zig does | Refresh the host's own addresses for runtime exclusions and global standing ignores. |
| Stops | [THR-004](threats.md#thr-004), [THR-329](threats.md#thr-329), [THR-363](threats.md#thr-363) |
| Trade | Protects availability. Spends nothing. |
| Where | [`engine/runtime/standing_ignore.zig`](../../engine/runtime/standing_ignore.zig), [`engine/runtime/standing_check.zig`](../../engine/runtime/standing_check.zig) |
| What you see | The log records host addresses read at start and changed on reload; the reload reason names the change. |
| Proven by | [`tests/proofs/ingestion-detection/host-self-exclusion.rb`](../../tests/proofs/ingestion-detection/host-self-exclusion.rb): 9 of 9 cases passed on 0.5.1-dev. |

### CTL-093

| Field | Detail |
|---|---|
| What fail2zig does | A failed read of the host's addresses at start does not stop the daemon. It is logged once, reported in status with its cause, and retried from 1 second, doubling to 60 seconds, until a read succeeds. |
| Stops | [THR-004](threats.md#thr-004) |
| Trade | Protects availability. Spends nothing. |
| Where | [`engine/daemon/ignore.zig`](../../engine/daemon/ignore.zig), [`engine/daemon/worker.zig`](../../engine/daemon/worker.zig), [`engine/daemon/query_status.zig`](../../engine/daemon/query_status.zig) |
| What you see | Status shows `Host addresses: unreadable (<cause>); retrying`. |
| Proven by | [`tests/proofs/ingestion-detection/host-address-retry.rb`](../../tests/proofs/ingestion-detection/host-address-retry.rb): 4 of 4 cases passed on 0.5.1-dev. |
| Limits | Until a retry succeeds no host address is excluded; status says so. |

### CTL-100

| Field | Detail |
|---|---|
| What fail2zig does | Each of the eleven service filters that search for field markers recognizes its service's event and field boundaries, then takes the peer only from the service's own field, through one shared reader that consumes the whole numeric address. Client text written after that field is never searched. A repeated marker is refused where client text can come before the peer (Dovecot `rip=`, Courier `ip=[`, MySQL `'@'`). |
| Stops | [THR-001](threats.md#thr-001) |
| Trade | Protects integrity and availability, and spends some availability to do it. |
| Where | [`engine/detect/parser.zig`](../../engine/detect/parser.zig), [`engine/filters/apache.zig`](../../engine/filters/apache.zig), [`engine/filters/nginx.zig`](../../engine/filters/nginx.zig), [`engine/filters/mail.zig`](../../engine/filters/mail.zig), [`engine/filters/misc.zig`](../../engine/filters/misc.zig) |
| What you see | `fail2zig rule-test` reports a match with the service's peer, or a miss. |
| Proven by | [`tests/proofs/ingestion-detection/filter-attribution.rb`](../../tests/proofs/ingestion-detection/filter-attribution.rb): 11 of 11 cases passed on 0.5.1-dev. 97 records were judged as expected: 73 attributed to the service's peer and 24 refused. |
| Limits | A record whose peer is genuinely ambiguous does not count, so a client that keeps producing such Dovecot, Courier or MySQL records stays below the threshold. An nginx password file whose name itself contains a quoted client marker misplaces the peer; that needs the operator to have named a file that way. |

### CTL-115

| Field | Detail |
|---|---|
| What fail2zig does | A complete file or journal record over the 2,048-byte limit is skipped without matching, committed as rejected together with the position past it, and counted per source. Its source keeps detecting. A source pauses only when the next trustworthy record boundary is unknown. |
| Stops | [THR-007](threats.md#thr-007), [THR-022](threats.md#thr-022) |
| Trade | Protects availability; spends integrity. |
| Where | [`engine/source/durable_file_source.zig`](../../engine/source/durable_file_source.zig), [`engine/source/journal_stream.zig`](../../engine/source/journal_stream.zig), [`engine/source/journal_session.zig`](../../engine/source/journal_session.zig), [`engine/source/journal_transport.zig`](../../engine/source/journal_transport.zig), [`engine/daemon/query_status.zig`](../../engine/daemon/query_status.zig) |
| What you see | `status --output json` shows `oversized_rejections` per source, and a warning names the source and the size. |
| Proven by | [`tests/proofs/ingestion-detection/oversized-records.rb`](../../tests/proofs/ingestion-detection/oversized-records.rb): 8 of 8 cases passed on 0.5.1-dev. |
| Limits | An event written inside an oversized record is not counted. A journal entry whose cursor or JSON cannot be verified still pauses its source. After a downgrade, an older executable may refuse a position stored after such a rejection. |

### CTL-122

| Field | Detail |
|---|---|
| What fail2zig does | A detection on an address with no live ban advances its strike across jails: one hour, one day, seven days, then standing when room permits. The strike lapses 30 days after the last detection ban ends. A successful host unban or history reset clears the address's strikes. A release clears them when it retires a standing detection placement. |
| Stops | [THR-383](threats.md#thr-383) |
| Trade | Protects integrity and availability, and spends some integrity to do it. |
| Where | [`engine/ban/strike.zig`](../../engine/ban/strike.zig), [`engine/store/ban_records.zig`](../../engine/store/ban_records.zig), [`engine/store/ban_decision.zig`](../../engine/store/ban_decision.zig), [`engine/store/ban_operator.zig`](../../engine/store/ban_operator.zig) |
| What you see | Lookup shows the strike used by the deciding transaction. |
| Proven by | [`tests/proofs/enforcement-storage/strike-ladder.rb`](../../tests/proofs/enforcement-storage/strike-ladder.rb): 12 of 12 cases passed on 0.5.1-dev. Unban, detection-owned release and history reset each cleared strikes before a detection in another jail. Reset preserved active enforcement and historical records. |
| Not shown | The original ladder failed to finish jail retirement before the third-strike check. |
| Limits | State pressure can remove the records underlying a strike ([RSK-023](risks.md#rsk-023)). |

### CTL-123

| Field | Detail |
|---|---|
| What fail2zig does | No active ban lasts more than 7 days: an operator's longer timed ban is refused, a configured one is held at 7 days and reported, and at upgrade a stored finite ban with more than 7 days left is cut once to 7 days from one recorded instant. |
| Stops | [THR-388](threats.md#thr-388) |
| Trade | Protects availability; spends integrity. |
| Where | [`engine/daemon/admin.zig`](../../engine/daemon/admin.zig), [`engine/config/parser.zig`](../../engine/config/parser.zig), [`engine/store/upgrade30_count.zig`](../../engine/store/upgrade30_count.zig) |
| What you see | The client rejects an excessive active term. The upgrade check counts the finite deadlines the carry will shorten. |
| Proven by | [`tests/proofs/enforcement-storage/active-term-limit.rb`](../../tests/proofs/enforcement-storage/active-term-limit.rb): 6 of 6 cases passed on 0.5.1-dev. The upgrade proof in [CTL-129](#ctl-129) separately covers the first cut and its persisted instant across restart. |
| Limits | The upgrade applies the deadline cut once. A finite rule can outlive its deadline on plain iptables until the daemon removes it. |

## Controls at BND-002 The admin socket

### CTL-015

| Field | Detail |
|---|---|
| What fail2zig does | Read and validate the active placement work in key order before publishing it. Standing placements stay outside the active startup walk. |
| Stops | [THR-111](threats.md#thr-111) |
| Trade | Protects availability. Spends nothing. |
| Where | [`engine/store/ban_records.zig`](../../engine/store/ban_records.zig), [`engine/daemon/publish.zig`](../../engine/daemon/publish.zig) |
| What you see | At the active ceiling the published list includes all 16,384 active owners. A separate standing entry stays outside that list. |
| Proven by | [`tests/proofs/operator-surfaces/reconstructed-owner-ceiling.rb`](../../tests/proofs/operator-surfaces/reconstructed-owner-ceiling.rb): 1 of 1 case passed on 0.5.1-dev. |
| Not shown | The internal order of the traversal. The proof observes all 16,384 active owners and a separate standing entry after restart. |

### CTL-016

| Field | Detail |
|---|---|
| What fail2zig does | A reload publishes the accepted configuration generation together with its recovery state, and readiness is announced only after the recovery checks pass. |
| Stops | [THR-112](threats.md#thr-112), [THR-331](threats.md#thr-331) |
| Trade | Protects integrity; spends availability. |
| Where | [`engine/daemon/reload.zig`](../../engine/daemon/reload.zig) |
| What you see | Status never pairs a new generation with the old readiness state; `READY` follows a passing check. |
| Proven by | [`tests/proofs/operator-surfaces/recovered-owner-readiness.rb`](../../tests/proofs/operator-surfaces/recovered-owner-readiness.rb): 2 of 2 cases passed on 0.5.1-dev. |
| Not shown | Atomicity inside the publication step. The visible outcomes (readiness, restored bans, a rejected reload) are proven. |
| Limits | A later event can change readiness after a valid reply. |

### CTL-045

| Field | Detail |
|---|---|
| What fail2zig does | Classify peers from kernel credentials and require root or the daemon uid for mutations, including load_v1 chunks. |
| Stops | [THR-100](threats.md#thr-100), [THR-108](threats.md#thr-108) |
| Trade | Protects integrity; spends availability. |
| Where | [`engine/net/ipc_auth.zig`](../../engine/net/ipc_auth.zig), [`engine/net/load_v1.zig`](../../engine/net/load_v1.zig) |
| What you see | A monitor can read status. A protected mutation returns 403. |
| Proven by | [`tests/proofs/operator-surfaces/monitor-refused-mutation.rb`](../../tests/proofs/operator-surfaces/monitor-refused-mutation.rb): 17 of 17 cases passed on 0.5.1-dev. |

### CTL-046

| Field | Detail |
|---|---|
| What fail2zig does | A `repair-source` is bound to its token and target in the state file. A repeat with the same token returns the recorded outcome and changes nothing. |
| Stops | [THR-101](threats.md#thr-101), [THR-205](threats.md#thr-205) |
| Trade | Protects integrity; spends availability. |
| Where | [`engine/store/source_repair.zig`](../../engine/store/source_repair.zig) |
| What you see | The repeated command returns the first outcome. A different token after the repair, or the token used on another source, is refused. |
| Proven by | [`tests/proofs/operator-surfaces/source-repair-token.rb`](../../tests/proofs/operator-surfaces/source-repair-token.rb): 5 of 5 cases passed on 0.5.1-dev. |
| Limits | Replay of other admin requests by request id is a separate mechanism ([CTL-117](#ctl-117)). |

### CTL-047

| Field | Detail |
|---|---|
| What fail2zig does | Each audited admin operation writes a log line with the command, the peer's uid and the outcome. |
| Stops | [THR-102](threats.md#thr-102) |
| Trade | Protects integrity. Spends nothing. |
| Where | [`engine/daemon/admin.zig`](../../engine/daemon/admin.zig) |
| What you see | The daemon log has an `audit:` line with the peer uid and outcome for each request. |
| Proven by | [`tests/proofs/operator-surfaces/administrative-audit-fields.rb`](../../tests/proofs/operator-surfaces/administrative-audit-fields.rb): 5 of 5 cases passed on 0.5.1-dev. |
| Not shown | Pending-to-final correlation and every command kind. Representative applied and refused operations were exercised. |
| Limits | A request refused while it is still being parsed writes no audit line ([CTL-106](#ctl-106)). When a reply is sent as pending, the final outcome is logged later under the same request id ([CTL-114](#ctl-114)). |

### CTL-048

| Field | Detail |
|---|---|
| What fail2zig does | Restrict address-level lookup, records, lists and exports to administrators. Monitor status redacts list names. |
| Stops | [THR-104](threats.md#thr-104) |
| Trade | Protects confidentiality; spends availability. |
| Where | [`engine/daemon/query_lists.zig`](../../engine/daemon/query_lists.zig), [`engine/net/ipc_auth.zig`](../../engine/net/ipc_auth.zig) |
| What you see | A monitor receives a private-query refusal or a redacted public field. |
| Proven by | [`tests/proofs/operator-surfaces/monitor-private-projections.rb`](../../tests/proofs/operator-surfaces/monitor-private-projections.rb): 17 of 17 cases passed on 0.5.1-dev. |
| Limits | Monitoring peers can still see aggregate counts. |

### CTL-049

| Field | Detail |
|---|---|
| What fail2zig does | Socket frames are limited to 1 MiB and command bodies to 16 KiB. The daemon serves at most 8 connections and keeps the last for root and the daemon's account; a refused connection is told the daemon is busy. An unfinished frame is dropped after 5 seconds, an unread reply after 5 seconds and an idle connection after 30 seconds. |
| Stops | [THR-106](threats.md#thr-106) |
| Trade | Protects availability, and spends some availability to do it. |
| Where | [`engine/net/ipc.zig`](../../engine/net/ipc.zig) |
| What you see | A refused client prints `Daemon busy: all control connections in use; retry.` and exits 3. Bad framing is refused and timed-out connections close. |
| Proven by | [`tests/proofs/operator-surfaces/control-socket-limits.rb`](../../tests/proofs/operator-surfaces/control-socket-limits.rb): 5 of 5 cases passed on 0.5.1-dev. |
| Not shown | The 16 KiB body limit and some reclamation paths were not induced. Fuzzing of socket frames is planned and not in place. |
| Limits | Group members share 7 connections and can crowd each other out. Root's own clients can fill all 8. |

### CTL-050

| Field | Detail |
|---|---|
| What fail2zig does | Bound paged queries, export pages and the placements returned by lookup. |
| Stops | [THR-110](threats.md#thr-110) |
| Trade | Protects availability, and spends some availability to do it. |
| Where | [`engine/daemon/query_bans.zig`](../../engine/daemon/query_bans.zig), [`engine/daemon/query_lists.zig`](../../engine/daemon/query_lists.zig), [`engine/ban/limits.zig`](../../engine/ban/limits.zig) |
| What you see | The caller receives bounded output or a limit response. |
| Proven by | [`tests/proofs/operator-surfaces/history-response-bound.rb`](../../tests/proofs/operator-surfaces/history-response-bound.rb): 2 of 2 cases passed on 0.5.1-dev. |

### CTL-106

| Field | Detail |
|---|---|
| What fail2zig does | Audit admitted admin commands. Attribute each load to the starting peer and record its terminal outcome. Chunks stage without separate audit lines. |
| Stops | [THR-103](threats.md#thr-103) |
| Trade | Protects integrity. Spends nothing. |
| Where | [`engine/daemon/admin_list.zig`](../../engine/daemon/admin_list.zig), [`engine/platform/audit.zig`](../../engine/platform/audit.zig) |
| What you see | List begin and terminal audit records share the load ID. Chunks write no audit record. Firewall withdrawal and migration activation each write an audit record. |
| Proven by | [`tests/proofs/operator-surfaces/administrative-audit-new-kinds.rb`](../../tests/proofs/operator-surfaces/administrative-audit-new-kinds.rb): 8 of 8 cases passed on 0.5.1-dev. |

### CTL-114

| Field | Detail |
|---|---|
| What fail2zig does | The event loop never waits on the storage worker. An admin or reload request is answered when the worker finishes it, or with a pending reply at its deadline, and every reply carries a request id. A late outcome is audited under that id, and a reload reply says the previous generation was kept only when it rolled back before commit. |
| Stops | [THR-107](threats.md#thr-107), [THR-321](threats.md#thr-321), [THR-322](threats.md#thr-322) |
| Trade | Protects availability and integrity. Spends nothing. |
| Where | [`engine/daemon/reply.zig`](../../engine/daemon/reply.zig), [`engine/daemon/admin.zig`](../../engine/daemon/admin.zig), [`engine/daemon/reload.zig`](../../engine/daemon/reload.zig), [`engine/net/ipc.zig`](../../engine/net/ipc.zig), [`engine/platform/event_loop.zig`](../../engine/platform/event_loop.zig) |
| What you see | A reply with outcome `pending` and a request id; audit lines with `outcome=pending` and then the final outcome under the same id. |
| Proven by | [`tests/proofs/operator-surfaces/admin-deadline-reply.rb`](../../tests/proofs/operator-surfaces/admin-deadline-reply.rb): 7 of 7 cases passed on 0.5.1-dev. |
| Not shown | The commit-uncertain and partly-applied reload replies; the proof has no way to induce them. |
| Limits | The event loop still reads and parses the configuration file itself on reload. |

### CTL-117

| Field | Detail |
|---|---|
| What fail2zig does | Use request identities for admin mutations. Stage a repeated list chunk once using its session and chunk number. |
| Stops | [THR-358](threats.md#thr-358) |
| Trade | Protects integrity. Spends nothing. |
| Where | [`engine/daemon/admin_list.zig`](../../engine/daemon/admin_list.zig), [`engine/net/load_v1.zig`](../../engine/net/load_v1.zig) |
| What you see | The repeated request returns the recorded outcome and revision; no second owner or kernel change, and the audit shows one mutation. |
| Proven by | [`tests/proofs/operator-surfaces/admin-request-replay.rb`](../../tests/proofs/operator-surfaces/admin-request-replay.rb): 5 of 5 cases passed on 0.5.1-dev. |

### CTL-118

| Field | Detail |
|---|---|
| What fail2zig does | The daemon serves its admin socket only while the socket's directory is owned by root or the service user and open to no one else. Otherwise it refuses new connections and logs why, and it resumes on the same socket within a second of the directory being made safe. |
| Stops | [THR-359](threats.md#thr-359) |
| Trade | Protects integrity; spends availability. |
| Where | [`engine/net/ipc.zig`](../../engine/net/ipc.zig) |
| What you see | The daemon log has `ipc: refusing to serve '<path>': <reason>`. |
| Proven by | [`tests/proofs/operator-surfaces/socket-directory-admission.rb`](../../tests/proofs/operator-surfaces/socket-directory-admission.rb): 5 of 5 cases passed on 0.5.1-dev. |
| Limits | No admin or monitor access while the directory is unsafe. |

### CTL-119

| Field | Detail |
|---|---|
| What fail2zig does | Keep distinct placements for independent owners of the same scope. Ending one leaves every other claim effective. |
| Stops | [THR-361](threats.md#thr-361) |
| Trade | Protects integrity. Spends nothing. |
| Where | [`engine/store/ban_records.zig`](../../engine/store/ban_records.zig), [`engine/store/ban_operator.zig`](../../engine/store/ban_operator.zig), [`engine/store/list_edition.zig`](../../engine/store/list_edition.zig) |
| What you see | unban in one jail exits 0 with applied and names the remaining protection; list and the kernel still show the scope with the other jail's deadline; the final unban removes it from the kernel. |
| Proven by | [`tests/proofs/enforcement-storage/shared-firewall-owners.rb`](../../tests/proofs/enforcement-storage/shared-firewall-owners.rb): 9 of 9 cases passed on 0.5.1-dev. |
| Limits | Ending one claim can leave the address blocked; inspect it with lookup. |

### CTL-125

| Field | Detail |
|---|---|
| What fail2zig does | A list reaches the daemon only as one load session over the admin socket: begin declares the name and count, chunks of at most 512 canonical entries are staged one a worker turn in their own transactions, and the edition takes effect only at a commit whose counts match. One load runs at a time, at most 64 lists are held, a name is 1 to 32 safe characters, a load idle for 60 s is abandoned, and an unfinished load is never resumed or enforced. |
| Stops | [THR-368](threats.md#thr-368), [THR-369](threats.md#thr-369) |
| Trade | Protects integrity and availability, and spends some availability to do it. |
| Where | [`engine/daemon/admin_list.zig`](../../engine/daemon/admin_list.zig), [`engine/store/list_load.zig`](../../engine/store/list_load.zig), [`engine/net/load_v1.zig`](../../engine/net/load_v1.zig) |
| What you see | Only a committed edition becomes eligible for publication. An abandoned load records a terminal outcome. |
| Proven by | [`tests/proofs/enforcement-storage/list-load-session.rb`](../../tests/proofs/enforcement-storage/list-load-session.rb): 40 of 40 cases passed on 0.5.1-dev. |
| Limits | The load is audited as one operation. A staged chunk has no audit line of its own ([RSK-030](risks.md#rsk-030)). |

## Controls at BND-003 The HTTP monitoring listener

### CTL-020

| Field | Detail |
|---|---|
| What fail2zig does | Status names each failing source with its cause, uses the daemon's clock for jail times, and reports used and allocated state-file pages separately. |
| Stops | [THR-121](threats.md#thr-121) |
| Trade | Protects integrity. Spends nothing. |
| Where | [`engine/daemon/query_status.zig`](../../engine/daemon/query_status.zig), [`engine/store/footprint.zig`](../../engine/store/footprint.zig) |
| What you see | Status gives a cause for a failing source and shows used pages beside allocated pages. |
| Proven by | [`tests/proofs/operator-surfaces/source-and-storage-status.rb`](../../tests/proofs/operator-surfaces/source-and-storage-status.rb): 2 of 2 cases passed on 0.5.1-dev. |
| Not shown | The daemon clock was not changed independently in the proof. |
| Limits | A truncated source listing or an unknown cause can still limit diagnosis. |

### CTL-051

| Field | Detail |
|---|---|
| What fail2zig does | The HTTP listener answers `GET` for metrics, health and a redacted status only, and refuses the ban-list route. |
| Stops | [THR-122](threats.md#thr-122), [THR-125](threats.md#thr-125) |
| Trade | Protects confidentiality. Spends nothing. |
| Where | [`engine/net/http.zig`](../../engine/net/http.zig), [`engine/daemon/command.zig`](../../engine/daemon/command.zig), [`engine/daemon/query_status.zig`](../../engine/daemon/query_status.zig) |
| What you see | `GET /api/bans` returns 403, other methods are refused, and status carries no source paths. |
| Proven by | [`tests/proofs/operator-surfaces/monitor-http-routes.rb`](../../tests/proofs/operator-surfaces/monitor-http-routes.rb): 6 of 6 cases passed on 0.5.1-dev. |
| Limits | Jail names, counts and health are visible to anyone who can reach the port ([ASM-009](guarantees.md#asm-009)). |

### CTL-052

| Field | Detail |
|---|---|
| What fail2zig does | The HTTP listener keeps at most 16 connections, reads at most 8 KiB of request headers, caps the response size and drops a connection older than its deadline. |
| Stops | [THR-123](threats.md#thr-123) |
| Trade | Protects availability, and spends some availability to do it. |
| Where | [`engine/net/http.zig`](../../engine/net/http.zig) |
| What you see | Excess connections are closed and oversized headers get 413. |
| Proven by | [`tests/proofs/operator-surfaces/http-request-limits.rb`](../../tests/proofs/operator-surfaces/http-request-limits.rb): 4 of 4 cases passed on 0.5.1-dev. |
| Not shown | No supported state produces a response over the cap, so that refusal was not exercised. |
| Limits | A slow reader can receive an incomplete response. |

### CTL-097

| Field | Detail |
|---|---|
| What fail2zig does | The HTTP listener accepts at most 16 connections per wake-up and closes idle connections on its own timer. Its documentation lists exactly the routes it serves. |
| Stops | [THR-124](threats.md#thr-124), [THR-126](threats.md#thr-126) |
| Trade | Protects availability. Spends nothing. |
| Where | [`engine/net/http.zig`](../../engine/net/http.zig), [`engine/runtime/resource_budget.zig`](../../engine/runtime/resource_budget.zig), [`docs/reference/api.md`](../reference/api.md) |
| What you see | An idle client is closed 5 to 6 seconds after it connects, and a waiting client is still answered after a burst. |
| Proven by | [`tests/proofs/operator-surfaces/http-listener-bounds.rb`](../../tests/proofs/operator-surfaces/http-listener-bounds.rb): 3 of 3 cases passed on 0.5.1-dev. |
| Limits | The listener's file descriptors count against the daemon's control-connection budget. |

## Controls at BND-004 The configuration and the files it names

### CTL-073

| Field | Detail |
|---|---|
| What fail2zig does | Validate the configured standing ceiling and retention range. Report legacy ban-length settings that are now ignored. |
| Stops | [THR-332](threats.md#thr-332) |
| Trade | Protects integrity; spends availability. |
| Where | [`engine/config/parser.zig`](../../engine/config/parser.zig), [`engine/ban/limits.zig`](../../engine/ban/limits.zig) |
| What you see | A refused write mode produces a configuration error before startup proceeds. |
| Proven by | [`tests/proofs/supply-config-migration/config-parsing.rb`](../../tests/proofs/supply-config-migration/config-parsing.rb): 6 of 6 cases passed on 0.5.1-dev. |

### CTL-074

| Field | Detail |
|---|---|
| What fail2zig does | Custom rule and ignore files are opened and checked by descriptor (a regular file owned by root or the daemon, not writable by group or others) and bounded in size. Time-zone files have their directory chain and file checked for owner, type and size. |
| Stops | [THR-328](threats.md#thr-328) |
| Trade | Protects integrity; spends availability. |
| Where | [`engine/config/consumer_plan.zig`](../../engine/config/consumer_plan.zig), [`engine/time/timezone.zig`](../../engine/time/timezone.zig) |
| What you see | An unsafe or oversized file fails the whole configuration. |
| Proven by | [`tests/proofs/supply-config-migration/trusted-config-dependencies.rb`](../../tests/proofs/supply-config-migration/trusted-config-dependencies.rb): 4 of 4 cases passed on 0.5.1-dev. |
| Not shown | The ignore-file size limit and the time-zone path checks. |
| Limits | Directories above a rule or ignore file are not checked ([ASM-003](guarantees.md#asm-003)). |

### CTL-075

| Field | Detail |
|---|---|
| What fail2zig does | A reload commits the new configuration generation and its dependent changes to the state file before the running settings change. |
| Stops | [THR-331](threats.md#thr-331) |
| Trade | Protects integrity; spends availability. |
| Where | [`engine/daemon/reload.zig`](../../engine/daemon/reload.zig), [`engine/store/admin.zig`](../../engine/store/admin.zig) |
| What you see | A rejected reload leaves the previous generation in force. |
| Proven by | [`tests/proofs/supply-config-migration/policy-reload-publication.rb`](../../tests/proofs/supply-config-migration/policy-reload-publication.rb): 5 of 5 cases passed on 0.5.1-dev. |
| Limits | After a commit whose result is uncertain, the reply says so instead of claiming the old generation ([CTL-114](#ctl-114)). |

### CTL-076

| Field | Detail |
|---|---|
| What fail2zig does | Start-up refuses a configuration in which the state file, its sidecar files, the socket or a watched log are the same object, comparing both paths and existing files. |
| Stops | [THR-334](threats.md#thr-334) |
| Trade | Protects integrity; spends availability. |
| Where | [`engine/config/paths.zig`](../../engine/config/paths.zig), [`engine/daemon/daemon.zig`](../../engine/daemon/daemon.zig) |
| What you see | Start-up stops and names the collision. |
| Proven by | [`tests/proofs/supply-config-migration/runtime-path-collisions.rb`](../../tests/proofs/supply-config-migration/runtime-path-collisions.rb): 9 of 9 cases passed on 0.5.1-dev. |
| Limits | The log target and paths added by a reload are covered by [CTL-095](#ctl-095). |

### CTL-095

| Field | Detail |
|---|---|
| What fail2zig does | Start and reload admit the configuration through one function: a regular file, not a symbolic link, not writable by others or by a non-root group, read from the descriptor that was checked. A change to the log level alone applies. The log target and every watched path are checked for collisions at start and at reload. |
| Stops | [THR-320](threats.md#thr-320), [THR-324](threats.md#thr-324), [THR-325](threats.md#thr-325), [THR-326](threats.md#thr-326), [THR-327](threats.md#thr-327), [THR-330](threats.md#thr-330) |
| Trade | Protects integrity; spends availability. |
| Where | [`engine/config/config.zig`](../../engine/config/config.zig), [`engine/config/paths.zig`](../../engine/config/paths.zig), [`engine/daemon/reload.zig`](../../engine/daemon/reload.zig), [`engine/main.zig`](../../engine/main.zig) |
| What you see | Start or reload refuses with the path and the reason. A level-only reload reports applied. |
| Proven by | [`tests/proofs/supply-config-migration/config-admission.rb`](../../tests/proofs/supply-config-migration/config-admission.rb): 10 of 10 cases passed on 0.5.1-dev. |
| Limits | A configuration owned by a non-root account produces a warning, not a refusal. Reopening the log on `SIGUSR1` does not repeat the collision check. |

### CTL-107

| Field | Detail |
|---|---|
| What fail2zig does | A reload that arrives while storage rebuilds after a previous change waits for the rebuild, up to the reload's 2-second limit, then applies. Past the limit it is refused with advice to retry. A real storage fault still refuses at once. |
| Stops | [THR-333](threats.md#thr-333) |
| Trade | Protects availability, and spends some availability to do it. |
| Where | [`engine/platform/storage_health.zig`](../../engine/platform/storage_health.zig), [`engine/daemon/reload.zig`](../../engine/daemon/reload.zig) |
| What you see | Both reloads report applied. Past the limit the refusal reads `reload refused: storage is still recovering from the previous change; retry.` |
| Proven by | [`tests/proofs/supply-config-migration/config-admission.rb`](../../tests/proofs/supply-config-migration/config-admission.rb): 1 of 1 case passed on 0.5.1-dev. A second reload sent during the first one's storage rebuild applied. |
| Limits | The wait is at most 2 seconds. |

## Controls at BND-005 The state file read back from disk

### CTL-007

| Field | Detail |
|---|---|
| What fail2zig does | Derive ban and tracking counts from rows when opening the store. The one writer applies count changes at transaction commit. |
| Stops | [THR-213](threats.md#thr-213) |
| Trade | Protects availability. Spends nothing. |
| Where | [`engine/store/store.zig`](../../engine/store/store.zig), [`engine/store/ban_records.zig`](../../engine/store/ban_records.zig) |
| What you see | No trace during normal operation. |
| Proven by | [`tests/proofs/enforcement-storage/crash-campaign.rb`](../../tests/proofs/enforcement-storage/crash-campaign.rb): 1 of 1 case passed on 0.5.1-dev. |

### CTL-008

| Field | Detail |
|---|---|
| What fail2zig does | The runtime database connection reuses prepared statements through a 512-slot cache that compares the exact SQL text and releases bound values after each use. |
| Stops | [THR-213](threats.md#thr-213) |
| Trade | Protects availability. Spends nothing. |
| Where | [`engine/store/store.zig`](../../engine/store/store.zig) |
| What you see | Nothing in normal operation. |
| Proven by | No repeatable script. Shown once on an earlier release: runs with the cache produced byte-identical state. |
| Not shown | Cache lookups and occupancy are not visible from outside. |
| Limits | Cached statements hold connection memory. |

### CTL-009

| Field | Detail |
|---|---|
| What fail2zig does | Reclaim eligible closed records from the head in batches of 4,096, with their details and obsolete references. |
| Stops | [THR-215](threats.md#thr-215) |
| Trade | Protects availability, and spends some availability to do it. |
| Where | [`engine/store/record_retention.zig`](../../engine/store/record_retention.zig), [`engine/daemon/worker.zig`](../../engine/daemon/worker.zig) |
| What you see | Eligible rows drain over successive maintenance turns. |
| Proven by | [`tests/proofs/enforcement-storage/retry-detail-reclamation.rb`](../../tests/proofs/enforcement-storage/retry-detail-reclamation.rb): 2 of 2 cases passed on 0.5.1-dev. |
| Limits | A large backlog of eligible closed records takes several turns. |

### CTL-012

| Field | Detail |
|---|---|
| What fail2zig does | State written under an earlier custom-rule identity is rebound to the current one only with typed proof of the full previous binding, in one transaction. |
| Stops | [THR-201](threats.md#thr-201) |
| Trade | Protects integrity; spends availability. |
| Where | [`engine/runtime/custom_rebind.zig`](../../engine/runtime/custom_rebind.zig), [`engine/store/custom_rebind.zig`](../../engine/store/custom_rebind.zig) |
| What you see | Start-up rejects a conflicting earlier binding. |
| Proven by | No repeatable script. Shown once on an earlier release: a state of 131,072 ban owners converted, reached ready and restarted. |
| Not shown | The public documentation does not list which earlier bindings are compatible, so no outside proof was written. |
| Limits | Rollback of a large rebind late in the step has no showing. |

### CTL-014

| Field | Detail |
|---|---|
| What fail2zig does | Retire a removed jail's active and configured claims in bounded pages. Its standing detection claims retain their placer and can be released later. |
| Stops | [THR-207](threats.md#thr-207) |
| Trade | Protects availability, and spends some availability to do it. |
| Where | [`engine/store/ban_origins.zig`](../../engine/store/ban_origins.zig), [`engine/store/standing_config.zig`](../../engine/store/standing_config.zig) |
| What you see | A retirement resumes after restart. |
| Proven by | [`tests/proofs/enforcement-storage/jail-retirement-ownership.rb`](../../tests/proofs/enforcement-storage/jail-retirement-ownership.rb): 3 of 3 cases passed on 0.5.1-dev. |

### CTL-021

| Field | Detail |
|---|---|
| What fail2zig does | Clean up consumed record groups inside the owning transaction, preserving the current source cursor. |
| Stops | [THR-208](threats.md#thr-208) |
| Trade | Protects availability, and spends some availability to do it. |
| Where | [`engine/store/record_cleanup.zig`](../../engine/store/record_cleanup.zig) |
| What you see | The current source position survives removal of older groups. |
| Proven by | [`tests/proofs/enforcement-storage/retained-record-anchors.rb`](../../tests/proofs/enforcement-storage/retained-record-anchors.rb): 2 of 2 cases passed on 0.5.1-dev. |

### CTL-026

| Field | Detail |
|---|---|
| What fail2zig does | Verify and publish a private backup before changing schema 29 to schema 30. Keep the backup distinguishable from an interrupted partial copy. |
| Stops | [THR-209](threats.md#thr-209) |
| Trade | Protects availability, and spends some availability to do it. |
| Where | [`engine/store/upgrade30_backup.zig`](../../engine/store/upgrade30_backup.zig), [`engine/store/upgrade30.zig`](../../engine/store/upgrade30.zig) |
| What you see | A successful upgrade leaves a private schema-29 recovery copy beside the database. A retry at schema 29 preserves any existing final backup and reports the collision. |
| Proven by | [`tests/proofs/supply-config-migration/schema29-backup-publication.rb`](../../tests/proofs/supply-config-migration/schema29-backup-publication.rb): 2 of 2 cases passed on 0.5.1-dev. |
| Limits | An interruption between backup publication and schema commit can need operator action ([RSK-005](risks.md#rsk-005)). The proof starts from a leftover partial file and an existing verified backup. |

### CTL-027

| Field | Detail |
|---|---|
| What fail2zig does | Apply kernel evidence only to the current wanted revision of a scope. |
| Stops | [THR-206](threats.md#thr-206) |
| Trade | Protects integrity; spends availability. |
| Where | [`engine/store/ban_records.zig`](../../engine/store/ban_records.zig), [`engine/runtime/effect_dispatch.zig`](../../engine/runtime/effect_dispatch.zig) |
| What you see | Adding an overlapping active claim advances the wanted revision. Settlement records the new revision. |
| Proven by | [`tests/proofs/enforcement-storage/current-revision-confirmation.rb`](../../tests/proofs/enforcement-storage/current-revision-confirmation.rb): 2 of 2 cases passed on 0.5.1-dev. The matching diagnostic build pauses before settlement. |
| Not shown | Delivery of a delayed kernel reply from an older revision. The proof observes the earlier confirmation while the new revision is outstanding and again after settlement. |

### CTL-028

| Field | Detail |
|---|---|
| What fail2zig does | Start a scope's active evidence at revision 1 and advance its wanted revision as claims change. Confirm only a matching kernel answer. Retire the evidence after the last claim ends and the kernel confirms absence. |
| Stops | [THR-207](threats.md#thr-207) |
| Trade | Protects integrity. Spends nothing. |
| Where | [`engine/store/ban_records.zig`](../../engine/store/ban_records.zig) |
| What you see | After final release and confirmed absence, the evidence row is gone. A later ban on the same scope gets its own kernel confirmation. |
| Proven by | [`tests/proofs/enforcement-storage/released-owner-reacquisition.rb`](../../tests/proofs/enforcement-storage/released-owner-reacquisition.rb): 6 of 6 cases passed on 0.5.1-dev. |
| Not shown | Delivery of an earlier kernel reply after the final release and reacquisition. |

### CTL-029

| Field | Detail |
|---|---|
| What fail2zig does | Retire a source maintenance header after the source records and detection evidence that depend on it have drained. |
| Stops | [THR-215](threats.md#thr-215) |
| Trade | Protects availability, and spends some availability to do it. |
| Where | [`engine/store/record_cleanup.zig`](../../engine/store/record_cleanup.zig) |
| What you see | Orphan headers are reclaimed over successive turns. |
| Proven by | No repeatable script. Shown once on an earlier release: the number of stored rows levelled off under the workload tested. The run did not reach the maximum number of distinct entries. |

### CTL-059

| Field | Detail |
|---|---|
| What fail2zig does | Before using a state file the daemon checks that the directory and the file belong to its own uid with no access for group or others, takes an exclusive lock, and confirms the locked file is still the one the path names. New state files and backups are created owner-only. |
| Stops | [THR-200](threats.md#thr-200), [THR-212](threats.md#thr-212), [THR-220](threats.md#thr-220) |
| Trade | Protects integrity; spends availability. |
| Where | [`engine/config/paths.zig`](../../engine/config/paths.zig), [`engine/store/open.zig`](../../engine/store/open.zig), [`engine/store/load_repair_migration.zig`](../../engine/store/load_repair_migration.zig) |
| What you see | An unsafe state path, or a second writer, refuses the start before the file is used. |
| Proven by | [`tests/proofs/enforcement-storage/state-path-admission.rb`](../../tests/proofs/enforcement-storage/state-path-admission.rb): 9 of 9 cases passed on 0.5.1-dev. |
| Not shown | Swapping the file during the open. Inside a directory only its owner can write, that needs the owner's authority already. |
| Limits | The owning account can still edit its own state ([RSK-010](risks.md#rsk-010)). |

### CTL-060

| Field | Detail |
|---|---|
| What fail2zig does | Commit a detection's placements, claims, evidence and durable source progress in the deciding transaction. |
| Stops | [THR-202](threats.md#thr-202) |
| Trade | Protects integrity; spends availability. |
| Where | [`engine/store/ban_decision.zig`](../../engine/store/ban_decision.zig), [`engine/store/record_commit.zig`](../../engine/store/record_commit.zig) |
| What you see | Restart resumes from the committed record without duplicating its outcome. |
| Proven by | [`tests/proofs/enforcement-storage/receipt-checkpoint-restart.rb`](../../tests/proofs/enforcement-storage/receipt-checkpoint-restart.rb): 5 of 5 cases passed on 0.5.1-dev. |

### CTL-061

| Field | Detail |
|---|---|
| What fail2zig does | Validate canonical scopes, enum values, strike ranges and flag bits when reading placement and record rows. |
| Stops | [THR-203](threats.md#thr-203), [THR-373](threats.md#thr-373) |
| Trade | Protects integrity; spends availability. |
| Where | [`engine/store/ban_records.zig`](../../engine/store/ban_records.zig), [`engine/store/record_reads.zig`](../../engine/store/record_reads.zig) |
| What you see | An invalid stored placement fails reconstruction. Detecting an address whose strike-bearing record has an invalid strike or end reason fails the storage operation before placing a ban. |
| Proven by | [`tests/proofs/enforcement-storage/stored-scope-validation.rb`](../../tests/proofs/enforcement-storage/stored-scope-validation.rb): 11 of 11 cases passed on 0.5.1-dev. |
| Limits | Release 0.5.0 could use a closed record with an unknown end reason to assign the next strike. Version 0.5.1-dev refuses that record. A privileged state owner can still write internally consistent but false history ([RSK-010](risks.md#rsk-010)). |

### CTL-096

| Field | Detail |
|---|---|
| What fail2zig does | A stored source position is used only when each field has the SQLite storage type it was written with. Otherwise ingestion stops with `InvalidRecord` before the source moves. |
| Stops | [THR-204](threats.md#thr-204) |
| Trade | Protects integrity; spends availability. |
| Where | [`engine/store/source_positions.zig`](../../engine/store/source_positions.zig), [`docs/architecture.md`](../architecture.md) |
| What you see | The log names `InvalidRecord` and the source does not advance. |
| Proven by | [`tests/proofs/enforcement-storage/checkpoint-storage-class.rb`](../../tests/proofs/enforcement-storage/checkpoint-storage-class.rb): 2 of 2 cases passed on 0.5.1-dev. |
| Limits | Other tables rely on their schema constraints. |

### CTL-110

| Field | Detail |
|---|---|
| What fail2zig does | Limit retention of closed ban records and reclaim eligible records in bounded passes. |
| Stops | [THR-221](threats.md#thr-221), [THR-374](threats.md#thr-374) |
| Trade | Protects availability; spends confidentiality. |
| Where | [`engine/store/record_retention.zig`](../../engine/store/record_retention.zig), [`engine/ban/limits.zig`](../../engine/ban/limits.zig) |
| What you see | Used pages in fail2zig status level off under steady churn. |
| Proven by | [`tests/proofs/enforcement-storage/confirmed-history-retention.rb`](../../tests/proofs/enforcement-storage/confirmed-history-retention.rb): 3 of 3 cases passed on 0.5.1-dev. |
| Limits | The configured retention is a target. State pressure can shorten it. |

### CTL-124

| Field | Detail |
|---|---|
| What fail2zig does | A move from active to standing runs in a fixed order: the standing claim is made durable, the kernel is confirmed to hold the standing entry, and only then is the active ban retired; a replay after a kill converges on one standing placement with the strike count unchanged. |
| Stops | [THR-370](threats.md#thr-370) |
| Trade | Protects integrity. Spends nothing. |
| Where | [`engine/store/standing_move.zig`](../../engine/store/standing_move.zig), [`engine/runtime/standing_batch.zig`](../../engine/runtime/standing_batch.zig), [`engine/store/standing_work.zig`](../../engine/store/standing_work.zig) |
| What you see | The move is pending until the standing claim is published. A late publication can leave the gap recorded in [RSK-021](risks.md#rsk-021). |
| Proven by | [`tests/proofs/enforcement-storage/standing-move-order.rb`](../../tests/proofs/enforcement-storage/standing-move-order.rb): 5 of 5 cases passed on 0.5.1-dev. The proof exercised three crash points. |
| Not shown | The live move collected no traffic samples. Two early crash cases failed their combined checks. |
| Limits | A promotion can stay pending past the old active deadline ([RSK-021](risks.md#rsk-021)). |

### CTL-129

| Field | Detail |
|---|---|
| What fail2zig does | The daemon verifies a backup before conversion. Each page commits progress with its rows, including retained admin receipts. The upgrade removes the old history consumer with its tables and publishes carried standing bans before retiring obsolete active rules. |
| Stops | [THR-372](threats.md#thr-372) |
| Trade | Protects integrity; spends availability. |
| Where | [`engine/store/upgrade30_backup.zig`](../../engine/store/upgrade30_backup.zig), [`engine/store/upgrade30.zig`](../../engine/store/upgrade30.zig), [`engine/runtime/upgrade30.zig`](../../engine/runtime/upgrade30.zig), [`engine/runtime/upgrade30_kernel.zig`](../../engine/runtime/upgrade30_kernel.zig) |
| What you see | The startup log reports upgrade progress. Later starts resume the durable phase and cursor using the original instant. |
| Proven by | [`tests/proofs/supply-config-migration/schema29-upgrade.rb`](../../tests/proofs/supply-config-migration/schema29-upgrade.rb): 17 of 17 cases passed on 0.5.1-dev. Isolated runs retained the exact owners and cut instant across nine upgrade interruptions. A kill after the first receipt page preserved all 4,096 receipts and their backup. The obsolete history manifest and checkpoint were gone after restart. |
| Not shown | `tests/proofs/supply-config-migration/schema29-upgrade.rb` could not finish on the target. Its prepared fixture had different source paths from those recorded in the legacy state. |
| Limits | The first start needs backup disk space and waits for conversion. During the active chain refill on iptables, temporary bans are absent. |

### CTL-130

| Field | Detail |
|---|---|
| What fail2zig does | The staged upgrade check loads the new configuration and reads the state without contacting the daemon. It reports the preview and refuses an unsupported state before installation. |
| Stops | [THR-375](threats.md#thr-375) |
| Trade | Protects availability and integrity. Spends nothing. |
| Where | [`engine/cli/upgrade_check.zig`](../../engine/cli/upgrade_check.zig), [`engine/store/upgrade30_count.zig`](../../engine/store/upgrade30_count.zig), [`scripts/install.sh`](../../scripts/install.sh) |
| What you see | The command reports its verdict, class counts and blockers. An installer refusal leaves the running service available. |
| Proven by | [`tests/proofs/supply-config-migration/upgrade-check.rb`](../../tests/proofs/supply-config-migration/upgrade-check.rb): 4 of 4 cases passed on 0.5.1-dev. |
| Limits | The counts describe the state at the time of the check and may change before installation. |

### CTL-133

| Field | Detail |
|---|---|
| What fail2zig does | The check and daemon refuse schema-29 states above 16,384 temporary bans, including removals still owed. The refusal leaves the database and its rules intact and creates no backup. |
| Stops | [THR-389](threats.md#thr-389) |
| Trade | Protects integrity; spends availability. |
| Where | [`engine/daemon/daemon.zig`](../../engine/daemon/daemon.zig), [`engine/store/upgrade30_count.zig`](../../engine/store/upgrade30_count.zig), [`engine/cli/upgrade_check.zig`](../../engine/cli/upgrade_check.zig), [`engine/ban/limits.zig`](../../engine/ban/limits.zig) |
| What you see | The check and the start report the temporary count, limit and the remedy on 0.4.14. |
| Proven by | [`tests/proofs/supply-config-migration/active-cap-refusal.rb`](../../tests/proofs/supply-config-migration/active-cap-refusal.rb): 4 of 4 cases passed on 0.5.1-dev. Isolated runs started at 16,384 and refused 16,385 and 57,344 at both preview and start. The two refusals preserved the database and ruleset and created no backup. |
| Not shown | The indexed target script, `tests/proofs/supply-config-migration/active-cap-refusal.rb`, remains unverified. |
| Limits | The operator may need to keep running 0.4.14 until the temporary count falls ([RSK-031](risks.md#rsk-031)). |

## Controls at BND-006 Kernel firewall state shared with other tools

### CTL-001

| Field | Detail |
|---|---|
| What fail2zig does | An nftables ban counts as installed only after the kernel acknowledges the end of its atomic batch, with no error on any earlier operation in that batch. |
| Stops | [THR-232](threats.md#thr-232) |
| Trade | Protects integrity. Spends nothing. |
| Where | [`engine/firewall/netlink.zig`](../../engine/firewall/netlink.zig), [`engine/runtime/effect_dispatch.zig`](../../engine/runtime/effect_dispatch.zig) |
| What you see | A batch the kernel rejects is never recorded or reported as an installed ban. |
| Proven by | [`tests/proofs/enforcement-storage/nft-install-acknowledgement.rb`](../../tests/proofs/enforcement-storage/nft-install-acknowledgement.rb): 2 of 2 cases passed on 0.5.1-dev. A full kernel set rejected the second host. The daemon recorded no new acknowledgement or durable confirmation. |
| Not shown | The proof does not isolate a missing batch-end acknowledgement. |
| Limits | The acknowledgement describes the moment of commit. Another administrator can change the rules afterwards; the readback in [CTL-003](#ctl-003) is there to notice. |

### CTL-002

| Field | Detail |
|---|---|
| What fail2zig does | Reconcile recognized external changes. A foreign event on a standing object schedules a new set check. |
| Stops | [THR-233](threats.md#thr-233), [THR-376](threats.md#thr-376) |
| Trade | Protects integrity. Spends nothing. |
| Where | [`engine/runtime/standing_check.zig`](../../engine/runtime/standing_check.zig) |
| What you see | The view changes after recognized foreign element drift. |
| Proven by | [`tests/proofs/enforcement-storage/external-element-reconciliation.rb`](../../tests/proofs/enforcement-storage/external-element-reconciliation.rb): 3 of 3 cases passed on 0.5.1-dev. |
| Limits | Firewall changes made by another administrator can occur between confirmations. |

### CTL-003

| Field | Detail |
|---|---|
| What fail2zig does | Refresh active kernel evidence after event loss and periodically. Check each standing set's presence, probe and publication marker. |
| Stops | [THR-233](threats.md#thr-233), [THR-241](threats.md#thr-241), [THR-376](threats.md#thr-376) |
| Trade | Protects integrity; spends availability. |
| Where | [`engine/runtime/standing_check.zig`](../../engine/runtime/standing_check.zig) |
| What you see | A failed read leaves stale or uncertain protection until fresh evidence arrives. |
| Proven by | [`tests/proofs/enforcement-storage/firewall-readback-cadence.rb`](../../tests/proofs/enforcement-storage/firewall-readback-cadence.rb): 7 of 7 cases passed on 0.5.1-dev. |
| Limits | The standing check confirms a set as a whole. It cannot establish each member independently. |

### CTL-004

| Field | Detail |
|---|---|
| What fail2zig does | Suppress the inspector's acknowledged nftables echoes by socket port id, including echoes of standing batches. |
| Stops | [THR-235](threats.md#thr-235) |
| Trade | Protects integrity. Spends nothing. |
| Where | [`engine/firewall/inspection_nft_change.zig`](../../engine/firewall/inspection_nft_change.zig) |
| What you see | The batch's own echo does not introduce a foreign change. |
| Proven by | No repeatable script. Shown once on an earlier release: the daemon ignored echoes of its own firewall changes during a burst of bans. |

### CTL-005

| Field | Detail |
|---|---|
| What fail2zig does | Settle batches in groups. A stale answer cannot settle another revision of a placement. |
| Stops | [THR-232](threats.md#thr-232) |
| Trade | Protects integrity; spends availability. |
| Where | [`engine/store/ban_records.zig`](../../engine/store/ban_records.zig) |
| What you see | Unattributed changes require a refresh before publication. |
| Proven by | [`tests/proofs/enforcement-storage/settled-backend-burst.rb`](../../tests/proofs/enforcement-storage/settled-backend-burst.rb): 3 of 3 cases passed on 0.5.1-dev. |

### CTL-006

| Field | Detail |
|---|---|
| What fail2zig does | Close an expired placement after its deadline and confirmed kernel absence, then retire it from the active view. |
| Stops | [THR-237](threats.md#thr-237) |
| Trade | Protects integrity; spends availability. |
| Where | [`engine/runtime/effect_expiry.zig`](../../engine/runtime/effect_expiry.zig), [`engine/store/ban_records.zig`](../../engine/store/ban_records.zig) |
| What you see | An expired lease disappears from the confirmed view. |
| Proven by | [`tests/proofs/enforcement-storage/confirmed-expiry.rb`](../../tests/proofs/enforcement-storage/confirmed-expiry.rb): 8 of 8 cases passed on 0.5.1-dev. |
| Limits | Plain iptables has no kernel timeout and needs the daemon to finish expiry. |

### CTL-010

| Field | Detail |
|---|---|
| What fail2zig does | Serve active work before one expiry group of at most 64 per worker turn. |
| Stops | [THR-237](threats.md#thr-237) |
| Trade | Protects availability, and spends some availability to do it. |
| Where | [`engine/daemon/worker.zig`](../../engine/daemon/worker.zig), [`engine/runtime/effect_expiry.zig`](../../engine/runtime/effect_expiry.zig) |
| What you see | Prepared expiries reach settlement alongside live installs. |
| Proven by | [`tests/proofs/enforcement-storage/expiry-with-live-work.rb`](../../tests/proofs/enforcement-storage/expiry-with-live-work.rb): 3 of 3 cases passed on 0.5.1-dev. |
| Limits | The worker turn is bounded by a count, and wall-clock latency depends on the backend. |

### CTL-062

| Field | Detail |
|---|---|
| What fail2zig does | Inspect the firewall installation's owned structure, including its standing chain, set layout and jump, before using it. |
| Stops | [THR-230](threats.md#thr-230) |
| Trade | Protects integrity; spends availability. |
| Where | [`engine/firewall/standing.zig`](../../engine/firewall/standing.zig), [`engine/firewall/inspection.zig`](../../engine/firewall/inspection.zig) |
| What you see | The daemon refuses enforcing startup over a foreign nftables table or a partial standing installation missing its jump. The kernel objects remain in place. |
| Proven by | [`tests/proofs/enforcement-storage/nft-installation-admission.rb`](../../tests/proofs/enforcement-storage/nft-installation-admission.rb): 12 of 12 cases passed on 0.5.1-dev. |

### CTL-063

| Field | Detail |
|---|---|
| What fail2zig does | Report foreign nftables changes in the owned firewall. On tool backends a foreign standing or ignore member can remain until a rebuild. |
| Stops | [THR-236](threats.md#thr-236), [THR-379](threats.md#thr-379) |
| Trade | Protects integrity; spends availability. |
| Where | [`engine/runtime/standing_check.zig`](../../engine/runtime/standing_check.zig), [`engine/runtime/standing_build.zig`](../../engine/runtime/standing_build.zig) |
| What you see | Protection degrades until the foreign element leaves. |
| Proven by | [`tests/proofs/enforcement-storage/foreign-firewall-membership.rb`](../../tests/proofs/enforcement-storage/foreign-firewall-membership.rb): 6 of 6 cases passed on 0.5.1-dev. |

### CTL-087

| Field | Detail |
|---|---|
| What fail2zig does | Scope firewall operations to installation-owned objects, including the standing chain and sets. |
| Stops | [THR-231](threats.md#thr-231) |
| Trade | Protects integrity. Spends nothing. |
| Where | [`engine/firewall/standing.zig`](../../engine/firewall/standing.zig), [`engine/firewall/nftables.zig`](../../engine/firewall/nftables.zig) |
| What you see | Foreign-family events leave status, ban count and ban list unchanged. |
| Proven by | [`tests/proofs/enforcement-storage/nftables-family-ownership.rb`](../../tests/proofs/enforcement-storage/nftables-family-ownership.rb): 8 of 8 cases passed on 0.5.1-dev. |

### CTL-102

| Field | Detail |
|---|---|
| What fail2zig does | Report the freshness of kernel evidence. Standing confirmation is per set and an absent or stale set queues recovery. |
| Stops | [THR-234](threats.md#thr-234), [THR-376](threats.md#thr-376) |
| Trade | Protects integrity and availability. Spends nothing. |
| Where | [`engine/runtime/standing_check.zig`](../../engine/runtime/standing_check.zig) |
| What you see | Status leaves fresh, shows protection unknown with InstallationLost, then active with confirmed counts rising; the journal logs the loss and the re-install. |
| Proven by | [`tests/proofs/enforcement-storage/firewall-table-recovery.rb`](../../tests/proofs/enforcement-storage/firewall-table-recovery.rb): 8 of 8 cases passed on 0.5.1-dev. |
| Limits | Set confirmation applies to the set as a whole, and kernel state can change afterwards. |

### CTL-112

| Field | Detail |
|---|---|
| What fail2zig does | Keep finite wall-clock deadlines through stop and restart. At the schema-29 upgrade cut only bans with more than seven days left, once, from the durable upgrade instant. |
| Stops | [THR-354](threats.md#thr-354) |
| Trade | Protects integrity and availability. Spends nothing. |
| Where | [`engine/runtime/effect_expiry.zig`](../../engine/runtime/effect_expiry.zig), [`engine/runtime/effect_stop.zig`](../../engine/runtime/effect_stop.zig), [`engine/store/upgrade30_owners.zig`](../../engine/store/upgrade30_owners.zig) |
| What you see | fail2zig list --output json shows the same expiry_us before and after a restart. With the daemon running, each backend releases the address at the original deadline. |
| Proven by | [`tests/proofs/enforcement-storage/ban-deadline-restart.rb`](../../tests/proofs/enforcement-storage/ban-deadline-restart.rb): 13 of 13 cases passed on 0.5.1-dev. |
| Limits | While the daemon is stopped, an iptables rule has no kernel timeout ([RSK-018](risks.md#rsk-018)). |

### CTL-116

| Field | Detail |
|---|---|
| What fail2zig does | Refuse to start when the required backend capability is unavailable. On plain iptables without usable ipset, a standing requirement also blocks upgrade. |
| Stops | [THR-356](threats.md#thr-356), [THR-357](threats.md#thr-357) |
| Trade | Protects integrity; spends availability. |
| Where | [`engine/daemon/daemon.zig`](../../engine/daemon/daemon.zig), [`engine/cli/upgrade_check.zig`](../../engine/cli/upgrade_check.zig) |
| What you see | Exit 1 names the unusable backend. With log-only configured, status reports degraded protection. |
| Proven by | [`tests/proofs/supply-config-migration/backend-admission-policy.rb`](../../tests/proofs/supply-config-migration/backend-admission-policy.rb): 10 of 10 cases passed on 0.5.1-dev. |
| Limits | The selected iptables backend needs ipset for standing protection. |

### CTL-120

| Field | Detail |
|---|---|
| What fail2zig does | Send covered traffic through the active rules and the standing chain for its address family. Return global ignore matches before standing drops. |
| Stops | [THR-362](threats.md#thr-362) |
| Trade | Protects integrity. Spends nothing. |
| Where | [`engine/firewall/standing.zig`](../../engine/firewall/standing.zig), [`engine/runtime/standing_ignore.zig`](../../engine/runtime/standing_ignore.zig) |
| What you see | From a banned source address, a TCP connect to a listener in the daemon's namespace gets no answer; after unban it connects. |
| Proven by | [`tests/proofs/enforcement-storage/traffic-enforcement.rb`](../../tests/proofs/enforcement-storage/traffic-enforcement.rb): 49 of 49 cases passed on 0.5.1-dev. |

### CTL-128

| Field | Detail |
|---|---|
| What fail2zig does | The storage worker takes its work in a fixed order each turn: active work first, then one group of at most 64 expiries, one list chunk, and one standing batch of at most 4,096 elements. No transaction is held between chunks or batches. |
| Stops | [THR-382](threats.md#thr-382) |
| Trade | Protects availability, and spends some availability to do it. |
| Where | [`engine/daemon/worker.zig`](../../engine/daemon/worker.zig), [`engine/daemon/admin_list.zig`](../../engine/daemon/admin_list.zig), [`engine/runtime/standing_batch.zig`](../../engine/runtime/standing_batch.zig), [`engine/ban/limits.zig`](../../engine/ban/limits.zig) |
| What you see | An active request can be serviced between standing batches and list chunks. |
| Proven by | [`tests/proofs/enforcement-storage/list-worker-order.rb`](../../tests/proofs/enforcement-storage/list-worker-order.rb): 2 of 2 cases passed on 0.5.1-dev. The SQLite writer was free between list chunks. Five operator bans reached the kernel during a 100,000-entry upload. |
| Not shown | Runtime evidence for the exact expiry and standing batch limits and their order within a turn remains open. Source inspection confirms those limits and the order. |
| Limits | A turn bounds the number of rows or elements. Operation time depends on the backend. |

### CTL-131

| Field | Detail |
|---|---|
| What fail2zig does | The daemon checks a changing marker when confirming its standing sets and reloads those it finds stale. |
| Stops | [THR-378](threats.md#thr-378) |
| Trade | Protects integrity; spends availability. |
| Where | [`engine/runtime/standing_check.zig`](../../engine/runtime/standing_check.zig), [`engine/runtime/standing_build.zig`](../../engine/runtime/standing_build.zig), [`engine/ban/marker.zig`](../../engine/ban/marker.zig) |
| What you see | A stale marker clears confirmation until the rebuild removes stale elements. After an ordinary restart the idle-set flush rotates the marker and the kernel agrees with the stored token. Missing table ownership returns ForeignState before the socket opens and preserves the rules and database. |
| Proven by | [`tests/proofs/enforcement-storage/standing-stale-copy.rb`](../../tests/proofs/enforcement-storage/standing-stale-copy.rb): 12 of 12 cases passed on 0.5.1-dev. The proof restored an older copy eight times. |
| Not shown | Three unchanged restarts advanced the marker. One restore at startup returned Incomplete. Traffic before confirmation remains unverified. |
| Limits | The standing set assurance is limited to the set as a whole. Keep standing sets out of saved firewall state. |

## Controls at BND-007 The journal

### CTL-038

| Field | Detail |
|---|---|
| What fail2zig does | A journal entry counts toward a ban only when its trusted fields show this machine's id, uid 0, the syslog transport and an executable on the jail's list. |
| Stops | [THR-020](threats.md#thr-020), [THR-021](threats.md#thr-021) |
| Trade | Protects integrity; spends availability. |
| Where | [`engine/source/journal_origin.zig`](../../engine/source/journal_origin.zig), [`engine/source/journal_transport.zig`](../../engine/source/journal_transport.zig), [`engine/detect/journal_detector.zig`](../../engine/detect/journal_detector.zig), [`engine/detect/consumer_coordinator.zig`](../../engine/detect/consumer_coordinator.zig) |
| What you see | An entry from any other origin is recorded with an origin disposition and is never a ban candidate. |
| Proven by | [`tests/proofs/ingestion-detection/journal-origin.rb`](../../tests/proofs/ingestion-detection/journal-origin.rb): 3 of 3 cases passed on 0.5.1-dev. Three sshd-shaped failure lines written by another program under the sshd tag made no decision; three real failed logins written by sshd made one. |
| Limits | Depends on the journal's own trusted fields and a stable machine id ([ASM-007](guarantees.md#asm-007)). |

### CTL-039

| Field | Detail |
|---|---|
| What fail2zig does | The journal reader caps what it takes from `journalctl` per turn, gives each run one deadline and kills it on timeout, and discards its error output while counting it. A failed run is retried after 1 to 30 seconds, and the source pauses after 12 failures. Empty polls are at least one second apart. |
| Stops | [THR-023](threats.md#thr-023) |
| Trade | Protects availability; spends integrity. |
| Where | [`engine/source/journal_transport.zig`](../../engine/source/journal_transport.zig), [`engine/source/journal_session.zig`](../../engine/source/journal_session.zig) |
| What you see | A timed-out run reports `JournalTimeout` and the source recovers. `source_stderr_present` and a warning, at most one a minute, show when `journalctl` wrote errors. |
| Proven by | [`tests/proofs/ingestion-detection/journal-empty-poll-floor.rb`](../../tests/proofs/ingestion-detection/journal-empty-poll-floor.rb): 6 of 6 cases passed on 0.5.1-dev. |
| Limits | The delay other jails see during a journal flood is bounded by the run deadline and not measured. A `journalctl` that exits 0 while printing errors is reported and still accepted. |

## Controls at BND-008 Watched log paths

### CTL-040

| Field | Detail |
|---|---|
| What fail2zig does | A file source compares the file's identity, size and first bytes with its stored position. On truncation or replacement with unread bytes it pauses, or under `on_truncation = restart` reads again and records a loss event. |
| Stops | [THR-031](threats.md#thr-031) |
| Trade | Protects integrity; spends availability. |
| Where | [`engine/source/durable_file_source.zig`](../../engine/source/durable_file_source.zig), [`engine/source/file_session.zig`](../../engine/source/file_session.zig) |
| What you see | Status shows the pause with its cause, or the recorded loss event. |
| Proven by | [`tests/proofs/ingestion-detection/file-source-continuity.rb`](../../tests/proofs/ingestion-detection/file-source-continuity.rb): 5 of 5 cases passed on 0.5.1-dev. |
| Limits | A file truncated and regrown past the stored offset with the same first bytes reads as growth; that cannot be told apart without authenticating content. |

### CTL-041

| Field | Detail |
|---|---|
| What fail2zig does | Restrict matched cause detail to administrative readers. |
| Stops | [THR-033](threats.md#thr-033) |
| Trade | Protects confidentiality. Spends nothing. |
| Where | [`engine/daemon/query_bans.zig`](../../engine/daemon/query_bans.zig), [`engine/net/ipc_auth.zig`](../../engine/net/ipc_auth.zig) |
| What you see | A monitoring peer is refused before reading detail. An authorized administrator may see a retained matching line. |
| Proven by | [`tests/proofs/ingestion-detection/matched-text-access.rb`](../../tests/proofs/ingestion-detection/matched-text-access.rb): 6 of 6 cases passed on 0.5.1-dev. |

### CTL-042

| Field | Detail |
|---|---|
| What fail2zig does | Glob discovery walks a bounded number of directory entries per turn and pauses the source at 65,536 entries or depth 16. A jail reads at most 8 files at once: attached files keep their slots, free slots fill in path order, the rest are reported as limited, and a file read to its end and quiet for 5 minutes gives up its slot when others wait. |
| Stops | [THR-035](threats.md#thr-035) |
| Trade | Protects availability, and spends some availability to do it. |
| Where | [`engine/source/file_discovery.zig`](../../engine/source/file_discovery.zig), [`engine/source/file_set.zig`](../../engine/source/file_set.zig) |
| What you see | Status shows `SourceLimit` and `unread_files`, with a warning at most once a minute. |
| Proven by | [`tests/proofs/ingestion-detection/file-source-slots.rb`](../../tests/proofs/ingestion-detection/file-source-slots.rb): 4 of 4 cases passed on 0.5.1-dev. |
| Not shown | The 65,536-entry and depth-16 refusals and the per-turn bound. The directory tree is chosen by the root-owned configuration, not by an attacker. |
| Limits | A jail with more than 8 actively written files reads 8 at a time. A released file's stored position keeps it from being read twice. |

### CTL-084

| Field | Detail |
|---|---|
| What fail2zig does | A watched log is opened inside its checked directory without following a symbolic link at its final component, and a log or log directory any user can write is refused. The refused source pauses while other jails keep reading. |
| Stops | [THR-030](threats.md#thr-030), [THR-034](threats.md#thr-034) |
| Trade | Protects confidentiality; spends availability. |
| Where | [`engine/source/durable_file_source.zig`](../../engine/source/durable_file_source.zig), [`docs/guides/log-lifecycle.md`](../guides/log-lifecycle.md) |
| What you see | `fail2zig jails` shows the source paused with cause `LogPathSymlink` or `LogPathWritableByOthers`. |
| Proven by | [`tests/proofs/ingestion-detection/log-path-trust.rb`](../../tests/proofs/ingestion-detection/log-path-trust.rb): 9 of 9 cases passed on 0.5.1-dev. |
| Limits | The log's own owner and group can still write what it says ([RSK-008](risks.md#rsk-008)). Symbolic links in directories above the log are followed. |

### CTL-101

| Field | Detail |
|---|---|
| What fail2zig does | A watched log whose first bytes change under the same inode is read again from the start, with a recorded loss event, when the jail sets `on_truncation = restart`. Under the default `refuse` it pauses, and status names the detected reason (`truncated`, `prefix_changed` or `replaced`). |
| Stops | [THR-036](threats.md#thr-036), [THR-038](threats.md#thr-038) |
| Trade | Protects integrity and availability. Spends nothing. |
| Where | [`engine/source/durable_file_source.zig`](../../engine/source/durable_file_source.zig), [`engine/source/file_session.zig`](../../engine/source/file_session.zig), [`engine/daemon/publish.zig`](../../engine/daemon/publish.zig), [`engine/daemon/query_status.zig`](../../engine/daemon/query_status.zig), [`client/format/status_sources.zig`](../../client/format/status_sources.zig) |
| What you see | Under `restart`, a loss event in status. Under `refuse`, a paused source reading `ResumeLost: prefix_changed`. |
| Proven by | [`tests/proofs/ingestion-detection/restart-on-prefix-change.rb`](../../tests/proofs/ingestion-detection/restart-on-prefix-change.rb): 2 of 2 cases passed on 0.5.1-dev. |
| Limits | Under `refuse` the source stays paused until the operator acts. |

## Controls at BND-009 DNS answers

### CTL-043

| Field | Detail |
|---|---|
| What fail2zig does | A DNS reply is used only if it comes from the configured server's address and port, matches the query id and question, and belongs to the request still waiting for it. |
| Stops | [THR-040](threats.md#thr-040) |
| Trade | Protects integrity; spends availability. |
| Where | [`engine/detect/dns.zig`](../../engine/detect/dns.zig), [`engine/runtime/consumer_runtime.zig`](../../engine/runtime/consumer_runtime.zig) |
| What you see | A reply from the wrong sender or for the wrong question leaves the lookup unresolved. |
| Proven by | [`tests/proofs/ingestion-detection/dns-reply-identity.rb`](../../tests/proofs/ingestion-detection/dns-reply-identity.rb): 6 of 6 cases passed on 0.5.1-dev. |
| Not shown | Ownership of a reply when a request in flight is replaced. A wrong owner yields a skipped lookup, not a ban. |
| Limits | A reply from the configured server, or forged on the path to it, can still be false ([RSK-017](risks.md#rsk-017)). |

### CTL-044

| Field | Detail |
|---|---|
| What fail2zig does | DNS replies and requests are bounded in message size, record count, alias depth, parsing work and elapsed time. An answer that can never be used (over a bound, malformed or with a zero TTL) ends the lookup at once: the line is skipped with a warning and no ban. |
| Stops | [THR-045](threats.md#thr-045), [THR-360](threats.md#thr-360) |
| Trade | Protects availability, and spends some availability to do it. |
| Where | [`engine/detect/dns.zig`](../../engine/detect/dns.zig), [`engine/runtime/consumer_runtime.zig`](../../engine/runtime/consumer_runtime.zig) |
| What you see | An invalid or oversized reply gives an unresolved result and a warning. |
| Proven by | [`tests/proofs/ingestion-detection/dns-request-bounds.rb`](../../tests/proofs/ingestion-detection/dns-request-bounds.rb): 3 of 3 cases passed on 0.5.1-dev. |
| Not shown | Limits other than the address width and a silent resolver. Fuzzing of the DNS reply parser is planned and not in place. |
| Limits | One request at a time per resolver. |

### CTL-105

| Field | Detail |
|---|---|
| What fail2zig does | A custom rule's host-name subject gets one lookup (4 seconds, one retry) and never holds its jail: without a definite answer the line is skipped with no ban, the failure is cached for 300 seconds and a rate-limited warning is logged. A host-name exclusion holds its line while the resolver fails transiently, and status shows the wait, its cause and its age. |
| Stops | [THR-043](threats.md#thr-043), [THR-360](threats.md#thr-360) |
| Trade | Protects availability; spends integrity. |
| Where | [`engine/runtime/consumer_runtime.zig`](../../engine/runtime/consumer_runtime.zig), [`engine/daemon/worker.zig`](../../engine/daemon/worker.zig), [`engine/daemon/query_status.zig`](../../engine/daemon/query_status.zig), [`engine/daemon/command.zig`](../../engine/daemon/command.zig), [`client/format/status_sources.zig`](../../client/format/status_sources.zig), [`client/format/jails.zig`](../../client/format/jails.zig) |
| What you see | `fail2zig status` shows `Waiting: <jail> <path> (DnsUnresolved: <cause>, held <age>)`; JSON carries `resolver_cause` and `held_ms`. |
| Proven by | [`tests/proofs/ingestion-detection/dns-hold-status.rb`](../../tests/proofs/ingestion-detection/dns-hold-status.rb): 6 of 6 cases passed on 0.5.1-dev. |
| Not shown | Cache expiry at exactly 300 seconds and the warning cadence. |
| Limits | A line whose host-name subject does not resolve is not banned. Each distinct dead name can delay its jail by up to 4 seconds. The failure cache is lost on restart. An exclusion hold has no deadline ([RSK-007](risks.md#rsk-007)). |

## Controls at BND-010 The client and the operator's terminal

### CTL-053

| Field | Detail |
|---|---|
| What fail2zig does | The client escapes control characters and bidirectional marks in matched log lines in its table and plain output. |
| Stops | [THR-142](threats.md#thr-142) |
| Trade | Protects integrity. Spends nothing. |
| Where | [`client/format/list.zig`](../../client/format/list.zig), [`client/format/history.zig`](../../client/format/history.zig), [`client/format/shared.zig`](../../client/format/shared.zig) |
| What you see | A control character shows as a visible escape. |
| Proven by | [`tests/proofs/operator-surfaces/retained-text-terminal-escaping.rb`](../../tests/proofs/operator-surfaces/retained-text-terminal-escaping.rb): 3 of 3 cases passed on 0.5.1-dev. |
| Limits | JSON output carries the text as JSON strings. Configuration and error text is covered by [CTL-089](#ctl-089). |

### CTL-054

| Field | Detail |
|---|---|
| What fail2zig does | Apply the client lockout check to permanent bans, promotion and each entry during the first pass of a list load. |
| Stops | [THR-148](threats.md#thr-148), [THR-363](threats.md#thr-363) |
| Trade | Protects integrity; spends availability. |
| Where | [`client/blocklist_load.zig`](../../client/blocklist_load.zig), [`client/guard.zig`](../../client/guard.zig) |
| What you see | A recognized protected address or covering network produces a local refusal. |
| Proven by | [`tests/proofs/operator-surfaces/preconnect-ban-protection.rb`](../../tests/proofs/operator-surfaces/preconnect-ban-protection.rb): 19 of 19 cases passed on 0.5.1-dev. |

### CTL-055

| Field | Detail |
|---|---|
| What fail2zig does | The client checks the length a reply announces against its 1 MiB maximum before allocating memory for it. |
| Stops | [THR-149](threats.md#thr-149) |
| Trade | Protects availability, and spends some availability to do it. |
| Where | [`shared/protocol.zig`](../../shared/protocol.zig), [`client/socket.zig`](../../client/socket.zig) |
| What you see | An oversized reply is rejected before its body is read. |
| Proven by | [`tests/proofs/operator-surfaces/client-reply-size.rb`](../../tests/proofs/operator-surfaces/client-reply-size.rb): 2 of 2 cases passed on 0.5.1-dev. |
| Not shown | Decoding of a body of exactly 1 MiB. Fuzzing of the reply reader is planned and not in place. |
| Limits | A per-frame limit does not authenticate the sender ([CTL-082](#ctl-082)) or bound elapsed time ([CTL-108](#ctl-108)). |

### CTL-082

| Field | Detail |
|---|---|
| What fail2zig does | The client sends nothing until the socket is not a symbolic link, its directory is owned by root or the socket's owner and writable by no one else, and the listener's kernel credentials are the socket owner's or root's. |
| Stops | [THR-140](threats.md#thr-140), [THR-144](threats.md#thr-144) |
| Trade | Protects confidentiality; spends availability. |
| Where | [`client/socket.zig`](../../client/socket.zig) |
| What you see | The client prints `refusing socket <path>: <reason>` and sends no request. |
| Proven by | [`tests/proofs/operator-surfaces/client-socket-identity.rb`](../../tests/proofs/operator-surfaces/client-socket-identity.rb): 7 of 7 cases passed on 0.5.1-dev. |
| Limits | Only the socket's immediate directory is checked. An operator who points `--socket` into a directory another user owns accepts that user's listener. |

### CTL-089

| Field | Detail |
|---|---|
| What fail2zig does | The client escapes text supplied by the daemon and the configuration for the terminal in table and plain output, and encodes it as JSON strings in JSON output. |
| Stops | [THR-141](threats.md#thr-141) |
| Trade | Protects integrity. Spends nothing. |
| Where | [`client/format/errors.zig`](../../client/format/errors.zig), [`client/format/shared.zig`](../../client/format/shared.zig), [`client/format/config.zig`](../../client/format/config.zig) |
| What you see | Control bytes print as escapes such as `\x1B` and `\n`; JSON output stays valid. |
| Proven by | [`tests/proofs/operator-surfaces/client-output-escaping.rb`](../../tests/proofs/operator-surfaces/client-output-escaping.rb): 5 of 5 cases passed on 0.5.1-dev. |
| Limits | Plain output shows a literal backslash doubled, which a script parsing plain output must expect. |

### CTL-104

| Field | Detail |
|---|---|
| What fail2zig does | Handle incomplete discovery of local addresses in the client lockout check, including permanent bans, promotion and list loads. |
| Stops | [THR-147](threats.md#thr-147), [THR-363](threats.md#thr-363) |
| Trade | Protects availability, and spends some availability to do it. |
| Where | [`client/guard.zig`](../../client/guard.zig), [`client/blocklist_load.zig`](../../client/blocklist_load.zig) |
| What you see | The client prints the refusal with its cause and exits 1. |
| Proven by | [`tests/proofs/operator-surfaces/client-guard-discovery.rb`](../../tests/proofs/operator-surfaces/client-guard-discovery.rb): 8 of 8 cases passed on 0.5.1-dev. |

### CTL-108

| Field | Detail |
|---|---|
| What fail2zig does | Each client request has one elapsed deadline taken at connect. Every send and receive is armed with the time left, so a peer that keeps sending slowly cannot hold a command past its timeout. |
| Stops | [THR-145](threats.md#thr-145) |
| Trade | Protects availability. Spends nothing. |
| Where | [`client/socket.zig`](../../client/socket.zig) |
| What you see | The client exits 3 with `Daemon did not respond within <timeout>ms`. |
| Proven by | [`tests/proofs/operator-surfaces/client-deadline.rb`](../../tests/proofs/operator-surfaces/client-deadline.rb): 1 of 1 case passed on 0.5.1-dev. |
| Limits | Each page of a list or status command gets the full timeout. |

## Controls at BND-011 A fail2ban installation read by the migration tools

### CTL-077

| Field | Detail |
|---|---|
| What fail2zig does | Migration opens the fail2ban database read-only and copies it into an owner-only snapshot of bounded size in a checked private staging directory. |
| Stops | [THR-345](threats.md#thr-345), [THR-346](threats.md#thr-346) |
| Trade | Protects confidentiality; spends availability. |
| Where | [`engine/migration/sqlite_snapshot.zig`](../../engine/migration/sqlite_snapshot.zig), [`engine/config/fail2ban.zig`](../../engine/config/fail2ban.zig) |
| What you see | Planning refuses an unsafe staging directory or an unsupported source schema. |
| Proven by | [`tests/proofs/supply-config-migration/migration-snapshot-privacy.rb`](../../tests/proofs/supply-config-migration/migration-snapshot-privacy.rb): 4 of 4 cases passed on 0.5.1-dev. |
| Not shown | The copy under size or work pressure. |
| Limits | Output the caller redirects is the caller's to protect. |

### CTL-078

| Field | Detail |
|---|---|
| What fail2zig does | A migration plan's content and the fingerprints of the files it covers are validated. A resumed run must use the same plan, and each completed step is recorded. |
| Stops | [THR-353](threats.md#thr-353), [THR-344](threats.md#thr-344) |
| Trade | Protects integrity; spends availability. |
| Where | [`engine/migration/plan.zig`](../../engine/migration/plan.zig), [`engine/migration/journal.zig`](../../engine/migration/journal.zig), [`engine/cli/migrate_cutover.zig`](../../engine/cli/migrate_cutover.zig) |
| What you see | A different plan on a resumed run, or a covered file that changed, stops the run. |
| Proven by | [`tests/proofs/supply-config-migration/migration-plan-fingerprints.rb`](../../tests/proofs/supply-config-migration/migration-plan-fingerprints.rb): 8 of 8 cases passed on 0.5.1-dev. |
| Limits | An unkeyed digest cannot prevent a writer from replacing the plan; [CTL-081](#ctl-081) restricts who can write it. On 0.5.0, take a fresh snapshot and plan after stopping the source. Resuming can import the earlier recovery point after a source change. Version 0.5.1-dev checks the stopped source again before staging. |

### CTL-079

| Field | Detail |
|---|---|
| What fail2zig does | Separate import staging and activation. Activation converts admitted permanent imports to standing and finite imports to active placements. |
| Stops | [THR-348](threats.md#thr-348), [THR-347](threats.md#thr-347) |
| Trade | Protects integrity; spends availability. |
| Where | [`engine/store/migration.zig`](../../engine/store/migration.zig), [`engine/daemon/admin_migration.zig`](../../engine/daemon/admin_migration.zig) |
| What you see | A staged owner has no live effect until the run is activated. |
| Proven by | [`tests/proofs/supply-config-migration/migration-activation-gate.rb`](../../tests/proofs/supply-config-migration/migration-activation-gate.rb): 6 of 6 cases passed on 0.5.1-dev. Isolated runs confirmed activation of staged imports and refusal of an over-capacity import before any placement or activation was written. |
| Not shown | The indexed target fixture encountered the source-writer guard. Its full run remains open. |
| Limits | The separate staging and activation steps use the current destination exclusions and available capacity. |

### CTL-080

| Field | Detail |
|---|---|
| What fail2zig does | Retire the import run's own active and standing claims on rollback, leaving independently owned claims intact. |
| Stops | [THR-348](threats.md#thr-348) |
| Trade | Protects integrity; spends availability. |
| Where | [`engine/store/migration.zig`](../../engine/store/migration.zig) |
| What you see | Rollback keeps a superseding owner and withdraws an eligible run-owned claim. |
| Proven by | [`tests/proofs/supply-config-migration/migration-rollback-confirmation.rb`](../../tests/proofs/supply-config-migration/migration-rollback-confirmation.rb): 6 of 6 cases passed on 0.5.1-dev. |
| Not shown | The proof uses a disposable source socket and process. It checks destination ownership during rollback. Enforcement by a live source service is outside this proof. |

### CTL-081

| Field | Detail |
|---|---|
| What fail2zig does | Migration reads a plan only from a regular file owned by its reader or root that no one else can write, and stages imports from the recovery copy whose hash matched the plan. |
| Stops | [THR-340](threats.md#thr-340), [THR-349](threats.md#thr-349) |
| Trade | Protects integrity; spends availability. |
| Where | [`engine/migration/plan.zig`](../../engine/migration/plan.zig), [`engine/cli/migrate_cutover.zig`](../../engine/cli/migrate_cutover.zig), [`docs/guides/migration-from-fail2ban.md`](../guides/migration-from-fail2ban.md) |
| What you see | `migrate` commands print `PlanFileUnsafe` or `NotRegularFile` and stop before reading the plan. |
| Proven by | [`tests/proofs/supply-config-migration/plan-file-ownership.rb`](../../tests/proofs/supply-config-migration/plan-file-ownership.rb): 6 of 6 cases passed on 0.5.1-dev. |
| Limits | The continuity check rereads the snapshot after it was hashed, and a resumed cutover does not rehash the recovery copy. Both files sit in a staging directory only the migrating account can enter. |

### CTL-099

| Field | Detail |
|---|---|
| What fail2zig does | Apply the destination jail's effective exclusions before activating imported finite or permanent placements. |
| Stops | [THR-342](threats.md#thr-342) |
| Trade | Protects availability. Spends nothing. |
| Where | [`engine/store/migration.zig`](../../engine/store/migration.zig), [`engine/daemon/admin_migration.zig`](../../engine/daemon/admin_migration.zig) |
| What you see | Skipped imports create no ban. The cutover report and migrate status give the total skipped, list addresses with reasons, and count any details omitted at the report limit. |
| Proven by | [`tests/proofs/supply-config-migration/migration-exclusions.rb`](../../tests/proofs/supply-config-migration/migration-exclusions.rb): 9 of 9 cases passed on 0.5.1-dev. |

### CTL-103

| Field | Detail |
|---|---|
| What fail2zig does | Migration fingerprints every filter and action its plan classified, files that do not exist included, and refuses cutover when any of them changed, appeared or disappeared since planning. It reads only regular configuration files, from the descriptor it checked, within fixed size bounds. |
| Stops | [THR-341](threats.md#thr-341), [THR-352](threats.md#thr-352) |
| Trade | Protects integrity and availability, and spends some availability to do it. |
| Where | [`engine/migration/inspect.zig`](../../engine/migration/inspect.zig), [`engine/migration/plan.zig`](../../engine/migration/plan.zig), [`engine/cli/migrate_cutover.zig`](../../engine/cli/migrate_cutover.zig) |
| What you see | `migrate cutover` prints `plan drifted: filter-changed:<name>` and asks for a new plan. |
| Proven by | [`tests/proofs/supply-config-migration/migration-input-drift.rb`](../../tests/proofs/supply-config-migration/migration-input-drift.rb): 4 of 4 cases passed on 0.5.1-dev. |
| Limits | A plan in an earlier plan format can finish status and rollback and must be made again before cutover. |

### CTL-111

| Field | Detail |
|---|---|
| What fail2zig does | A migration rollback records the restored database's SHA-256 in staging before the original is moved aside, and syncs every staging file and its directory. A rerun completes an interrupted swap only when the fail2ban database matches that record; any other changed database stays failed. A lookup or record that fails for another reason ends the run as a retryable failure with nothing moved. |
| Stops | [THR-351](threats.md#thr-351) |
| Trade | Protects integrity and availability. Spends nothing. |
| Where | [`engine/cli/migrate_cutover.zig`](../../engine/cli/migrate_cutover.zig) |
| What you see | A rerun after an interrupted swap reports that the source already holds the restored database and completes. |
| Proven by | [`tests/proofs/supply-config-migration/rollback-resume.rb`](../../tests/proofs/supply-config-migration/rollback-resume.rb): 9 of 9 cases passed on 0.5.1-dev. |
| Limits | A fail2ban database changed by hand between the interrupted swap and the rerun needs the operator. |

## Controls at BND-012 The release channel and the installer

### CTL-018

| Field | Detail |
|---|---|
| What fail2zig does | With a custom state or socket path, the daemon, the client, the migration tool and the installer report the path and the systemd permission it needs. |
| Stops | [THR-313](threats.md#thr-313) |
| Trade | Protects availability, and spends some availability to do it. |
| Where | [`engine/main.zig`](../../engine/main.zig), [`client/main.zig`](../../client/main.zig), [`engine/cli/migrate.zig`](../../engine/cli/migrate.zig), [`engine/daemon/daemon.zig`](../../engine/daemon/daemon.zig), [`scripts/install.sh`](../../scripts/install.sh) |
| What you see | The operator sees the custom path and the grant it requires. |
| Proven by | [`tests/proofs/supply-config-migration/installer-custom-runtime-paths.rb`](../../tests/proofs/supply-config-migration/installer-custom-runtime-paths.rb): 3 of 3 cases passed on 0.5.1-dev. |
| Limits | The operator must apply the grant; the installer does not widen the unit. |

### CTL-031

| Field | Detail |
|---|---|
| What fail2zig does | A release is published only by a merge to the main branch whose version has no tag. The release workflow builds both targets from a clean cache, runs the contract tests against the x86_64 executable it is about to publish, checks the package contents and attests every artifact. |
| Stops | [THR-300](threats.md#thr-300), [THR-301](threats.md#thr-301), [THR-304](threats.md#thr-304) |
| Trade | Protects integrity; spends availability. |
| Where | [`.github/workflows/release.yml`](../../.github/workflows/release.yml), [`.github/scripts/release.py`](../../.github/scripts/release.py), [`.github/scripts/ci.py`](../../.github/scripts/ci.py), [`scripts/install.sh`](../../scripts/install.sh), [`README.md`](../../README.md), [`docs/operations/releases.md`](../operations/releases.md) |
| What you see | The release run builds, tests and attests the same bytes it publishes, and its tag points at the merged commit. |
| Proven by | The [0.5.0 release run](https://github.com/ul0gic/fail2zig/actions/runs/48451550194) built both targets, tested the x86_64 executable and attested the package before publication. |
| Not shown | An installed executable does not expose how it was built; this control is held by the release workflow and its attestations. |
| Limits | The release trusts the build runner and the reviewed workflow ([RSK-013](risks.md#rsk-013)) and the project's GitHub account ([ASM-019](guarantees.md#asm-019)). The installer's checksum check detects damage, not a replaced release; checking the attestation is the user's choice. |

### CTL-069

| Field | Detail |
|---|---|
| What fail2zig does | The installer compares each downloaded file with its SHA-256 in the release's checksum manifest before installing anything. |
| Stops | [THR-302](threats.md#thr-302) |
| Trade | Protects integrity; spends availability. |
| Where | [`scripts/install.sh`](../../scripts/install.sh) |
| What you see | A mismatch stops the installation. |
| Proven by | [`tests/proofs/supply-config-migration/installer-payload-checksums.rb`](../../tests/proofs/supply-config-migration/installer-payload-checksums.rb): 4 of 4 cases passed on 0.5.1-dev. |
| Limits | The manifest comes from the same release as the files, so the check detects damage, not a replaced release ([ASM-012](guarantees.md#asm-012), [ASM-019](guarantees.md#asm-019)). |

### CTL-070

| Field | Detail |
|---|---|
| What fail2zig does | Before upgrading over an existing state file, the installer looks for processes using it, validates the state path and takes the state lock. |
| Stops | [THR-307](threats.md#thr-307) |
| Trade | Protects integrity; spends availability. |
| Where | [`scripts/install.sh`](../../scripts/install.sh) |
| What you see | The installer refuses when it finds an active writer or an unacceptable state path. |
| Proven by | [`tests/proofs/supply-config-migration/installer-native-state-admission.rb`](../../tests/proofs/supply-config-migration/installer-native-state-admission.rb): 2 of 2 cases passed on 0.5.1-dev. |
| Not shown | The proof uses dry runs, which skip the live-writer check and the lock. The release upgrade check runs the installer for real. |
| Limits | Process visibility can miss a holder; the lock is the authority. |

### CTL-071

| Field | Detail |
|---|---|
| What fail2zig does | The installer creates the service account and group and sets fixed owners and modes on the state directory, the configuration and the executable. |
| Stops | [THR-305](threats.md#thr-305) |
| Trade | Protects confidentiality. Spends nothing. |
| Where | [`scripts/install.sh`](../../scripts/install.sh) |
| What you see | State is readable only by the service account. The configuration is readable by root and the `fail2zig` group. |
| Proven by | [`tests/proofs/supply-config-migration/installed-permissions.rb`](../../tests/proofs/supply-config-migration/installed-permissions.rb): 11 of 11 cases passed on 0.5.1-dev. |
| Limits | Group members can read the configuration ([RSK-015](risks.md#rsk-015)). |

### CTL-072

| Field | Detail |
|---|---|
| What fail2zig does | The installer maps the host architecture to a published target and stops before any download when there is none. |
| Stops | [THR-312](threats.md#thr-312) |
| Trade | Protects availability. Spends nothing. |
| Where | [`scripts/install.sh`](../../scripts/install.sh) |
| What you see | An unrecognized architecture exits before the release is downloaded. |
| Proven by | [`tests/proofs/supply-config-migration/installer-architecture-selection.rb`](../../tests/proofs/supply-config-migration/installer-architecture-selection.rb): 3 of 3 cases passed on 0.5.1-dev. |
| Limits | A supported architecture does not establish that the host's kernel or service manager is one the release was qualified on ([GUAR-044](guarantees.md#guar-044)). |

### CTL-085

| Field | Detail |
|---|---|
| What fail2zig does | The installer refuses to install while the fail2zig service is active, a process runs the installed executable, or a process holds the state file open. A process name alone never refuses. |
| Stops | [THR-306](threats.md#thr-306) |
| Trade | Protects integrity; spends availability. |
| Where | [`scripts/install.sh`](../../scripts/install.sh), [`docs/operations/installation.md`](../operations/installation.md) |
| What you see | The installer stops and names the active service, the process or the open state file. |
| Proven by | [`tests/proofs/supply-config-migration/installer-running-daemon.rb`](../../tests/proofs/supply-config-migration/installer-running-daemon.rb): 4 of 4 cases passed on 0.5.1-dev. |
| Limits | A process still running a replaced executable is caught only by the state-holder scan and the lock. |

### CTL-086

| Field | Detail |
|---|---|
| What fail2zig does | A root install stages only under directories owned by root that others cannot write without the sticky bit, refuses a symbolic link or non-regular file before changing ownership or mode, and refuses while any process in its own mount namespace runs as the service account. |
| Stops | [THR-308](threats.md#thr-308), [THR-309](threats.md#thr-309) |
| Trade | Protects integrity; spends availability. |
| Where | [`scripts/install.sh`](../../scripts/install.sh), [`docs/operations/installation.md`](../operations/installation.md) |
| What you see | The installer stops and names the staging directory, the linked path or the process running as the service account. |
| Proven by | [`tests/proofs/supply-config-migration/installer-path-trust.rb`](../../tests/proofs/supply-config-migration/installer-path-trust.rb): 9 of 9 cases passed on 0.5.1-dev. |
| Limits | A sticky directory above the staging parent, such as `/tmp`, is trusted. The process scan is a snapshot. A container that shares the service account's uid and has the state directory mounted is not covered by the account check. |

### CTL-092

| Field | Detail |
|---|---|
| What fail2zig does | The installer accepts only release tags of the form `vMAJOR.MINOR.PATCH`, requires exactly one literal checksum entry per file, and bounds each download's size, the time of each attempt and the total staged size. |
| Stops | [THR-303](threats.md#thr-303), [THR-310](threats.md#thr-310) |
| Trade | Protects integrity; spends availability. |
| Where | [`scripts/install.sh`](../../scripts/install.sh) |
| What you see | The installer stops and names the tag form, the manifest count or the size or time bound it hit. |
| Proven by | [`tests/proofs/supply-config-migration/installer-release-input.rb`](../../tests/proofs/supply-config-migration/installer-release-input.rb): 9 of 9 cases passed on 0.5.1-dev. |
| Limits | One file can take up to four attempts of the per-attempt time bound, plus the waits between them. |

### CTL-109

| Field | Detail |
|---|---|
| What fail2zig does | An installer dry run downloads and verifies the release into a staging directory, validates the visible configuration with the verified executable, prints each change it would make, changes nothing installed and removes its staging directory. |
| Stops | [THR-314](threats.md#thr-314) |
| Trade | Protects integrity. Spends nothing. |
| Where | [`scripts/install.sh`](../../scripts/install.sh), [`docs/operations/installation.md`](../operations/installation.md) |
| What you see | `fail2zig: DRY-RUN:` lines on standard error; installed files and the service process unchanged. |
| Proven by | [`tests/proofs/supply-config-migration/installer-dry-run.rb`](../../tests/proofs/supply-config-migration/installer-dry-run.rb): 4 of 4 cases passed on 0.5.1-dev. |
| Limits | A dry run needs network access to the release host and runs the verified executable's read-only configuration check. |

## Controls at BND-013 The service manager and host environment

### CTL-017

| Field | Detail |
|---|---|
| What fail2zig does | At start the daemon raises its soft file-descriptor limit as far as the hard limit and its own ceiling allow, and compares what the configured jails need with the result before admitting the plan. |
| Stops | [THR-267](threats.md#thr-267) |
| Trade | Protects availability, and spends some availability to do it. |
| Where | [`engine/runtime/resource_budget.zig`](../../engine/runtime/resource_budget.zig), [`engine/daemon/daemon.zig`](../../engine/daemon/daemon.zig) |
| What you see | Start-up fails with a descriptor admission error when the hard limit is too low. |
| Proven by | [`tests/proofs/supply-config-migration/descriptor-admission.rb`](../../tests/proofs/supply-config-migration/descriptor-admission.rb): 3 of 3 cases passed on 0.5.1-dev. |
| Limits | Memory admission is a separate check ([RSK-020](risks.md#rsk-020)). |

### CTL-064

| Field | Detail |
|---|---|
| What fail2zig does | The daemon refuses to start when the clock is earlier than the latest time recorded in its state, and holds time-dependent work when a clock sample is uncertain. |
| Stops | [THR-261](threats.md#thr-261) |
| Trade | Protects integrity; spends availability. |
| Where | [`engine/daemon/daemon.zig`](../../engine/daemon/daemon.zig), [`engine/platform/storage_health.zig`](../../engine/platform/storage_health.zig), [`engine/runtime/effect_runtime.zig`](../../engine/runtime/effect_runtime.zig) |
| What you see | Start-up or enforcement reports clock uncertainty. |
| Proven by | [`tests/proofs/supply-config-migration/receipt-clock-startup-floor.rb`](../../tests/proofs/supply-config-migration/receipt-clock-startup-floor.rb): 2 of 2 cases passed on 0.5.1-dev. |
| Not shown | A clock step while the daemon runs. |
| Limits | A forward step past a ban's deadline is treated as elapsed time ([RSK-011](risks.md#rsk-011)). |

### CTL-065

| Field | Detail |
|---|---|
| What fail2zig does | Before enforcing, the daemon checks that the configured network namespace is the one it runs in and takes an exclusive lock for that namespace. |
| Stops | [THR-263](threats.md#thr-263) |
| Trade | Protects integrity; spends availability. |
| Where | [`engine/daemon/daemon.zig`](../../engine/daemon/daemon.zig), [`engine/daemon/recovery.zig`](../../engine/daemon/recovery.zig) |
| What you see | A second enforcing daemon in the same namespace, or a mismatched namespace setting, is refused. |
| Proven by | [`tests/proofs/enforcement-storage/namespace-owner-lock.rb`](../../tests/proofs/enforcement-storage/namespace-owner-lock.rb): 3 of 3 cases passed on 0.5.1-dev. |
| Limits | The host controls namespace identity. |

### CTL-066

| Field | Detail |
|---|---|
| What fail2zig does | Readiness is derived from the admitted state and completed recovery, then reported to systemd. |
| Stops | [THR-264](threats.md#thr-264) |
| Trade | Protects integrity; spends availability. |
| Where | [`engine/platform/readiness.zig`](../../engine/platform/readiness.zig), [`engine/daemon/publish.zig`](../../engine/daemon/publish.zig) |
| What you see | `READY=1` arrives only after admission. A failed start exits 1 without it. A reload sends `RELOADING=1`, then `READY=1`. |
| Proven by | [`tests/proofs/enforcement-storage/readiness-lifecycle.rb`](../../tests/proofs/enforcement-storage/readiness-lifecycle.rb) and [`tests/proofs/enforcement-storage/readiness-start-refusal.rb`](../../tests/proofs/enforcement-storage/readiness-start-refusal.rb): 9 of 9 cases passed on 0.5.1-dev. The two scripts cover readiness through restart and reload, and refusal at startup. |
| Limits | A failed first send is retried ([CTL-091](#ctl-091)). |

### CTL-067

| Field | Detail |
|---|---|
| What fail2zig does | A reload triggered by `SIGHUP` is audited with the sender's uid as the kernel reports it. |
| Stops | [THR-265](threats.md#thr-265) |
| Trade | Protects integrity. Spends nothing. |
| Where | [`engine/daemon/daemon.zig`](../../engine/daemon/daemon.zig), [`engine/daemon/reload.zig`](../../engine/daemon/reload.zig) |
| What you see | The audit line carries the signal sender's uid. |
| Proven by | [`tests/proofs/supply-config-migration/signal-reload-uid.rb`](../../tests/proofs/supply-config-migration/signal-reload-uid.rb): 1 of 1 case passed on 0.5.1-dev. |
| Limits | Processes sharing a uid cannot be told apart. |

### CTL-068

| Field | Detail |
|---|---|
| What fail2zig does | The shipped systemd unit runs the daemon as the `fail2zig` user with three capabilities, filesystem and system-call restrictions, and no way to gain privileges. |
| Stops | [THR-272](threats.md#thr-272) |
| Trade | Protects integrity; spends availability. |
| Where | [`deploy/fail2zig.service`](../../deploy/fail2zig.service) |
| What you see | The running service has the unit's user, capability set and restrictions. |
| Proven by | [`tests/proofs/enforcement-storage/service-confinement.rb`](../../tests/proofs/enforcement-storage/service-confinement.rb): 4 of 4 cases passed on 0.5.1-dev. |
| Limits | Holds only when the daemon is started through the shipped unit ([ASM-002](guarantees.md#asm-002)). The three capabilities are significant ([GUAR-038](guarantees.md#guar-038)). |

### CTL-083

| Field | Detail |
|---|---|
| What fail2zig does | The daemon sends readiness only to the notification socket systemd provides, and its status line, which every local user can read, names jails and causes and never a path. |
| Stops | [THR-260](threats.md#thr-260), [THR-266](threats.md#thr-266) |
| Trade | Protects confidentiality. Spends nothing. |
| Where | [`engine/daemon/publish.zig`](../../engine/daemon/publish.zig), [`engine/platform/sd_notify.zig`](../../engine/platform/sd_notify.zig), [`docs/reference/cli-fail2zig.md`](../reference/cli-fail2zig.md) |
| What you see | `systemctl status` shows the protection state and jail count, or the paused sources with jail names and causes. |
| Proven by | [`tests/proofs/enforcement-storage/status-line-privacy.rb`](../../tests/proofs/enforcement-storage/status-line-privacy.rb): 5 of 5 cases passed on 0.5.1-dev. |
| Limits | The receiver is trusted as systemd provides it ([ASM-015](guarantees.md#asm-015)). |

### CTL-088

| Field | Detail |
|---|---|
| What fail2zig does | Every file-status lookup by path asks the kernel not to trigger an automount, so checking a path never mounts it. |
| Stops | [THR-269](threats.md#thr-269) |
| Trade | Protects availability. Spends nothing. |
| Where | [`shared/sys.zig`](../../shared/sys.zig), [`engine/net/ipc_auth.zig`](../../engine/net/ipc_auth.zig) |
| What you see | A system-call trace shows `AT_NO_AUTOMOUNT` on every `statx` call that names a path. |
| Proven by | [`tests/proofs/enforcement-storage/metadata-no-automount.rb`](../../tests/proofs/enforcement-storage/metadata-no-automount.rb): 3 of 3 cases passed on 0.5.1-dev. |
| Limits | A lookup on an already open descriptor resolves no path and needs no flag. |

### CTL-091

| Field | Detail |
|---|---|
| What fail2zig does | Readiness counts as delivered only after a `READY=1` send succeeds, and a failed send is repeated until one succeeds. |
| Stops | [THR-268](threats.md#thr-268) |
| Trade | Protects availability. Spends nothing. |
| Where | [`engine/platform/sd_notify.zig`](../../engine/platform/sd_notify.zig), [`engine/daemon/publish.zig`](../../engine/daemon/publish.zig), [`docs/reference/cli-fail2zig.md`](../reference/cli-fail2zig.md) |
| What you see | The log records the failed first send once and the late delivery once. |
| Proven by | [`tests/proofs/enforcement-storage/readiness-retry.rb`](../../tests/proofs/enforcement-storage/readiness-retry.rb): 4 of 4 cases passed on 0.5.1-dev. |
| Limits | If systemd's start timeout passes before any send succeeds, systemd stops the daemon as it would any late start. |

## Controls at BND-014 The support bundle

### CTL-056

| Field | Detail |
|---|---|
| What fail2zig does | A support bundle replaces each recognized address with a label keyed for that bundle alone, and each recognized private path with `<path>`. |
| Stops | [THR-162](threats.md#thr-162) |
| Trade | Protects confidentiality. Spends nothing. |
| Where | [`engine/cli/support_bundle.zig`](../../engine/cli/support_bundle.zig) |
| What you see | Addresses appear as family-prefixed labels and private paths as `<path>`. |
| Proven by | [`tests/proofs/operator-surfaces/bundle-label-isolation.rb`](../../tests/proofs/operator-surfaces/bundle-label-isolation.rb): 2 of 2 cases passed on 0.5.1-dev. |
| Limits | Free text, unusual spellings and configured log paths can remain. The operator can choose to include addresses. |

### CTL-057

| Field | Detail |
|---|---|
| What fail2zig does | Publish successful bundle and file exports through an owner-only writer that refuses an existing destination and removes partial output. |
| Stops | [THR-164](threats.md#thr-164), [THR-387](threats.md#thr-387) |
| Trade | Protects confidentiality; spends availability. |
| Where | [`client/blocklist_export.zig`](../../client/blocklist_export.zig), [`engine/cli/support_bundle.zig`](../../engine/cli/support_bundle.zig) |
| What you see | Existing destinations are refused and a newly created file requests mode 0600. |
| Proven by | [`tests/proofs/operator-surfaces/bundle-exclusive-output.rb`](../../tests/proofs/operator-surfaces/bundle-exclusive-output.rb): 12 of 12 cases passed on 0.5.1-dev. |

### CTL-058

| Field | Detail |
|---|---|
| What fail2zig does | The bundle keeps only per-family counts from the firewall readback and drops individual items and cursors. |
| Stops | [THR-167](threats.md#thr-167) |
| Trade | Protects confidentiality. Spends nothing. |
| Where | [`engine/cli/support_bundle.zig`](../../engine/cli/support_bundle.zig) |
| What you see | The firewall section holds counts and metadata, with no item list. |
| Proven by | [`tests/proofs/operator-surfaces/bundle-firewall-aggregate.rb`](../../tests/proofs/operator-surfaces/bundle-firewall-aggregate.rb): 2 of 2 cases passed on 0.5.1-dev. |
| Limits | Other sections rely on the redaction in [CTL-056](#ctl-056) and [CTL-094](#ctl-094). |

### CTL-094

| Field | Detail |
|---|---|
| What fail2zig does | The support bundle runs `nft` only from `/usr/sbin`, keeps warnings from a JSON-format log file, replaces private paths and configured addresses, and writes its file only when complete, never over an existing one. |
| Stops | [THR-160](threats.md#thr-160), [THR-161](threats.md#thr-161), [THR-163](threats.md#thr-163), [THR-166](threats.md#thr-166), [THR-168](threats.md#thr-168) |
| Trade | Protects confidentiality. Spends nothing. |
| Where | [`engine/cli/support_bundle.zig`](../../engine/cli/support_bundle.zig), [`docs/operations/support-bundle.md`](../operations/support-bundle.md) |
| What you see | A failed write exits 1 and leaves no file. |
| Proven by | [`tests/proofs/operator-surfaces/support-bundle-safety.rb`](../../tests/proofs/operator-surfaces/support-bundle-safety.rb): 7 of 7 cases passed on 0.5.1-dev. |
| Limits | Free log text can still carry other host names and parts of paths that contain spaces. |

### CTL-098

| Field | Detail |
|---|---|
| What fail2zig does | A support bundle run as root reads only the journal as root. A child process drops to the `fail2zig` account, and verifies the drop, before any configuration, state or log read; the root process only writes the returned bytes, up to a fixed bound. |
| Stops | [THR-160](threats.md#thr-160), [THR-163](threats.md#thr-163) |
| Trade | Protects integrity. Spends nothing. |
| Where | [`engine/cli/support_bundle.zig`](../../engine/cli/support_bundle.zig) |
| What you see | A system-call trace shows the drop before the first configuration read and no root read of configuration or state. |
| Proven by | [`tests/proofs/operator-surfaces/support-bundle-privsep.rb`](../../tests/proofs/operator-surfaces/support-bundle-privsep.rb): 5 of 5 cases passed on 0.5.1-dev. |
| Limits | `journalctl` itself still runs as root, and the child has only the account's primary group. |

## Controls at BND-015 Blocklist files

### CTL-121

| Field | Detail |
|---|---|
| What fail2zig does | One ceiling counts every standing entry (promoted, operator, configured, imported and list entries together): default 1,048,576, settable from 0 to 16,777,216. A request that would pass it is refused whole before anything is written, a fourth strike at the ceiling is held as a 7-day ban, and ipset sets are created at the fixed maximum. |
| Stops | [THR-367](threats.md#thr-367), [THR-381](threats.md#thr-381) |
| Trade | Protects availability, and spends some availability to do it. |
| Where | [`engine/store/standing_move.zig`](../../engine/store/standing_move.zig), [`engine/daemon/admin_list.zig`](../../engine/daemon/admin_list.zig), [`engine/store/standing_config.zig`](../../engine/store/standing_config.zig), [`engine/store/migration.zig`](../../engine/store/migration.zig), [`engine/firewall/inspection_tool_change.zig`](../../engine/firewall/inspection_tool_change.zig), [`engine/firewall/inspection_tool_read.zig`](../../engine/firewall/inspection_tool_read.zig) |
| What you see | A load over the ceiling is refused. A detection at its fourth strike stays active for seven days when standing has no room. |
| Proven by | [`tests/proofs/enforcement-storage/standing-ceiling.rb`](../../tests/proofs/enforcement-storage/standing-ceiling.rb): 12 of 12 cases passed on 0.5.1-dev. All 11 ipset standing sets used the fixed maximum. An isolated nftables run refused two imported bans at ceiling one, activated them after a live increase to two, and kept both after the ceiling fell to one. |
| Not shown | The indexed nftables run failed a global count check and stopped during jail retirement. |
| Limits | Lowering the ceiling retains existing entries. Upgrading carries permanent bans even when the total exceeds it. |

### CTL-126

| Field | Detail |
|---|---|
| What fail2zig does | The client validates and hashes the complete regular file and reads it again to send the entries. It commits only when both passes match. |
| Stops | [THR-364](threats.md#thr-364), [THR-366](threats.md#thr-366), [THR-367](threats.md#thr-367) |
| Trade | Protects integrity and availability, and spends some availability to do it. |
| Where | [`client/blocklist_file.zig`](../../client/blocklist_file.zig), [`client/blocklist_load.zig`](../../client/blocklist_load.zig) |
| What you see | The client reports the first bad input and withholds the commit when the two reads differ. |
| Proven by | [`tests/proofs/enforcement-storage/list-file-checks.rb`](../../tests/proofs/enforcement-storage/list-file-checks.rb): 24 of 24 cases passed on 0.5.1-dev. |
| Limits | The operator or designated updater must control the file and its path. The lockout guard applies in the calling client. |

### CTL-127

| Field | Detail |
|---|---|
| What fail2zig does | Range and ignore sets hold only maximal ranges, built whole in a spare slot and switched in; every claim stays in the state file, and a range is reported not confirmed until the build that covers it is in the kernel. |
| Stops | [THR-380](threats.md#thr-380) |
| Trade | Protects integrity; spends availability. |
| Where | [`engine/runtime/standing_build.zig`](../../engine/runtime/standing_build.zig), [`engine/store/standing_build_walk.zig`](../../engine/store/standing_build_walk.zig), [`engine/firewall/standing.zig`](../../engine/firewall/standing.zig) |
| What you see | Nested claims remain in the store. Only the maximal ranges reach the live slot. |
| Proven by | [`tests/proofs/enforcement-storage/standing-range-build.rb`](../../tests/proofs/enforcement-storage/standing-range-build.rb): 10 of 10 cases passed on 0.5.1-dev. |
| Limits | Confirmation follows the set switch. Large range changes require work proportional to the ranges in the family. |

### CTL-132

| Field | Detail |
|---|---|
| What fail2zig does | A list entry wider than its family's minimum prefix width is refused by the client and the daemon unless the load explicitly allows wide entries. The lockout guard stays active when wide entries are allowed, and an override that reaches the host or SSH peer needs --force too. |
| Stops | [THR-365](threats.md#thr-365) |
| Trade | Protects integrity; spends availability. |
| Where | [`client/blocklist_load.zig`](../../client/blocklist_load.zig), [`engine/daemon/admin_list.zig`](../../engine/daemon/admin_list.zig), [`engine/ban/limits.zig`](../../engine/ban/limits.zig) |
| What you see | The loader reports the offending entry and line. The previous edition stays current after refusal. |
| Proven by | [`tests/proofs/enforcement-storage/list-width-guard.rb`](../../tests/proofs/enforcement-storage/list-width-guard.rb): 22 of 22 cases passed on 0.5.1-dev. |
| Limits | An explicit width override can admit a broader list entry. The usual lockout guard still applies. |
