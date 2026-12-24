# Controls

This page lists every control in the [threat model](threat-model.md). A control is something fail2zig does to prevent or report a named [threat](threats.md). The controls are grouped by the [trust boundary](threat-model.md#trust-boundaries) of the first threat each one addresses.

Use these fields to read a control and its evidence.

| Field | Says |
|---|---|
| What fail2zig does | The behaviour, in the product's own terms. |
| Stops | The threats the control helps address. Each threat names its primary and supporting controls. |
| Trade | The property it protects (confidentiality, integrity or availability) and the one it costs, if any. |
| Where | The source files that implement it. |
| What you see | What an operator or an attacker observes when the control acts. |
| Proven by | The recorded run or one-time observation supporting the control. |
| Not shown | Limits of the recorded observations, including any part checked only by reading the source. |
| Limits | What the control leaves open, where the entry has a scope limit. |

## Reading a proof

The Ruby scripts under [`tests/proofs/`](../../tests/proofs/README.md) exercise an installed fail2zig. Some use a diagnostic build from the same revision to pause at a specific step. The [README](../../tests/proofs/README.md) explains how to run them.

Each count describes the cases observed for that control. A control can address several threats even when its script exercises only part of them. The [proof index](../../tests/proofs/index.yaml) lists the exact cases. A shared case contributes evidence to more than one control and runs once in the full suite.

| Evidence | Controls | Which |
|---|---|---|
| A proof script with a recorded run | 124 | All others |
| A recorded release workflow run | 1 | [CTL-031](#ctl-031) |
| Shown once, with no repeatable script | 4 | [CTL-004](#ctl-004), [CTL-008](#ctl-008), [CTL-012](#ctl-012), [CTL-029](#ctl-029) |
| No recorded run | 0 | None |

## Controls at BND-001 Log records written by remote clients

### CTL-013

| Field | Detail |
|---|---|
| What fail2zig does | Each jail tracks a separate partial count for each address. The shared pool holds 16,384 counts. A new count in a full pool replaces the one with the earliest processing time. A ban clears all counts it covers. A log-only decision clears only that jail's count. |
| Stops | [THR-008](threats.md#thr-008) |
| Trade | Protects availability, at some cost to availability. |
| Where | [`engine/store/ban_decision.zig`](../../engine/store/ban_decision.zig), [`engine/store/ban_records.zig`](../../engine/store/ban_records.zig), [`engine/store/current_schema.zig`](../../engine/store/current_schema.zig) |
| What you see | The admitting jail reports the eviction. The upgrade check reports eligible counts that could not be carried over. |
| Proven by | [`tests/proofs/enforcement-storage/tracking-pool-admission.rb`](../../tests/proofs/enforcement-storage/tracking-pool-admission.rb): 1 of 1 case passed on 0.5.2. |
| Limits | An evicted count starts over on the next eligible failure ([GUAR-040](guarantees.md#guar-040)). |

### CTL-019

| Field | Detail |
|---|---|
| What fail2zig does | A record refused during a storage wait keeps its identity when its file grows, so it is retried and not stranded. A source that cannot retry while storage is healthy requests recovery. |
| Stops | [THR-012](threats.md#thr-012) |
| Trade | Protects availability. Costs integrity. |
| Where | [`engine/source/record_pipeline.zig`](../../engine/source/record_pipeline.zig), [`engine/store/receipts.zig`](../../engine/store/receipts.zig), [`engine/platform/storage_health.zig`](../../engine/platform/storage_health.zig) |
| What you see | The source resumes after the storage wait, or reports a recovery cause. |
| Proven by | [`tests/proofs/ingestion-detection/receipt-identity-on-growth.rb`](../../tests/proofs/ingestion-detection/receipt-identity-on-growth.rb): 3 of 3 cases passed on 0.5.2. |
| Not shown | The case where storage is healthy and a source still cannot retry cannot be triggered from outside. |
| Limits | A source position moved backwards can replay a record whose row was already cleaned up ([RSK-003](risks.md#rsk-003)). |

### CTL-024

| Field | Detail |
|---|---|
| What fail2zig does | New work is accepted only while the state file has room. While intake is paused, confirming bans and reclaiming space continue. |
| Stops | [THR-015](threats.md#thr-015), [THR-216](threats.md#thr-216), [THR-374](threats.md#thr-374) |
| Trade | Protects availability, at some cost to availability. |
| Where | [`engine/store/budget.zig`](../../engine/store/budget.zig), [`engine/daemon/admin_list.zig`](../../engine/daemon/admin_list.zig) |
| What you see | Intake shows `StorageCapacity` while existing bans are still maintained. |
| Proven by | [`tests/proofs/enforcement-storage/storage-capacity-admission.rb`](../../tests/proofs/enforcement-storage/storage-capacity-admission.rb): 3 of 3 cases passed on 0.5.2. |
| Not shown | The capacity fixture fills the state file with unrelated data. It does not stage a list while a ban awaits confirmation. |
| Limits | The state file's limit does not cover the write-ahead log, temporary files or free disk space. |

### CTL-025

| Field | Detail |
|---|---|
| What fail2zig does | Before intake is refused, fail2zig removes closed ban records that are eligible for removal. Bans in force and pending work are kept. |
| Stops | [THR-015](threats.md#thr-015), [THR-216](threats.md#thr-216), [THR-374](threats.md#thr-374) |
| Trade | Protects availability. Costs integrity. |
| Where | [`engine/daemon/worker.zig`](../../engine/daemon/worker.zig), [`engine/store/record_retention.zig`](../../engine/store/record_retention.zig) |
| What you see | History may be shortened, and intake can reopen. |
| Proven by | [`tests/proofs/enforcement-storage/retry-detail-shedding.rb`](../../tests/proofs/enforcement-storage/retry-detail-shedding.rb): 3 of 3 cases passed on 0.5.2. A new ban was confirmed while old records were removed. A second address kept its earlier failure count. |
| Not shown | The pressure came from closed records. Space used by a list in progress was not measured. |
| Limits | Removing records early can shorten the history kept and the strike window the remaining records show. |

### CTL-032

| Field | Detail |
|---|---|
| What fail2zig does | The sshd filter takes the peer address only from the connection field of sshd's own message forms and rejects a line whose peer is ambiguous. |
| Stops | [THR-002](threats.md#thr-002) |
| Trade | Protects integrity. Costs availability. |
| Where | [`engine/filters/sshd.zig`](../../engine/filters/sshd.zig), [`engine/detect/builtin_detector.zig`](../../engine/detect/builtin_detector.zig) |
| What you see | A supported sshd line yields its connection peer, or no match. |
| Proven by | [`tests/proofs/ingestion-detection/ssh-peer-attribution.rb`](../../tests/proofs/ingestion-detection/ssh-peer-attribution.rb): 13 of 13 cases passed on 0.5.2. |
| Limits | A new sshd message form outside the tested set might not match. |

### CTL-033

| Field | Detail |
|---|---|
| What fail2zig does | The access-log filters take the first address field of the line, and the PortSentry filter requires its two address fields to agree. |
| Stops | [THR-003](threats.md#thr-003) |
| Trade | Protects integrity. Costs availability. |
| Where | [`engine/filters/access.zig`](../../engine/filters/access.zig), [`engine/filters/portsentry.zig`](../../engine/filters/portsentry.zig) |
| What you see | A supported record supplies its designated address; an unrecognized form does not count. |
| Proven by | [`tests/proofs/ingestion-detection/access-sensor-attribution.rb`](../../tests/proofs/ingestion-detection/access-sensor-attribution.rb): 13 of 13 cases passed on a development build after 0.5.5. |
| Limits | A filter cannot check that the service wrote the true peer. |

### CTL-034

| Field | Detail |
|---|---|
| What fail2zig does | Exclusions are applied before a failure is counted. Addresses that every jail ignores are let through ahead of the standing ban rules. |
| Stops | [THR-005](threats.md#thr-005), [THR-363](threats.md#thr-363) |
| Trade | Protects integrity. Costs availability. |
| Where | [`engine/daemon/ignore.zig`](../../engine/daemon/ignore.zig), [`engine/runtime/standing_ignore.zig`](../../engine/runtime/standing_ignore.zig), [`engine/runtime/standing_check.zig`](../../engine/runtime/standing_check.zig) |
| What you see | The detection is ignored and counts toward no ban. |
| Proven by | [`tests/proofs/ingestion-detection/exclusion-before-retry.rb`](../../tests/proofs/ingestion-detection/exclusion-before-retry.rb): 10 of 10 cases passed on 0.5.2. |
| Not shown | The standing range in these cases was placed manually. [CTL-054](#ctl-054) exercises the client's list checks. |

### CTL-035

| Field | Detail |
|---|---|
| What fail2zig does | The decoder rejects a record whose decoded text exceeds the limit before any matching, and damaged address bytes cannot form a valid peer. |
| Stops | [THR-013](threats.md#thr-013) |
| Trade | Protects integrity. Costs availability. |
| Where | [`engine/source/source_processor.zig`](../../engine/source/source_processor.zig), [`engine/source/source_text.zig`](../../engine/source/source_text.zig), [`engine/detect/builtin_detector.zig`](../../engine/detect/builtin_detector.zig) |
| What you see | A malformed record is recorded as rejected and makes no decision. |
| Proven by | [`tests/proofs/ingestion-detection/decoder-peer-boundary.rb`](../../tests/proofs/ingestion-detection/decoder-peer-boundary.rb): 4 of 4 cases passed on 0.5.2. |
| Not shown | A record whose decoded size is exactly at the limit. The record decoder is not fuzzed yet. |
| Limits | No documented bound exists on decoded size after invalid bytes are replaced. |

### CTL-036

| Field | Detail |
|---|---|
| What fail2zig does | One log source is read at most four times in a row, and a source that is waiting lets the daemon move on to other jails. |
| Stops | [THR-014](threats.md#thr-014), [THR-023](threats.md#thr-023) |
| Trade | Protects availability. |
| Where | [`engine/daemon/daemon.zig`](../../engine/daemon/daemon.zig), [`engine/daemon/worker.zig`](../../engine/daemon/worker.zig) |
| What you see | Other jails keep banning while one source is flooded or unhealthy. |
| Proven by | [`tests/proofs/ingestion-detection/jail-flood-isolation.rb`](../../tests/proofs/ingestion-detection/jail-flood-isolation.rb): 1 of 1 case passed on 0.5.2. A second jail's ban reached the kernel 0.48 s into a 61,000-record flood of the first. No time budget is set for this case. |
| Limits | A read has no time bound, so fairness in elapsed time is not measured. |

### CTL-037

| Field | Detail |
|---|---|
| What fail2zig does | A detection hands enforcement a typed address or network. Log text is never a command: nftables changes are netlink messages, and the iptables and ipset tools are run from argument lists with no shell. |
| Stops | [THR-010](threats.md#thr-010), [THR-024](threats.md#thr-024) |
| Trade | Protects integrity. |
| Where | [`engine/detect/builtin_detector.zig`](../../engine/detect/builtin_detector.zig), [`engine/detect/rules.zig`](../../engine/detect/rules.zig), [`engine/effect/effect.zig`](../../engine/effect/effect.zig), [`engine/firewall/command.zig`](../../engine/firewall/command.zig) |
| What you see | A line with an invalid subject produces nothing to enforce. |
| Proven by | [`tests/proofs/ingestion-detection/typed-file-enforcement.rb`](../../tests/proofs/ingestion-detection/typed-file-enforcement.rb): 5 of 5 cases passed on 0.5.2. |
| Limits | The claim covers the path from log text to the firewall. |

### CTL-090

| Field | Detail |
|---|---|
| What fail2zig does | The host's own addresses are read at start and on every reload. They feed each jail's exclusions and the exemptions that sit ahead of the standing ban rules. |
| Stops | [THR-004](threats.md#thr-004), [THR-329](threats.md#thr-329), [THR-363](threats.md#thr-363) |
| Trade | Protects availability. |
| Where | [`engine/daemon/ignore.zig`](../../engine/daemon/ignore.zig), [`engine/runtime/standing_ignore.zig`](../../engine/runtime/standing_ignore.zig), [`engine/runtime/standing_check.zig`](../../engine/runtime/standing_check.zig) |
| What you see | The log records host addresses read at start and changed on reload; the reload reason names the change. |
| Proven by | [`tests/proofs/ingestion-detection/host-self-exclusion.rb`](../../tests/proofs/ingestion-detection/host-self-exclusion.rb): 9 of 9 cases passed on 0.5.2. |
| Not shown | The standing range in this proof was placed manually. [CTL-054](#ctl-054) checks lists that cover a host address. |

### CTL-093

| Field | Detail |
|---|---|
| What fail2zig does | A failed read of the host's addresses at start does not stop the daemon. It is logged once, reported in status with its cause, and retried from 1 second, doubling to 60 seconds, until a read succeeds. |
| Stops | Supports protection against [THR-004](threats.md#thr-004) |
| Trade | Protects availability. |
| Where | [`engine/daemon/ignore.zig`](../../engine/daemon/ignore.zig), [`engine/daemon/worker.zig`](../../engine/daemon/worker.zig), [`engine/daemon/query_status.zig`](../../engine/daemon/query_status.zig) |
| What you see | Status shows `Host addresses: unreadable (<cause>); retrying`. |
| Proven by | [`tests/proofs/ingestion-detection/host-address-retry.rb`](../../tests/proofs/ingestion-detection/host-address-retry.rb): 4 of 4 cases passed on 0.5.2. |
| Not shown | The fixture keeps the addresses unreadable. [CTL-090](#ctl-090) checks publication after a successful read. |
| Limits | Until a retry succeeds no host address is excluded; status says so. |

### CTL-100

| Field | Detail |
|---|---|
| What fail2zig does | Eleven service filters find the peer by a field marker. Each takes the peer only from the service's own field and never searches client text after it. Where client text can come before the peer (Dovecot `rip=`, Courier `ip=[`, MySQL `'@'`), a repeated marker is refused. |
| Stops | [THR-001](threats.md#thr-001) |
| Trade | Protects integrity and availability, at some cost to availability. |
| Where | [`engine/detect/parser.zig`](../../engine/detect/parser.zig), [`engine/filters/apache.zig`](../../engine/filters/apache.zig), [`engine/filters/nginx.zig`](../../engine/filters/nginx.zig), [`engine/filters/mail.zig`](../../engine/filters/mail.zig), [`engine/filters/misc.zig`](../../engine/filters/misc.zig) |
| What you see | `fail2zig rule-test` reports a match with the service's peer, or a miss. |
| Proven by | [`tests/proofs/ingestion-detection/filter-attribution.rb`](../../tests/proofs/ingestion-detection/filter-attribution.rb): 11 of 11 cases passed on a development build after 0.5.5. Of 128 service records, the filters attributed 85 to the recorded peer and refused 43. |
| Limits | Ambiguous Dovecot, Courier or MySQL records do not count towards a ban. An nginx password filename containing a quoted client marker can still misplace the peer. The filter depends on the address the service recorded. A proxy that trusts a client-supplied address can record the wrong person's address. See [Hosts with containers](../guides/container-hosts.md#make-the-log-name-the-client). |

### CTL-115

| Field | Detail |
|---|---|
| What fail2zig does | A file or journal record over 2,048 bytes is skipped without matching, recorded as rejected with the position after it, and counted per source. The source keeps reading, and pauses only when it cannot tell where the next record starts. |
| Stops | [THR-007](threats.md#thr-007), [THR-022](threats.md#thr-022) |
| Trade | Protects availability. Costs integrity. |
| Where | [`engine/source/durable_file_source.zig`](../../engine/source/durable_file_source.zig), [`engine/source/journal_stream.zig`](../../engine/source/journal_stream.zig), [`engine/source/journal_session.zig`](../../engine/source/journal_session.zig), [`engine/source/journal_transport.zig`](../../engine/source/journal_transport.zig), [`engine/daemon/query_status.zig`](../../engine/daemon/query_status.zig) |
| What you see | `status --output json` shows `oversized_rejections` per source, and a warning names the source and the size. |
| Proven by | [`tests/proofs/ingestion-detection/oversized-records.rb`](../../tests/proofs/ingestion-detection/oversized-records.rb): 8 of 8 cases passed on 0.5.2. |
| Limits | An event written inside an oversized record is not counted. A journal entry whose cursor or JSON cannot be verified still pauses its source. After a downgrade, an older executable may refuse a position stored after such a rejection. |

### CTL-122

| Field | Detail |
|---|---|
| What fail2zig does | A detection on an address with no ban in force advances its strike across jails: one hour, one day, seven days, then a standing ban when there is room. Strikes lapse 30 days after the last detection ban ends. An unban, a history reset or a release of the standing ban clears them. |
| Stops | [THR-383](threats.md#thr-383) |
| Trade | Protects integrity and availability, at some cost to integrity. |
| Where | [`engine/ban/limits.zig`](../../engine/ban/limits.zig), [`engine/ban/strike.zig`](../../engine/ban/strike.zig), [`engine/store/ban_records.zig`](../../engine/store/ban_records.zig), [`engine/store/ban_decision.zig`](../../engine/store/ban_decision.zig), [`engine/store/ban_operator.zig`](../../engine/store/ban_operator.zig) |
| What you see | Lookup shows the strike the decision used. |
| Proven by | [`tests/proofs/enforcement-storage/strike-ladder.rb`](../../tests/proofs/enforcement-storage/strike-ladder.rb): 12 of 12 cases passed on 0.5.2. An unban, a release of a detection's standing ban and a history reset each cleared the strikes before a detection in another jail. The reset left bans in force and past records in place. |
| Limits | State pressure can remove the records underlying a strike ([RSK-023](risks.md#rsk-023)). |

### CTL-123

| Field | Detail |
|---|---|
| What fail2zig does | No active ban lasts more than 7 days. An operator's longer timed ban is refused, a configured one is held at 7 days and reported, and at upgrade a stored ban with more than 7 days left is cut once to 7 days, counted from one recorded moment. |
| Stops | [THR-388](threats.md#thr-388) |
| Trade | Protects availability. Costs integrity. |
| Where | [`engine/daemon/admin.zig`](../../engine/daemon/admin.zig), [`engine/config/parser.zig`](../../engine/config/parser.zig), [`engine/store/upgrade30_count.zig`](../../engine/store/upgrade30_count.zig) |
| What you see | The client rejects a longer active ban. The upgrade check counts the bans whose deadlines will be shortened. |
| Proven by | [`tests/proofs/enforcement-storage/active-term-limit.rb`](../../tests/proofs/enforcement-storage/active-term-limit.rb): 6 of 6 cases passed on 0.5.2. The upgrade proof in [CTL-129](#ctl-129) covers the first cut and its recorded moment across a restart. |
| Limits | The upgrade cuts deadlines once. On plain iptables a timed rule can outlive its deadline until the daemon removes it. |

## Controls at BND-002 The admin socket

### CTL-015

| Field | Detail |
|---|---|
| What fail2zig does | At startup the daemon checks stored active bans before publishing them. To resume after a live ban, the cursor identifies it by jail, address scope and ban ID. |
| Stops | [THR-111](threats.md#thr-111) |
| Trade | Protects availability. |
| Where | [`engine/store/ban_records.zig`](../../engine/store/ban_records.zig), [`engine/daemon/publish.zig`](../../engine/daemon/publish.zig), [`engine/daemon/query.zig`](../../engine/daemon/query.zig), [`engine/net/query_v1.zig`](../../engine/net/query_v1.zig) |
| What you see | After a restart the list includes all 16,384 active bans and excludes standing bans. Two bans on the same address in one jail appear once each across pages. |
| Proven by | [`tests/proofs/operator-surfaces/reconstructed-owner-ceiling.rb`](../../tests/proofs/operator-surfaces/reconstructed-owner-ceiling.rb): 3 of 3 cases passed on a development build after 0.5.5. |
| Not shown | These checks do not cover changes to the ban list between requests. |

### CTL-016

| Field | Detail |
|---|---|
| What fail2zig does | A reload makes the accepted configuration and its recovery state visible together, and readiness is announced only after the recovery checks pass. |
| Stops | [THR-112](threats.md#thr-112), [THR-331](threats.md#thr-331) |
| Trade | Protects integrity. Costs availability. |
| Where | [`engine/daemon/reload.zig`](../../engine/daemon/reload.zig) |
| What you see | Status never pairs a new configuration with the old readiness state; `READY` follows a passing check. |
| Proven by | [`tests/proofs/operator-surfaces/recovered-owner-readiness.rb`](../../tests/proofs/operator-surfaces/recovered-owner-readiness.rb): 3 of 3 cases passed on a development build after 0.5.5. |
| Not shown | That the two become visible in a single step. The visible outcomes (readiness, restored bans, a rejected reload) are proven. |
| Limits | A later event can change readiness after a valid reply. |

### CTL-045

| Field | Detail |
|---|---|
| What fail2zig does | The daemon identifies each socket peer from kernel credentials and requires root or its own uid for any change, including each chunk of a list load. |
| Stops | [THR-100](threats.md#thr-100), [THR-108](threats.md#thr-108) |
| Trade | Protects integrity. Costs availability. |
| Where | [`engine/net/ipc_auth.zig`](../../engine/net/ipc_auth.zig), [`engine/net/load_v1.zig`](../../engine/net/load_v1.zig) |
| What you see | A monitoring user can read status. A protected change returns 403. |
| Proven by | [`tests/proofs/operator-surfaces/monitor-refused-mutation.rb`](../../tests/proofs/operator-surfaces/monitor-refused-mutation.rb): 21 of 21 cases passed on a development build after 0.5.5. |

### CTL-046

| Field | Detail |
|---|---|
| What fail2zig does | A `repair-source` is bound to its token and target in the state file. A repeat with the same token returns the recorded outcome and changes nothing. |
| Stops | [THR-101](threats.md#thr-101), [THR-205](threats.md#thr-205) |
| Trade | Protects integrity. Costs availability. |
| Where | [`engine/daemon/publish.zig`](../../engine/daemon/publish.zig), [`engine/daemon/admin.zig`](../../engine/daemon/admin.zig), [`engine/store/source_repair.zig`](../../engine/store/source_repair.zig) |
| What you see | The repeated command returns the first outcome. A different token after the repair, or the token used on another source, is refused. |
| Proven by | [`tests/proofs/operator-surfaces/source-repair-token.rb`](../../tests/proofs/operator-surfaces/source-repair-token.rb): 5 of 5 cases passed on 0.5.4. |
| Limits | Replay of other admin requests by request id is a separate mechanism ([CTL-117](#ctl-117)). |

### CTL-047

| Field | Detail |
|---|---|
| What fail2zig does | Each audited admin operation writes a log line with the command, the peer's uid and the outcome. |
| Stops | [THR-102](threats.md#thr-102) |
| Trade | Protects integrity. |
| Where | [`engine/daemon/admin.zig`](../../engine/daemon/admin.zig) |
| What you see | The daemon log has an `audit:` line with the peer uid and outcome for each request. |
| Proven by | [`tests/proofs/operator-surfaces/administrative-audit-fields.rb`](../../tests/proofs/operator-surfaces/administrative-audit-fields.rb): 5 of 5 cases passed on 0.5.2. |
| Not shown | Matching a pending reply to its final outcome, and every kind of command. A sample of applied and refused operations was run. |
| Limits | A request refused while it is still being parsed writes no audit line ([CTL-106](#ctl-106)). When a reply is sent as pending, the final outcome is logged later under the same request id ([CTL-114](#ctl-114)). |

### CTL-048

| Field | Detail |
|---|---|
| What fail2zig does | Lookups of an address, ban records, lists and exports are for administrators only. Status shown to a monitoring user hides list names. |
| Stops | [THR-104](threats.md#thr-104) |
| Trade | Protects confidentiality. Costs availability. |
| Where | [`engine/daemon/query_lists.zig`](../../engine/daemon/query_lists.zig), [`engine/daemon/query_status.zig`](../../engine/daemon/query_status.zig), [`engine/net/ipc_auth.zig`](../../engine/net/ipc_auth.zig) |
| What you see | A monitoring user gets a refusal for a private query, or a redacted field. |
| Proven by | [`tests/proofs/operator-surfaces/monitor-private-projections.rb`](../../tests/proofs/operator-surfaces/monitor-private-projections.rb): 17 of 17 cases passed on 0.5.4. |
| Limits | Monitoring peers can still see aggregate counts. |

### CTL-049

| Field | Detail |
|---|---|
| What fail2zig does | Socket frames are limited to 1 MiB and command bodies to 16 KiB. The daemon serves at most 8 connections and keeps the last for root and the daemon's account; a refused connection is told the daemon is busy. An unfinished frame is dropped after 5 seconds, an unread reply after 5 seconds and an idle connection after 30 seconds. |
| Stops | [THR-106](threats.md#thr-106) |
| Trade | Protects availability, at some cost to availability. |
| Where | [`engine/net/ipc.zig`](../../engine/net/ipc.zig) |
| What you see | A refused client prints `Daemon busy: all control connections in use; retry.` and exits 3. Bad framing is refused and timed-out connections close. |
| Proven by | [`tests/proofs/operator-surfaces/control-socket-limits.rb`](../../tests/proofs/operator-surfaces/control-socket-limits.rb): 5 of 5 cases passed on 0.5.2. |
| Not shown | The 16 KiB body limit and some connection clean-up paths were not triggered. Socket frames are not fuzzed yet. |
| Limits | Group members share 7 connections and can crowd each other out. Root's own clients can fill all 8. |

### CTL-050

| Field | Detail |
|---|---|
| What fail2zig does | Paged queries, export pages and the bans returned by lookup are limited in size. |
| Stops | [THR-110](threats.md#thr-110) |
| Trade | Protects availability, at some cost to availability. |
| Where | [`engine/net/query_v1.zig`](../../engine/net/query_v1.zig), [`engine/daemon/query_history.zig`](../../engine/daemon/query_history.zig), [`engine/daemon/query_lists.zig`](../../engine/daemon/query_lists.zig), [`engine/ban/limits.zig`](../../engine/ban/limits.zig) |
| What you see | The caller gets a limited page or a limit response. |
| Proven by | [`tests/proofs/operator-surfaces/history-response-bound.rb`](../../tests/proofs/operator-surfaces/history-response-bound.rb): 2 of 2 cases passed on 0.5.2. |
| Limits | Storage queries take turns on one reader and share a lock with the worker when they copy live state. The page limit bounds reply size. Total response time depends on the other requests and on storage ([CTL-114](#ctl-114)). |

### CTL-106

| Field | Detail |
|---|---|
| What fail2zig does | Every admin command the daemon accepts is audited. A list load is attributed to the peer that started it and audited once with its final outcome; its chunks write no audit lines of their own. |
| Stops | [THR-103](threats.md#thr-103) |
| Trade | Protects integrity. |
| Where | [`engine/daemon/admin_list.zig`](../../engine/daemon/admin_list.zig), [`engine/platform/audit.zig`](../../engine/platform/audit.zig) |
| What you see | The audit lines for a load's start and end share its load id. Chunks write none. Firewall withdrawal and migration activation each write one. |
| Proven by | [`tests/proofs/operator-surfaces/administrative-audit-new-kinds.rb`](../../tests/proofs/operator-surfaces/administrative-audit-new-kinds.rb): 8 of 8 cases passed on 0.5.2. |

### CTL-114

| Field | Detail |
|---|---|
| What fail2zig does | The event loop serves health, status and shutdown signals while the worker handles a command or a separate reader waits on SQLite. The reader takes one storage query at a time. Each reply belongs to the connection that sent the request, even if its slot is reused. An unfinished command or reload gets a pending reply at its deadline and the daemon audits the outcome under the same request id. A reload reports the old configuration as kept only if it rolled back before commit. |
| Stops | [THR-107](threats.md#thr-107), [THR-110](threats.md#thr-110), [THR-321](threats.md#thr-321), [THR-322](threats.md#thr-322) |
| Trade | Protects availability and integrity. |
| Where | [`engine/daemon/reply.zig`](../../engine/daemon/reply.zig), [`engine/daemon/admin.zig`](../../engine/daemon/admin.zig), [`engine/daemon/worker.zig`](../../engine/daemon/worker.zig), [`engine/daemon/daemon.zig`](../../engine/daemon/daemon.zig), [`engine/daemon/reload.zig`](../../engine/daemon/reload.zig), [`engine/daemon/query_reader.zig`](../../engine/daemon/query_reader.zig), [`engine/net/ipc.zig`](../../engine/net/ipc.zig), [`engine/platform/event_loop.zig`](../../engine/platform/event_loop.zig) |
| What you see | A reply with outcome `pending` and a request id; audit lines with `outcome=pending` and then the final outcome under the same id. |
| Proven by | [`tests/proofs/operator-surfaces/admin-deadline-reply.rb`](../../tests/proofs/operator-surfaces/admin-deadline-reply.rb) and [`tests/proofs/operator-surfaces/storage-query-isolation.rb`](../../tests/proofs/operator-surfaces/storage-query-isolation.rb): 12 of 12 cases passed on a development build after 0.5.5. |
| Not shown | The reload replies for an uncertain or partly applied commit; the proof cannot trigger them. |
| Limits | Storage queries can wait behind one another. If a storage query has no reply 30 seconds after acceptance, its connection closes. If SQLite is locked, detection and new bans stop, and most commands are refused or stay pending. Firewall withdrawal remains available. The event loop still reads and parses the configuration file during a reload. |

### CTL-117

| Field | Detail |
|---|---|
| What fail2zig does | Each admin change carries a request id, so a repeated request is applied once. A repeated list chunk is applied once, by its session and chunk number. |
| Stops | [THR-358](threats.md#thr-358) |
| Trade | Protects integrity. |
| Where | [`engine/store/admin.zig`](../../engine/store/admin.zig), [`engine/daemon/admin.zig`](../../engine/daemon/admin.zig), [`engine/daemon/admin_list.zig`](../../engine/daemon/admin_list.zig), [`engine/net/load_v1.zig`](../../engine/net/load_v1.zig) |
| What you see | The repeated request returns the recorded outcome. Nothing changes a second time in the state file or the kernel, and the audit shows one change. |
| Proven by | [`tests/proofs/operator-surfaces/admin-request-replay.rb`](../../tests/proofs/operator-surfaces/admin-request-replay.rb): 5 of 5 cases passed on 0.5.4. |

### CTL-118

| Field | Detail |
|---|---|
| What fail2zig does | The daemon serves its admin socket only while the socket's directory is owned by root or the service user and open to no one else. Otherwise it refuses new connections and logs why, and it resumes on the same socket within a second of the directory being made safe. |
| Stops | [THR-359](threats.md#thr-359) |
| Trade | Protects integrity. Costs availability. |
| Where | [`engine/net/ipc.zig`](../../engine/net/ipc.zig) |
| What you see | The daemon log has `ipc: refusing to serve '<path>': <reason>`. |
| Proven by | [`tests/proofs/operator-surfaces/socket-directory-admission.rb`](../../tests/proofs/operator-surfaces/socket-directory-admission.rb): 5 of 5 cases passed on 0.5.2. |
| Limits | No admin or monitor access while the directory is unsafe. |

### CTL-119

| Field | Detail |
|---|---|
| What fail2zig does | Each reason an address is banned is kept as its own claim. Ending one leaves every other claim in force. |
| Stops | [THR-361](threats.md#thr-361) |
| Trade | Protects integrity. |
| Where | [`engine/store/ban_records.zig`](../../engine/store/ban_records.zig), [`engine/store/ban_operator.zig`](../../engine/store/ban_operator.zig), [`engine/store/list_edition.zig`](../../engine/store/list_edition.zig) |
| What you see | When an operator lifts a ban that overlaps a jail's detection ban, the reply names the remaining protection. The jail's ban stays in force until it ends. |
| Proven by | [`tests/proofs/enforcement-storage/shared-firewall-owners.rb`](../../tests/proofs/enforcement-storage/shared-firewall-owners.rb): 9 of 9 cases passed on 0.5.2. |
| Not shown | The shared entries in these cases come from detections, operator bans and lists. They do not isolate expiry of a configured banip claim ([GUAR-041](guarantees.md#guar-041)). |
| Limits | Ending one claim can leave the address blocked; inspect it with lookup. |

### CTL-125

| Field | Detail |
|---|---|
| What fail2zig does | A list reaches the daemon as one load over the admin socket. The load declares its name and count, sends chunks of at most 512 entries, and takes effect only at a commit whose counts match. One load runs at a time, at most 64 lists are held, and a load idle for 60 seconds is abandoned and never enforced. |
| Stops | [THR-368](threats.md#thr-368), [THR-369](threats.md#thr-369) |
| Trade | Protects integrity and availability, at some cost to availability. |
| Where | [`engine/daemon/admin_list.zig`](../../engine/daemon/admin_list.zig), [`engine/store/list_load.zig`](../../engine/store/list_load.zig), [`engine/net/load_v1.zig`](../../engine/net/load_v1.zig) |
| What you see | Only a committed list is enforced. An abandoned load is recorded with its outcome. |
| Proven by | [`tests/proofs/enforcement-storage/list-load-session.rb`](../../tests/proofs/enforcement-storage/list-load-session.rb): 40 of 40 cases passed on 0.5.2. |
| Limits | The load is audited as one operation; a chunk has no audit line of its own ([RSK-030](risks.md#rsk-030)). A list name is 1 to 32 safe characters. |

## Controls at BND-003 The HTTP monitoring listener

### CTL-020

| Field | Detail |
|---|---|
| What fail2zig does | Status names each failing source with its cause, uses the daemon's clock for jail times, and reports used and allocated state-file pages separately. |
| Stops | [THR-121](threats.md#thr-121) |
| Trade | Protects integrity. |
| Where | [`engine/daemon/query_status.zig`](../../engine/daemon/query_status.zig), [`engine/daemon/publish.zig`](../../engine/daemon/publish.zig), [`engine/store/footprint.zig`](../../engine/store/footprint.zig) |
| What you see | Status gives a cause for a failing source and shows used pages beside allocated pages. |
| Proven by | [`tests/proofs/operator-surfaces/source-and-storage-status.rb`](../../tests/proofs/operator-surfaces/source-and-storage-status.rb): 7 of 7 cases passed on a development build after 0.5.5. |
| Not shown | The daemon clock was not changed independently in the proof. |
| Limits | A truncated source listing or an unknown cause can still limit diagnosis. |

### CTL-051

| Field | Detail |
|---|---|
| What fail2zig does | The HTTP listener answers `GET` for metrics, health and a redacted status only, and refuses the ban-list route. |
| Stops | [THR-122](threats.md#thr-122), [THR-125](threats.md#thr-125) |
| Trade | Protects confidentiality. |
| Where | [`engine/net/http.zig`](../../engine/net/http.zig), [`engine/daemon/command.zig`](../../engine/daemon/command.zig), [`engine/daemon/query_status.zig`](../../engine/daemon/query_status.zig) |
| What you see | `GET /api/bans` returns 403, other methods are refused, and status carries no source paths. |
| Proven by | [`tests/proofs/operator-surfaces/monitor-http-routes.rb`](../../tests/proofs/operator-surfaces/monitor-http-routes.rb): 6 of 6 cases passed on 0.5.2. |
| Limits | Jail names, counts and health are visible to anyone who can reach the port ([ASM-009](guarantees.md#asm-009)). |

### CTL-052

| Field | Detail |
|---|---|
| What fail2zig does | The HTTP listener keeps at most 16 connections, reads at most 8 KiB of request headers, caps the response size and drops a connection older than its deadline. |
| Stops | [THR-123](threats.md#thr-123) |
| Trade | Protects availability, at some cost to availability. |
| Where | [`engine/net/http.zig`](../../engine/net/http.zig) |
| What you see | Excess connections are closed and oversized headers get 413. |
| Proven by | [`tests/proofs/operator-surfaces/http-request-limits.rb`](../../tests/proofs/operator-surfaces/http-request-limits.rb): 4 of 4 cases passed on 0.5.4. |
| Not shown | No supported state produces a response over the cap, so that refusal was not exercised. |
| Limits | A slow reader can receive an incomplete response. |

### CTL-097

| Field | Detail |
|---|---|
| What fail2zig does | The HTTP listener accepts at most 16 connections per wake-up and closes idle connections on its own timer. Its documentation lists exactly the routes it serves. |
| Stops | [THR-124](threats.md#thr-124), [THR-126](threats.md#thr-126) |
| Trade | Protects availability. |
| Where | [`engine/net/http.zig`](../../engine/net/http.zig), [`engine/runtime/resource_budget.zig`](../../engine/runtime/resource_budget.zig), [`docs/reference/api.md`](../reference/api.md) |
| What you see | An idle client is closed 5 to 6 seconds after it connects, and a waiting client is still answered after a burst. |
| Proven by | [`tests/proofs/operator-surfaces/http-listener-bounds.rb`](../../tests/proofs/operator-surfaces/http-listener-bounds.rb): 3 of 3 cases passed on 0.5.4. |
| Not shown | The listener proof checks idle connections and bursts. [CTL-051](#ctl-051) exercises the routes. A source review compared the dispatcher with the [API reference](../reference/api.md) for [THR-126](threats.md#thr-126). |
| Limits | The listener's file descriptors count against the daemon's control-connection budget. |

## Controls at BND-004 The configuration and the files it names

### CTL-073

| Field | Detail |
|---|---|
| What fail2zig does | Start-up validates the configured standing ban ceiling and the retention range, and reports old ban-length settings that are now ignored. |
| Stops | [THR-332](threats.md#thr-332) |
| Trade | Protects integrity. Costs availability. |
| Where | [`engine/config/parser.zig`](../../engine/config/parser.zig), [`engine/ban/limits.zig`](../../engine/ban/limits.zig) |
| What you see | A refused write mode produces a configuration error before startup proceeds. |
| Proven by | [`tests/proofs/supply-config-migration/config-parsing.rb`](../../tests/proofs/supply-config-migration/config-parsing.rb): 6 of 6 cases passed on 0.5.2. |

### CTL-074

| Field | Detail |
|---|---|
| What fail2zig does | Custom rule and ignore files are opened and checked by descriptor (a regular file owned by root or the daemon, not writable by group or others) and bounded in size. Time-zone files have their directory chain and file checked for owner, type and size. |
| Stops | [THR-328](threats.md#thr-328) |
| Trade | Protects integrity. Costs availability. |
| Where | [`engine/config/consumer_plan.zig`](../../engine/config/consumer_plan.zig), [`engine/time/timezone.zig`](../../engine/time/timezone.zig) |
| What you see | An unsafe or oversized file fails the whole configuration. |
| Proven by | [`tests/proofs/supply-config-migration/trusted-config-dependencies.rb`](../../tests/proofs/supply-config-migration/trusted-config-dependencies.rb): 4 of 4 cases passed on 0.5.2. |
| Not shown | The ignore-file size limit and the time-zone path checks. |
| Limits | Directories above a rule or ignore file are not checked ([ASM-003](guarantees.md#asm-003)). |

### CTL-075

| Field | Detail |
|---|---|
| What fail2zig does | A reload commits the new configuration, and the changes that depend on it, to the state file before the running settings change. |
| Stops | [THR-331](threats.md#thr-331) |
| Trade | Protects integrity. Costs availability. |
| Where | [`engine/daemon/reload.zig`](../../engine/daemon/reload.zig), [`engine/store/admin.zig`](../../engine/store/admin.zig) |
| What you see | A rejected reload leaves the previous configuration in force. |
| Proven by | [`tests/proofs/supply-config-migration/policy-reload-publication.rb`](../../tests/proofs/supply-config-migration/policy-reload-publication.rb): 5 of 5 cases passed on 0.5.2. |
| Limits | After a commit whose result is uncertain, the reply says so instead of claiming the old configuration was kept ([CTL-114](#ctl-114)). |

### CTL-076

| Field | Detail |
|---|---|
| What fail2zig does | Start-up refuses a configuration in which the state file, its sidecar files, the socket or a watched log are the same object, comparing both paths and existing files. |
| Stops | [THR-334](threats.md#thr-334) |
| Trade | Protects integrity. Costs availability. |
| Where | [`engine/config/paths.zig`](../../engine/config/paths.zig), [`engine/daemon/daemon.zig`](../../engine/daemon/daemon.zig) |
| What you see | Start-up stops and names the collision. |
| Proven by | [`tests/proofs/supply-config-migration/runtime-path-collisions.rb`](../../tests/proofs/supply-config-migration/runtime-path-collisions.rb): 9 of 9 cases passed on 0.5.2. |
| Limits | The log target and paths added by a reload are covered by [CTL-095](#ctl-095). |

### CTL-095

| Field | Detail |
|---|---|
| What fail2zig does | Start and reload accept the configuration the same way: a regular file, not a symbolic link, not writable by others or by a non-root group, read from the descriptor that was checked. The log target and every watched path are checked for collisions both times. A change to the log level alone applies. |
| Stops | [THR-320](threats.md#thr-320), [THR-324](threats.md#thr-324), [THR-325](threats.md#thr-325), [THR-326](threats.md#thr-326), [THR-327](threats.md#thr-327), [THR-330](threats.md#thr-330) |
| Trade | Protects integrity. Costs availability. |
| Where | [`engine/config/config.zig`](../../engine/config/config.zig), [`engine/config/paths.zig`](../../engine/config/paths.zig), [`engine/daemon/reload.zig`](../../engine/daemon/reload.zig), [`engine/main.zig`](../../engine/main.zig) |
| What you see | Start or reload refuses with the path and the reason. A level-only reload reports applied. |
| Proven by | [`tests/proofs/supply-config-migration/config-admission.rb`](../../tests/proofs/supply-config-migration/config-admission.rb): 10 of 10 cases passed on 0.5.2. |
| Limits | A configuration owned by a non-root account produces a warning, not a refusal. Reopening the log on `SIGUSR1` does not repeat the collision check. |

### CTL-107

| Field | Detail |
|---|---|
| What fail2zig does | A reload that arrives while storage rebuilds after a previous change waits for the rebuild, up to the reload's 2-second limit, then applies. Past the limit it is refused with advice to retry. A real storage fault still refuses at once. |
| Stops | [THR-333](threats.md#thr-333) |
| Trade | Protects availability, at some cost to availability. |
| Where | [`engine/platform/storage_health.zig`](../../engine/platform/storage_health.zig), [`engine/daemon/reload.zig`](../../engine/daemon/reload.zig) |
| What you see | Both reloads report applied. Past the limit the refusal reads `reload refused: storage is still recovering from the previous change; retry.` |
| Proven by | [`tests/proofs/supply-config-migration/config-admission.rb`](../../tests/proofs/supply-config-migration/config-admission.rb): 1 of 1 case passed on 0.5.2. This is the second reload case in [CTL-095](#ctl-095). Both reloads applied and the resulting configuration matched the requests. |
| Not shown | The shared case finishes before the deadline. It does not exercise the timeout or a storage fault. |
| Limits | The wait is at most 2 seconds. |

## Controls at BND-005 The state file read back from disk

### CTL-007

| Field | Detail |
|---|---|
| What fail2zig does | Ban and tracking counts are computed from the stored rows when the state file is opened, and updated only when a change commits. |
| Stops | [THR-213](threats.md#thr-213) |
| Trade | Protects availability. |
| Where | [`engine/store/store.zig`](../../engine/store/store.zig), [`engine/store/ban_records.zig`](../../engine/store/ban_records.zig) |
| What you see | Nothing in normal operation. |
| Proven by | [`tests/proofs/enforcement-storage/crash-campaign.rb`](../../tests/proofs/enforcement-storage/crash-campaign.rb): 1 of 1 case passed on 0.5.2. |

### CTL-008

| Field | Detail |
|---|---|
| What fail2zig does | The runtime database connection reuses prepared statements through a 512-slot cache that compares the exact SQL text and releases bound values after each use. |
| Stops | [THR-213](threats.md#thr-213) |
| Trade | Protects availability. |
| Where | [`engine/store/store.zig`](../../engine/store/store.zig) |
| What you see | Nothing in normal operation. |
| Proven by | No repeatable script. Shown once on an earlier release: runs with the cache produced byte-identical state. |
| Not shown | Cache lookups and occupancy are not visible from outside. |
| Limits | Cached statements hold connection memory. |

### CTL-009

| Field | Detail |
|---|---|
| What fail2zig does | Closed records that are eligible for removal are deleted oldest first, 4,096 at a time, with their details. |
| Stops | [THR-215](threats.md#thr-215) |
| Trade | Protects availability, at some cost to availability. |
| Where | [`engine/store/record_retention.zig`](../../engine/store/record_retention.zig), [`engine/daemon/worker.zig`](../../engine/daemon/worker.zig) |
| What you see | Eligible rows are removed over successive passes. |
| Proven by | [`tests/proofs/enforcement-storage/retry-detail-reclamation.rb`](../../tests/proofs/enforcement-storage/retry-detail-reclamation.rb): 2 of 2 cases passed on 0.5.2. |
| Limits | A large backlog takes several passes. |

### CTL-012

| Field | Detail |
|---|---|
| What fail2zig does | State written under an earlier identity for a custom rule is carried over to the current one only when the whole earlier identity is proven, in one transaction. |
| Stops | [THR-201](threats.md#thr-201) |
| Trade | Protects integrity. Costs availability. |
| Where | [`engine/runtime/custom_rebind.zig`](../../engine/runtime/custom_rebind.zig), [`engine/store/custom_rebind.zig`](../../engine/store/custom_rebind.zig), [`engine/store/store.zig`](../../engine/store/store.zig) |
| What you see | Start-up rejects an earlier identity that conflicts. |
| Proven by | No repeatable script. Shown once on an earlier release: a state file of 131,072 bans converted, reached ready and restarted. |
| Not shown | The public documentation does not list which earlier identities are compatible, so no outside proof was written. |
| Limits | Rollback of a large carry-over late in the step has not been shown. |

### CTL-014

| Field | Detail |
|---|---|
| What fail2zig does | When a jail is removed, its active and configured bans are ended a page at a time. Its standing detection bans stay, still attributed to it, and can be released later. |
| Stops | [THR-207](threats.md#thr-207) |
| Trade | Protects availability, at some cost to availability. |
| Where | [`engine/daemon/retirement.zig`](../../engine/daemon/retirement.zig), [`engine/runtime/effect_retirement.zig`](../../engine/runtime/effect_retirement.zig), [`engine/store/ban_origins.zig`](../../engine/store/ban_origins.zig), [`engine/store/standing_work.zig`](../../engine/store/standing_work.zig), [`engine/store/jail_lifecycle.zig`](../../engine/store/jail_lifecycle.zig) |
| What you see | Removal can finish after reload returns. Startup resumes unfinished withdrawals before accepting new work. If the daemon cannot verify them, it reports the failure and leaves the work pending. |
| Proven by | [`tests/proofs/enforcement-storage/jail-retirement-ownership.rb`](../../tests/proofs/enforcement-storage/jail-retirement-ownership.rb): 4 of 4 cases passed on 0.5.2. |

### CTL-021

| Field | Detail |
|---|---|
| What fail2zig does | The daemon removes consumed source records in the transaction that finishes them. It keeps the current source position. Placements and closed ban records carry their own evidence. |
| Stops | [THR-208](threats.md#thr-208) |
| Trade | Protects availability, at some cost to availability. |
| Where | [`engine/store/record_cleanup.zig`](../../engine/store/record_cleanup.zig), [`engine/store/source_positions.zig`](../../engine/store/source_positions.zig), [`engine/store/record_commit.zig`](../../engine/store/record_commit.zig), [`engine/store/group_commit.zig`](../../engine/store/group_commit.zig) |
| What you see | The current source position survives removal of older groups. |
| Proven by | [`tests/proofs/enforcement-storage/retained-record-anchors.rb`](../../tests/proofs/enforcement-storage/retained-record-anchors.rb): 2 of 2 cases passed on 0.5.2. |

### CTL-026

| Field | Detail |
|---|---|
| What fail2zig does | Before the upgrade changes the state file's schema, it verifies a private backup and puts it in place. A finished backup can be told apart from an interrupted partial copy. |
| Stops | [THR-209](threats.md#thr-209) |
| Trade | Protects availability, at some cost to availability. |
| Where | [`engine/store/upgrade30_backup.zig`](../../engine/store/upgrade30_backup.zig), [`engine/store/upgrade30.zig`](../../engine/store/upgrade30.zig) |
| What you see | A successful upgrade leaves a private recovery copy beside the database. A retry keeps an existing finished backup and reports the collision. |
| Proven by | [`tests/proofs/supply-config-migration/schema29-backup-publication.rb`](../../tests/proofs/supply-config-migration/schema29-backup-publication.rb): 2 of 2 cases passed on 0.5.2. |
| Limits | An interruption between finishing the backup and committing the new schema can need operator action ([RSK-005](risks.md#rsk-005)). The proof starts from a leftover partial file and an existing verified backup. |

### CTL-027

| Field | Detail |
|---|---|
| What fail2zig does | A kernel answer is applied only to the current version of an address's ban, so a reply to an older request cannot confirm a newer one. |
| Stops | [THR-206](threats.md#thr-206) |
| Trade | Protects integrity. Costs availability. |
| Where | [`engine/store/ban_records.zig`](../../engine/store/ban_records.zig), [`engine/runtime/effect_dispatch.zig`](../../engine/runtime/effect_dispatch.zig) |
| What you see | Adding an overlapping active ban creates a new version, and confirmation is recorded against it. |
| Proven by | [`tests/proofs/enforcement-storage/current-revision-confirmation.rb`](../../tests/proofs/enforcement-storage/current-revision-confirmation.rb): 2 of 2 cases passed on 0.5.2. A diagnostic build pauses the daemon before the confirmation is recorded. |
| Not shown | Delivery of a delayed kernel reply for an older version. The proof observes the earlier confirmation while the new version is outstanding, and again after it is confirmed. |

### CTL-028

| Field | Detail |
|---|---|
| What fail2zig does | Each banned address has a version that advances as its claims change, and only a kernel answer for the current version confirms it. The record is removed after the last claim ends and the kernel confirms the address is gone. |
| Stops | [THR-207](threats.md#thr-207) |
| Trade | Protects integrity. |
| Where | [`engine/store/ban_records.zig`](../../engine/store/ban_records.zig) |
| What you see | After the final release and confirmed removal, the record is gone. A later ban on the same address gets its own kernel confirmation. |
| Proven by | [`tests/proofs/enforcement-storage/released-owner-reacquisition.rb`](../../tests/proofs/enforcement-storage/released-owner-reacquisition.rb): 6 of 6 cases passed on 0.5.2. |
| Not shown | Delivery of an earlier kernel reply after the final release and a new ban. |

### CTL-029

| Field | Detail |
|---|---|
| What fail2zig does | A source's bookkeeping record is removed once the source records and failure counts that depend on it are gone. |
| Stops | [THR-215](threats.md#thr-215) |
| Trade | Protects availability, at some cost to availability. |
| Where | [`engine/store/record_cleanup.zig`](../../engine/store/record_cleanup.zig) |
| What you see | Leftover records are removed over successive passes. |
| Proven by | No repeatable script. Shown once on an earlier release: the number of stored rows levelled off under the workload tested. The run did not reach the maximum number of distinct entries. |

### CTL-059

| Field | Detail |
|---|---|
| What fail2zig does | Before using a state file the daemon checks that the directory and the file belong to its own uid with no access for group or others, takes an exclusive lock, and confirms the locked file is still the one the path names. New state files and backups are created owner-only. |
| Stops | [THR-200](threats.md#thr-200), [THR-212](threats.md#thr-212), [THR-220](threats.md#thr-220) |
| Trade | Protects integrity. Costs availability. |
| Where | [`engine/config/paths.zig`](../../engine/config/paths.zig), [`engine/store/open.zig`](../../engine/store/open.zig), [`engine/store/upgrade30_backup.zig`](../../engine/store/upgrade30_backup.zig) |
| What you see | An unsafe state path, or a second writer, refuses the start before the file is used. |
| Proven by | [`tests/proofs/enforcement-storage/state-path-admission.rb`](../../tests/proofs/enforcement-storage/state-path-admission.rb): 9 of 9 cases passed on 0.5.2. |
| Not shown | Swapping the file during the open. Inside a directory only its owner can write, that needs the owner's authority already. |
| Limits | The owning account can still edit its own state ([RSK-010](risks.md#rsk-010)). |

### CTL-060

| Field | Detail |
|---|---|
| What fail2zig does | A detection's bans, claims, failure counts and source position are committed in one transaction. |
| Stops | [THR-202](threats.md#thr-202) |
| Trade | Protects integrity. Costs availability. |
| Where | [`engine/source/record_pipeline.zig`](../../engine/source/record_pipeline.zig), [`engine/store/ban_decision.zig`](../../engine/store/ban_decision.zig), [`engine/store/record_commit.zig`](../../engine/store/record_commit.zig), [`engine/store/group_commit.zig`](../../engine/store/group_commit.zig) |
| What you see | Restart resumes from the committed record without duplicating its outcome. |
| Proven by | [`tests/proofs/enforcement-storage/receipt-checkpoint-restart.rb`](../../tests/proofs/enforcement-storage/receipt-checkpoint-restart.rb): 5 of 5 cases passed on 0.5.2. |

### CTL-061

| Field | Detail |
|---|---|
| What fail2zig does | Stored bans and ban records are validated when read: addresses and networks, enumerated values, strike ranges and flag bits. |
| Stops | [THR-203](threats.md#thr-203), [THR-373](threats.md#thr-373) |
| Trade | Protects integrity. Costs availability. |
| Where | [`engine/store/ban_records.zig`](../../engine/store/ban_records.zig), [`engine/store/record_reads.zig`](../../engine/store/record_reads.zig) |
| What you see | An invalid stored ban fails the rebuild at start. A detection on an address whose latest record has an invalid strike or end reason fails before a ban is placed. |
| Proven by | [`tests/proofs/enforcement-storage/stored-scope-validation.rb`](../../tests/proofs/enforcement-storage/stored-scope-validation.rb): 11 of 11 cases passed on 0.5.2. |
| Limits | Release 0.5.0 could use a closed record with an unknown end reason to assign the next strike; 0.5.1 refuses that record. An account that owns the state file can still write history that is consistent and false ([RSK-010](risks.md#rsk-010)). |

### CTL-096

| Field | Detail |
|---|---|
| What fail2zig does | A stored source position is used only when each field has the SQLite storage type it was written with. Otherwise ingestion stops with `InvalidRecord` before the source moves. |
| Stops | [THR-204](threats.md#thr-204) |
| Trade | Protects integrity. Costs availability. |
| Where | [`engine/store/source_positions.zig`](../../engine/store/source_positions.zig), [`docs/architecture.md`](../architecture.md) |
| What you see | The log names `InvalidRecord` and the source does not advance. |
| Proven by | [`tests/proofs/enforcement-storage/checkpoint-storage-class.rb`](../../tests/proofs/enforcement-storage/checkpoint-storage-class.rb): 2 of 2 cases passed on 0.5.2. |
| Limits | Other tables rely on their schema constraints. |

### CTL-110

| Field | Detail |
|---|---|
| What fail2zig does | Closed ban records are kept for the configured retention and removed in limited passes. |
| Stops | [THR-221](threats.md#thr-221), [THR-374](threats.md#thr-374) |
| Trade | Protects availability. Costs confidentiality. |
| Where | [`engine/store/record_retention.zig`](../../engine/store/record_retention.zig), [`engine/ban/limits.zig`](../../engine/ban/limits.zig) |
| What you see | Expired records leave history. Younger records and live bans remain. |
| Proven by | [`tests/proofs/enforcement-storage/confirmed-history-retention.rb`](../../tests/proofs/enforcement-storage/confirmed-history-retention.rb): 3 of 3 cases passed on 0.5.4. |
| Not shown | This script checks age-based cleanup. [CTL-025](#ctl-025) covers closed records under space pressure. |
| Limits | The configured retention is a target. State pressure can shorten it. |

### CTL-124

| Field | Detail |
|---|---|
| What fail2zig does | A move from an active ban to a standing one runs in a fixed order: the standing claim is saved, the kernel confirms the standing entry, and only then does the active ban end. After a kill, a replay ends with one standing ban and the strike count unchanged. |
| Stops | [THR-370](threats.md#thr-370) |
| Trade | Protects integrity. |
| Where | [`engine/store/standing_move.zig`](../../engine/store/standing_move.zig), [`engine/runtime/standing_batch.zig`](../../engine/runtime/standing_batch.zig), [`engine/store/standing_work.zig`](../../engine/store/standing_work.zig) |
| What you see | The move is pending until the standing entry is installed. A late install can leave the gap recorded in [RSK-021](risks.md#rsk-021). |
| Proven by | [`tests/proofs/enforcement-storage/standing-move-order.rb`](../../tests/proofs/enforcement-storage/standing-move-order.rb): 5 of 5 cases passed on 0.5.2. The proof exercised three crash points. |
| Limits | A move can stay pending past the old active deadline ([RSK-021](risks.md#rsk-021)). |

### CTL-129

| Field | Detail |
|---|---|
| What fail2zig does | The upgrade verifies a backup before converting. It converts a page at a time and commits progress with each page, so an interrupted upgrade resumes. Standing bans carried over are installed before the old active rules are removed. |
| Stops | [THR-372](threats.md#thr-372) |
| Trade | Protects integrity. Costs availability. |
| Where | [`engine/store/upgrade30_backup.zig`](../../engine/store/upgrade30_backup.zig), [`engine/store/upgrade30.zig`](../../engine/store/upgrade30.zig), [`engine/store/upgrade30_count.zig`](../../engine/store/upgrade30_count.zig), [`engine/store/upgrade30_history.zig`](../../engine/store/upgrade30_history.zig), [`engine/runtime/upgrade30.zig`](../../engine/runtime/upgrade30.zig), [`engine/runtime/upgrade30_kernel.zig`](../../engine/runtime/upgrade30_kernel.zig) |
| What you see | The startup log reports upgrade progress. A later start resumes where it stopped, using the original recorded moment. |
| Proven by | [`tests/proofs/supply-config-migration/schema29-upgrade.rb`](../../tests/proofs/supply-config-migration/schema29-upgrade.rb): 18 of 18 cases passed on 0.5.6. Nine interrupted upgrades resumed with the same bans and the same recorded moment. A kill after the first page of 4,096 stored request outcomes kept all of them and the backup. |
| Not shown | The cases do not measure how long the iptables chain takes to refill. |
| Limits | The first start needs disk space for the backup and waits for the conversion. On iptables, active bans are absent while their chain is refilled. |

### CTL-130

| Field | Detail |
|---|---|
| What fail2zig does | The upgrade check loads the new configuration and reads the state file without contacting the daemon. It previews the result and refuses an unsupported state before anything is installed. |
| Stops | [THR-375](threats.md#thr-375) |
| Trade | Protects availability and integrity. |
| Where | [`engine/cli/upgrade_check.zig`](../../engine/cli/upgrade_check.zig), [`engine/store/upgrade30_count.zig`](../../engine/store/upgrade30_count.zig), [`scripts/install.sh`](../../scripts/install.sh) |
| What you see | The command reports its verdict, counts by kind and anything blocking. A refusal by the installer leaves the running service available. |
| Proven by | [`tests/proofs/supply-config-migration/upgrade-check.rb`](../../tests/proofs/supply-config-migration/upgrade-check.rb): 5 of 5 cases passed on 0.5.4. |
| Not shown | The proof checks a fixed database. It does not measure checkpoint delay on a running instance. |
| Limits | The counts describe the state at the time of the check and may change before installation. |

### CTL-133

| Field | Detail |
|---|---|
| What fail2zig does | The check and the daemon refuse a 0.4.14 state file holding more than 16,384 active bans, counting removals still owed. The refusal leaves the database and its rules intact and creates no backup. |
| Stops | [THR-389](threats.md#thr-389) |
| Trade | Protects integrity. Costs availability. |
| Where | [`engine/daemon/daemon.zig`](../../engine/daemon/daemon.zig), [`engine/store/upgrade30_count.zig`](../../engine/store/upgrade30_count.zig), [`engine/cli/upgrade_check.zig`](../../engine/cli/upgrade_check.zig), [`engine/ban/limits.zig`](../../engine/ban/limits.zig) |
| What you see | The check and the start report the count, the limit and the remedy on 0.4.14. |
| Proven by | [`tests/proofs/supply-config-migration/active-cap-refusal.rb`](../../tests/proofs/supply-config-migration/active-cap-refusal.rb): 4 of 4 cases passed on 0.5.2. A state file with 16,384 started. 16,385 and 57,344 were refused at both the check and the start, with the database and ruleset unchanged and no backup created. |
| Limits | The operator may need to keep running 0.4.14 until the count falls ([RSK-031](risks.md#rsk-031)). |

## Controls at BND-006 Kernel firewall state shared with other tools

### CTL-001

| Field | Detail |
|---|---|
| What fail2zig does | An nftables ban counts as installed only after the kernel acknowledges the end of its atomic batch, with no error on any earlier operation in that batch. |
| Stops | [THR-232](threats.md#thr-232) |
| Trade | Protects integrity. |
| Where | [`engine/firewall/netlink.zig`](../../engine/firewall/netlink.zig), [`engine/runtime/effect_dispatch.zig`](../../engine/runtime/effect_dispatch.zig) |
| What you see | A batch the kernel rejects is never recorded or reported as an installed ban. |
| Proven by | [`tests/proofs/enforcement-storage/nft-install-acknowledgement.rb`](../../tests/proofs/enforcement-storage/nft-install-acknowledgement.rb): 2 of 2 cases passed on 0.5.2. A full kernel set rejected the second address. The daemon recorded no acknowledgement or confirmation for it. |
| Not shown | The proof does not isolate a missing batch-end acknowledgement. |
| Limits | The acknowledgement describes the moment of commit. Another administrator can change the rules afterwards; the readback in [CTL-003](#ctl-003) is there to notice. |

### CTL-002

| Field | Detail |
|---|---|
| What fail2zig does | The daemon checks active nftables entries after another tool changes them. A change to a standing set schedules a check of that set. |
| Stops | [THR-233](threats.md#thr-233), [THR-376](threats.md#thr-376) |
| Trade | Protects integrity. Costs availability. |
| Where | [`engine/runtime/effect_events.zig`](../../engine/runtime/effect_events.zig), [`engine/runtime/effect_inventory.zig`](../../engine/runtime/effect_inventory.zig), [`engine/firewall/inspection_entries.zig`](../../engine/firewall/inspection_entries.zig), [`engine/runtime/standing_check.zig`](../../engine/runtime/standing_check.zig) |
| What you see | The daemon restores a missing live ban and repairs a changed deadline outside the allowance for observation time and rounding. |
| Proven by | [`tests/proofs/enforcement-storage/external-element-reconciliation.rb`](../../tests/proofs/enforcement-storage/external-element-reconciliation.rb): 3 of 3 cases passed on 0.5.5. Separate checks at one and 16,384 bans observed one repair for each shortened or extended deadline and none for an equivalent deadline. |
| Not shown | The script does not change a deadline or a standing set. [CTL-102](#ctl-102) covers recovery of the standing marker. |
| Limits | Firewall changes made by another administrator can occur between confirmations. |

### CTL-003

| Field | Detail |
|---|---|
| What fail2zig does | The daemon reads active ban state periodically and after losing events. It checks the standing sets using a shared marker and a probe for each nonempty set. |
| Stops | [THR-233](threats.md#thr-233), [THR-241](threats.md#thr-241), [THR-376](threats.md#thr-376) |
| Trade | Protects integrity. Costs availability. |
| Where | [`engine/runtime/effect_runtime.zig`](../../engine/runtime/effect_runtime.zig), [`engine/runtime/effect_inventory.zig`](../../engine/runtime/effect_inventory.zig), [`engine/runtime/standing_check.zig`](../../engine/runtime/standing_check.zig), [`engine/daemon/command.zig`](../../engine/daemon/command.zig), [`engine/daemon/publish.zig`](../../engine/daemon/publish.zig) |
| What you see | After a failed read, status marks the last kernel count as stale. Individual confirmations and enforcing jail counts stay unknown until a fresh read succeeds. Status and lookup report which ports a ban covers from fresh evidence of the installed rules. If that evidence is stale or the rules were withdrawn, coverage is unconfirmed. |
| Proven by | [`tests/proofs/enforcement-storage/firewall-readback-cadence.rb`](../../tests/proofs/enforcement-storage/firewall-readback-cadence.rb) and [`tests/proofs/enforcement-storage/firewall-coverage.rb`](../../tests/proofs/enforcement-storage/firewall-coverage.rb): 18 of 18 cases passed on 0.5.6. |
| Not shown | The script checks stale counts on ipset and iptables only. [CTL-131](#ctl-131) checks a restore of standing state. |
| Limits | The standing check confirms a set as a whole, not each entry. |

### CTL-004

| Field | Detail |
|---|---|
| What fail2zig does | The daemon recognises the kernel's echoes of its own nftables changes, including standing ban batches, and does not treat them as foreign changes. |
| Stops | [THR-235](threats.md#thr-235) |
| Trade | Protects integrity. |
| Where | [`engine/firewall/inspection_nft_change.zig`](../../engine/firewall/inspection_nft_change.zig) |
| What you see | The daemon's own change is not reported as a foreign one. |
| Proven by | No repeatable script. Shown once on an earlier release: the daemon ignored echoes of its own firewall changes during a burst of bans. |

### CTL-005

| Field | Detail |
|---|---|
| What fail2zig does | After the kernel acknowledges a batch or the daemon verifies it, the daemon saves the confirmations in one transaction. Each answer applies only to the revision that requested it. |
| Stops | [THR-232](threats.md#thr-232) |
| Trade | Protects integrity. Costs availability. |
| Where | [`engine/runtime/effect_dispatch.zig`](../../engine/runtime/effect_dispatch.zig), [`engine/store/ban_records.zig`](../../engine/store/ban_records.zig), [`engine/firewall/inspection_tool_change.zig`](../../engine/firewall/inspection_tool_change.zig) |
| What you see | After a burst of 65 bans, the kernel and the confirmed list contain the same 65 addresses on nftables, ipset and iptables. |
| Proven by | [`tests/proofs/enforcement-storage/settled-backend-burst.rb`](../../tests/proofs/enforcement-storage/settled-backend-burst.rb): 3 of 3 cases passed on 0.5.2. Separate checks interrupted an iptables installation and forced an IPv6 restore failure. Unconfirmed bans stayed pending. After restart, the rules matched the stored bans without duplicates. |

### CTL-006

| Field | Detail |
|---|---|
| What fail2zig does | An expired ban is closed after its deadline once the kernel confirms the entry is gone, and then leaves the list of active bans. |
| Stops | [THR-237](threats.md#thr-237) |
| Trade | Protects integrity. Costs availability. |
| Where | [`engine/runtime/effect_expiry.zig`](../../engine/runtime/effect_expiry.zig), [`engine/store/ban_records.zig`](../../engine/store/ban_records.zig) |
| What you see | An expired ban disappears from the confirmed list. |
| Proven by | [`tests/proofs/enforcement-storage/confirmed-expiry.rb`](../../tests/proofs/enforcement-storage/confirmed-expiry.rb): 8 of 8 cases passed on 0.5.2. |
| Limits | Plain iptables has no kernel timeout and needs the daemon to finish expiry. |

### CTL-010

| Field | Detail |
|---|---|
| What fail2zig does | New bans are handled before expiries, and at most 64 expiries are processed per pass. |
| Stops | [THR-237](threats.md#thr-237) |
| Trade | Protects availability, at some cost to availability. |
| Where | [`engine/daemon/worker.zig`](../../engine/daemon/worker.zig), [`engine/runtime/effect_expiry.zig`](../../engine/runtime/effect_expiry.zig) |
| What you see | Expiries finish while new bans are still being installed. |
| Proven by | [`tests/proofs/enforcement-storage/expiry-with-live-work.rb`](../../tests/proofs/enforcement-storage/expiry-with-live-work.rb): 3 of 3 cases passed on 0.5.2. |
| Not shown | Each case starts with eight expiries. The time to drain a full pool on this release is unmeasured. |
| Limits | A pass is limited by count. How long it takes depends on the backend. |

### CTL-062

| Field | Detail |
|---|---|
| What fail2zig does | Before using its firewall installation, the daemon checks that the chains, sets and jumps match its own layout. On nftables it accepts either complete layout. At startup it switches between host-only and published-port rules in one transaction and reads the result back. |
| Stops | [THR-230](threats.md#thr-230) |
| Trade | Protects integrity. Costs availability. |
| Where | [`engine/firewall/standing.zig`](../../engine/firewall/standing.zig), [`engine/firewall/inspection.zig`](../../engine/firewall/inspection.zig), [`engine/firewall/layout.zig`](../../engine/firewall/layout.zig), [`engine/firewall/inspection_nft_change.zig`](../../engine/firewall/inspection_nft_change.zig) |
| What you see | The daemon refuses to start enforcing over a foreign nftables table, or over a standing installation missing its jump. The kernel objects are left in place. |
| Proven by | [`tests/proofs/enforcement-storage/nft-installation-admission.rb`](../../tests/proofs/enforcement-storage/nft-installation-admission.rb) and [`tests/proofs/enforcement-storage/firewall-layout-change.rb`](../../tests/proofs/enforcement-storage/firewall-layout-change.rb): 26 of 26 cases passed on a development build after 0.5.5. |

### CTL-063

| Field | Detail |
|---|---|
| What fail2zig does | An unowned active entry degrades protection. A foreign addition to an owned nftables standing set triggers a fresh check. |
| Stops | [THR-236](threats.md#thr-236), [THR-379](threats.md#thr-379) |
| Trade | Protects integrity. Costs availability. |
| Where | [`engine/runtime/effect_inventory.zig`](../../engine/runtime/effect_inventory.zig), [`engine/runtime/effect_events.zig`](../../engine/runtime/effect_events.zig), [`engine/runtime/standing_check.zig`](../../engine/runtime/standing_check.zig) |
| What you see | The unowned active entry appears without an origin. Protection recovers after the other administrator removes it. |
| Proven by | [`tests/proofs/enforcement-storage/foreign-firewall-membership.rb`](../../tests/proofs/enforcement-storage/foreign-firewall-membership.rb): 6 of 6 cases passed on 0.5.2. |
| Not shown | The six cases add foreign active entries. They do not add a member to a standing or ignore set ([THR-379](threats.md#thr-379)). |
| Limits | Standing checks do not enumerate every member. On ipset and iptables a foreign exemption can remain until a rebuild ([RSK-026](risks.md#rsk-026)). |

### CTL-087

| Field | Detail |
|---|---|
| What fail2zig does | Firewall operations touch only objects the installation owns, including its standing ban chain and sets. With published ports enabled, these objects also include the forward chain and the ban rules it shares with the input chain. |
| Stops | [THR-231](threats.md#thr-231) |
| Trade | Protects integrity. |
| Where | [`engine/firewall/standing.zig`](../../engine/firewall/standing.zig), [`engine/firewall/nftables.zig`](../../engine/firewall/nftables.zig), [`engine/firewall/layout.zig`](../../engine/firewall/layout.zig) |
| What you see | Events from another address family leave status, the ban count and the ban list unchanged. |
| Proven by | [`tests/proofs/enforcement-storage/nftables-family-ownership.rb`](../../tests/proofs/enforcement-storage/nftables-family-ownership.rb): 8 of 8 cases passed on 0.5.2. |

### CTL-102

| Field | Detail |
|---|---|
| What fail2zig does | Status reports how fresh the kernel readings are. Standing bans are confirmed per set, and a missing or out-of-date set is queued for repair. If the owned nftables table is deleted, the daemon rebuilds it in the configured layout and checks the result before confirming coverage. |
| Stops | [THR-234](threats.md#thr-234), [THR-376](threats.md#thr-376) |
| Trade | Protects integrity and availability. |
| Where | [`engine/runtime/effect_events.zig`](../../engine/runtime/effect_events.zig), [`engine/runtime/effect_inventory.zig`](../../engine/runtime/effect_inventory.zig), [`engine/runtime/standing_check.zig`](../../engine/runtime/standing_check.zig) |
| What you see | Status stops showing fresh, shows protection unknown with `InstallationLost`, then active with confirmed counts rising; the journal logs the loss and the reinstall. |
| Proven by | [`tests/proofs/enforcement-storage/firewall-table-recovery.rb`](../../tests/proofs/enforcement-storage/firewall-table-recovery.rb): 10 of 10 cases passed on 0.5.6. The proof observes recovery after loss of the table or standing marker. [CTL-062](#ctl-062) checks rule order and a missing jump at startup. |
| Not shown | The cases do not reorder the standing chain while the daemon is running. |
| Limits | A set is confirmed as a whole, and the kernel can change afterwards. |

### CTL-112

| Field | Detail |
|---|---|
| What fail2zig does | An active ban keeps its wall-clock deadline through a stop and restart. At the upgrade from 0.4.14, only bans with more than seven days left are cut, once, counted from the recorded upgrade moment. |
| Stops | [THR-354](threats.md#thr-354) |
| Trade | Protects integrity and availability. |
| Where | [`engine/runtime/effect_expiry.zig`](../../engine/runtime/effect_expiry.zig), [`engine/runtime/effect_stop.zig`](../../engine/runtime/effect_stop.zig), [`engine/store/upgrade30_owners.zig`](../../engine/store/upgrade30_owners.zig) |
| What you see | fail2zig list --output json shows the same expiry_us before and after a restart. With the daemon running, each backend releases the address at the original deadline. |
| Proven by | [`tests/proofs/enforcement-storage/ban-deadline-restart.rb`](../../tests/proofs/enforcement-storage/ban-deadline-restart.rb): 13 of 13 cases passed on 0.5.2. |
| Limits | While the daemon is stopped, an iptables rule has no kernel timeout ([RSK-018](risks.md#rsk-018)). |

### CTL-116

| Field | Detail |
|---|---|
| What fail2zig does | By default the daemon refuses to start if required enforcement is unavailable. Explicit log-only fallback reports degraded protection. The iptables backend checks both restore programs before accepting new host bans. |
| Stops | [THR-356](threats.md#thr-356), [THR-357](threats.md#thr-357) |
| Trade | Protects integrity. Costs availability. |
| Where | [`engine/firewall/backend.zig`](../../engine/firewall/backend.zig), [`engine/daemon/daemon.zig`](../../engine/daemon/daemon.zig), [`engine/cli/upgrade_check.zig`](../../engine/cli/upgrade_check.zig) |
| What you see | Published-port protection is off by default and requires nftables. If the kernel refuses the change and the daemon confirms its host-only rules, bans still cover the host. Status reports DEGRADED with FirewallLayoutNotApplied and identifies published ports as unconfirmed. The daemon retries the change at its next start. |
| Proven by | [`tests/proofs/supply-config-migration/backend-admission-policy.rb`](../../tests/proofs/supply-config-migration/backend-admission-policy.rb): 16 of 16 cases passed on a development build after 0.5.5. |
| Limits | Enabling published-port protection on an unsupported backend refuses an enforcing start. Standing bans on iptables require ipset. An upgrade that needs standing bans cannot proceed without it. |

### CTL-120

| Field | Detail |
|---|---|
| What fail2zig does | The host checks incoming traffic against active and standing bans for its address family. Addresses that every jail ignores pass before the standing drops. With protect_published_ports on nftables, connections the host redirects and forwards pass through the same ban rules. This includes ports published by a container tool and forwards the operator installed. |
| Stops | [THR-362](threats.md#thr-362) |
| Trade | Protects integrity. |
| Where | [`engine/firewall/standing.zig`](../../engine/firewall/standing.zig), [`engine/firewall/layout.zig`](../../engine/firewall/layout.zig), [`engine/runtime/standing_ignore.zig`](../../engine/runtime/standing_ignore.zig) |
| What you see | From a banned source address, a TCP connect to a listener in the daemon's namespace gets no answer; after unban it connects. With the setting on, the same source also gets no answer from a published port, on a new or an open connection. |
| Proven by | [`tests/proofs/enforcement-storage/traffic-enforcement.rb`](../../tests/proofs/enforcement-storage/traffic-enforcement.rb): 64 of 64 cases passed on 0.5.6. |
| Limits | Ordinary routed traffic, direct connections to a container's own address ([RSK-034](risks.md#rsk-034)), and replies to connections a container opens fall outside the rule. If the kernel loses track of an open connection and the container sends first, that connection can survive a ban. New connections to the published port are still blocked. |

### CTL-128

| Field | Detail |
|---|---|
| What fail2zig does | Storage work runs in a fixed order each pass: new bans first, then at most 64 expiries, one list chunk, and one batch of at most 4,096 standing entries. No transaction is held open between chunks or batches. |
| Stops | [THR-382](threats.md#thr-382) |
| Trade | Protects availability, at some cost to availability. |
| Where | [`engine/daemon/worker.zig`](../../engine/daemon/worker.zig), [`engine/daemon/admin_list.zig`](../../engine/daemon/admin_list.zig), [`engine/runtime/standing_batch.zig`](../../engine/runtime/standing_batch.zig), [`engine/ban/limits.zig`](../../engine/ban/limits.zig) |
| What you see | A new ban can be handled between standing batches and list chunks. |
| Proven by | [`tests/proofs/enforcement-storage/list-worker-order.rb`](../../tests/proofs/enforcement-storage/list-worker-order.rb): 2 of 2 cases passed on 0.5.2. The database was free for other writes between list chunks. Five operator bans reached the kernel during a 100,000-entry upload. |
| Not shown | The exact expiry and batch limits, and their order within a pass, are confirmed from the source and not observed at run time. |
| Limits | A pass limits the number of rows or entries; the time it takes depends on the backend. |

### CTL-131

| Field | Detail |
|---|---|
| What fail2zig does | All standing sets share a marker. When it is stale, the daemon clears confirmation and queues every set for reload. |
| Stops | [THR-378](threats.md#thr-378) |
| Trade | Protects integrity. Costs availability. |
| Where | [`engine/runtime/standing_check.zig`](../../engine/runtime/standing_check.zig), [`engine/runtime/standing_build.zig`](../../engine/runtime/standing_build.zig), [`engine/ban/marker.zig`](../../engine/ban/marker.zig) |
| What you see | An older copy can still contain the probe address. The marker reveals the stale copy. An ordinary restart rotates the marker. A restored nftables table without ownership data causes a startup refusal with `ForeignState`. |
| Proven by | [`tests/proofs/enforcement-storage/standing-stale-copy.rb`](../../tests/proofs/enforcement-storage/standing-stale-copy.rb): 12 of 12 cases passed on 0.5.2. Eight restores kept the same probe. The diagnostic build paused after reloading the IPv4 host set and before recording its confirmation. TCP connections from the retained and newly added addresses were blocked. The removed address could connect. Three ordinary restarts and one ownership refusal complete the twelve cases. |
| Not shown | The proof samples traffic at that pause. It does not observe the entire recovery interval. |
| Limits | Confirmation applies to the set as a whole. Restoring one set without changing the marker can go unnoticed ([RSK-032](risks.md#rsk-032)). Keep standing sets out of saved firewall state. |

## Controls at BND-007 The journal

### CTL-038

| Field | Detail |
|---|---|
| What fail2zig does | A journal entry counts toward a ban only when its trusted fields show this machine's id, uid 0, the syslog transport and an executable on the jail's list. |
| Stops | [THR-020](threats.md#thr-020), [THR-021](threats.md#thr-021) |
| Trade | Protects integrity. Costs availability. |
| Where | [`engine/source/journal_origin.zig`](../../engine/source/journal_origin.zig), [`engine/source/journal_transport.zig`](../../engine/source/journal_transport.zig), [`engine/detect/journal_detector.zig`](../../engine/detect/journal_detector.zig), [`engine/detect/consumer_coordinator.zig`](../../engine/detect/consumer_coordinator.zig) |
| What you see | An entry from any other origin is recorded with an origin disposition and is never a ban candidate. |
| Proven by | [`tests/proofs/ingestion-detection/journal-origin.rb`](../../tests/proofs/ingestion-detection/journal-origin.rb): 3 of 3 cases passed on 0.5.2. Three sshd-shaped failure lines written by another program under the sshd tag made no decision; three real failed logins written by sshd made one. |
| Limits | Depends on the journal's own trusted fields and a stable machine id ([ASM-007](guarantees.md#asm-007)). |

### CTL-039

| Field | Detail |
|---|---|
| What fail2zig does | The journal reader caps what it takes from `journalctl` in one read, gives each run one deadline and kills it on timeout, and discards its error output while counting it. A failed run is retried after 1 to 30 seconds, and the source pauses after 12 failures. Empty polls are at least one second apart. |
| Stops | [THR-023](threats.md#thr-023) |
| Trade | Protects availability. Costs integrity. |
| Where | [`engine/source/journal_transport.zig`](../../engine/source/journal_transport.zig), [`engine/source/journal_session.zig`](../../engine/source/journal_session.zig) |
| What you see | A timed-out run reports `JournalTimeout` and the source recovers. `source_stderr_present` and a warning, at most one a minute, show when `journalctl` wrote errors. |
| Proven by | [`tests/proofs/ingestion-detection/journal-empty-poll-floor.rb`](../../tests/proofs/ingestion-detection/journal-empty-poll-floor.rb): 6 of 6 cases passed on 0.5.2. |
| Limits | The delay other jails see during a journal flood is bounded by the run deadline and not measured. A `journalctl` that exits 0 while printing errors is reported and still accepted. |

## Controls at BND-008 Watched log paths

### CTL-040

| Field | Detail |
|---|---|
| What fail2zig does | A file source compares the file's identity, size and first bytes with its stored position. On truncation or replacement with unread bytes it pauses, or under `on_truncation = restart` reads again and records a loss event. |
| Stops | [THR-031](threats.md#thr-031) |
| Trade | Protects integrity. Costs availability. |
| Where | [`engine/source/durable_file_source.zig`](../../engine/source/durable_file_source.zig), [`engine/source/file_session.zig`](../../engine/source/file_session.zig) |
| What you see | Status shows the pause with its cause, or the recorded loss event. |
| Proven by | [`tests/proofs/ingestion-detection/file-source-continuity.rb`](../../tests/proofs/ingestion-detection/file-source-continuity.rb): 5 of 5 cases passed on 0.5.2. |
| Limits | A file truncated and regrown past the stored offset with the same first bytes reads as growth; that cannot be told apart without authenticating content. |

### CTL-041

| Field | Detail |
|---|---|
| What fail2zig does | The matched log line behind a ban is shown to administrators only. |
| Stops | [THR-033](threats.md#thr-033) |
| Trade | Protects confidentiality. |
| Where | [`engine/net/query_v1.zig`](../../engine/net/query_v1.zig), [`engine/net/ipc_auth.zig`](../../engine/net/ipc_auth.zig) |
| What you see | A monitoring user is refused before reading it. An administrator may see a retained matching line. |
| Proven by | [`tests/proofs/ingestion-detection/matched-text-access.rb`](../../tests/proofs/ingestion-detection/matched-text-access.rb): 6 of 6 cases passed on 0.5.2. |

### CTL-042

| Field | Detail |
|---|---|
| What fail2zig does | Glob discovery reads a limited number of directory entries per pass and pauses the source at 65,536 entries or depth 16. A jail reads at most 8 files at once; the rest are reported as limited, and a file read to its end and quiet for 5 minutes gives up its place when others wait. |
| Stops | [THR-035](threats.md#thr-035) |
| Trade | Protects availability, at some cost to availability. |
| Where | [`engine/source/file_discovery.zig`](../../engine/source/file_discovery.zig), [`engine/source/file_set.zig`](../../engine/source/file_set.zig) |
| What you see | Status shows `SourceLimit` and `unread_files`, with a warning at most once a minute. |
| Proven by | [`tests/proofs/ingestion-detection/file-source-slots.rb`](../../tests/proofs/ingestion-detection/file-source-slots.rb): 4 of 4 cases passed on 0.5.2. |
| Not shown | The 65,536-entry and depth-16 refusals and the per-pass limit. The directory tree is chosen by the root-owned configuration, not by an attacker. |
| Limits | A jail with more than 8 actively written files reads 8 at a time. A released file's stored position keeps it from being read twice. |

### CTL-084

| Field | Detail |
|---|---|
| What fail2zig does | A watched log is opened inside its checked directory without following a symbolic link at its final component, and a log or log directory any user can write is refused. The refused source pauses while other jails keep reading. |
| Stops | [THR-030](threats.md#thr-030), [THR-034](threats.md#thr-034) |
| Trade | Protects confidentiality. Costs availability. |
| Where | [`engine/source/durable_file_source.zig`](../../engine/source/durable_file_source.zig), [`docs/guides/log-lifecycle.md`](../guides/log-lifecycle.md) |
| What you see | `fail2zig jails` shows the source paused with cause `LogPathSymlink` or `LogPathWritableByOthers`. |
| Proven by | [`tests/proofs/ingestion-detection/log-path-trust.rb`](../../tests/proofs/ingestion-detection/log-path-trust.rb): 9 of 9 cases passed on 0.5.2. |
| Limits | The log's own owner and group can still write what it says ([RSK-008](risks.md#rsk-008)). Symbolic links in directories above the log are followed. |

### CTL-101

| Field | Detail |
|---|---|
| What fail2zig does | A watched log whose first bytes change under the same inode is read again from the start, with a recorded loss event, when the jail sets `on_truncation = restart`. Under the default `refuse` it pauses, and status names the detected reason (`truncated`, `prefix_changed` or `replaced`). |
| Stops | [THR-036](threats.md#thr-036), [THR-038](threats.md#thr-038) |
| Trade | Protects integrity and availability. |
| Where | [`engine/source/durable_file_source.zig`](../../engine/source/durable_file_source.zig), [`engine/source/file_session.zig`](../../engine/source/file_session.zig), [`engine/daemon/publish.zig`](../../engine/daemon/publish.zig), [`engine/daemon/query_status.zig`](../../engine/daemon/query_status.zig), [`client/format/status_sources.zig`](../../client/format/status_sources.zig) |
| What you see | Under `restart`, a loss event in status. Under `refuse`, a paused source reading `ResumeLost: prefix_changed`. |
| Proven by | [`tests/proofs/ingestion-detection/restart-on-prefix-change.rb`](../../tests/proofs/ingestion-detection/restart-on-prefix-change.rb): 2 of 2 cases passed on 0.5.2. |
| Limits | Under `refuse` the source stays paused until the operator acts. |

## Controls at BND-009 DNS answers

### CTL-043

| Field | Detail |
|---|---|
| What fail2zig does | A DNS reply is used only if it comes from the configured server's address and port, matches the query id and question, and belongs to the request still waiting for it. |
| Stops | [THR-040](threats.md#thr-040) |
| Trade | Protects integrity. Costs availability. |
| Where | [`engine/detect/dns.zig`](../../engine/detect/dns.zig), [`engine/runtime/consumer_runtime.zig`](../../engine/runtime/consumer_runtime.zig) |
| What you see | A reply from the wrong sender or for the wrong question leaves the lookup unresolved. |
| Proven by | [`tests/proofs/ingestion-detection/dns-reply-identity.rb`](../../tests/proofs/ingestion-detection/dns-reply-identity.rb): 6 of 6 cases passed on 0.5.2. |
| Not shown | Ownership of a reply when a request in flight is replaced. A wrong owner yields a skipped lookup, not a ban. |
| Limits | A reply from the configured server, or forged on the path to it, can still be false ([RSK-017](risks.md#rsk-017)). |

### CTL-044

| Field | Detail |
|---|---|
| What fail2zig does | DNS replies and requests are bounded in message size, record count, alias depth, parsing work and elapsed time. An answer that can never be used (over a bound, malformed or with a zero TTL) ends the lookup at once: the line is skipped with a warning and no ban. |
| Stops | [THR-045](threats.md#thr-045), [THR-360](threats.md#thr-360) |
| Trade | Protects availability, at some cost to availability. |
| Where | [`engine/detect/dns.zig`](../../engine/detect/dns.zig), [`engine/runtime/consumer_runtime.zig`](../../engine/runtime/consumer_runtime.zig) |
| What you see | An invalid or oversized reply gives an unresolved result and a warning. |
| Proven by | [`tests/proofs/ingestion-detection/dns-request-bounds.rb`](../../tests/proofs/ingestion-detection/dns-request-bounds.rb): 3 of 3 cases passed on 0.5.2. |
| Not shown | Limits other than the address width and a silent resolver. The DNS reply parser is not fuzzed yet. |
| Limits | One request at a time per resolver. |

### CTL-105

| Field | Detail |
|---|---|
| What fail2zig does | A custom rule's host-name subject gets one lookup (4 seconds, one retry) and never holds its jail: with no definite answer the line is skipped with no ban, and the failure is cached for 300 seconds. A host-name exclusion holds its line while the resolver is failing, and status shows the wait, its cause and its age. |
| Stops | [THR-043](threats.md#thr-043), [THR-360](threats.md#thr-360) |
| Trade | Protects availability. Costs integrity. |
| Where | [`engine/runtime/consumer_runtime.zig`](../../engine/runtime/consumer_runtime.zig), [`engine/daemon/worker.zig`](../../engine/daemon/worker.zig), [`engine/daemon/query_status.zig`](../../engine/daemon/query_status.zig), [`engine/daemon/command.zig`](../../engine/daemon/command.zig), [`client/format/status_sources.zig`](../../client/format/status_sources.zig), [`client/format/jails.zig`](../../client/format/jails.zig) |
| What you see | `fail2zig status` shows `Waiting: <jail> <path> (DnsUnresolved: <cause>, held <age>)`; JSON carries `resolver_cause` and `held_ms`. |
| Proven by | [`tests/proofs/ingestion-detection/dns-hold-status.rb`](../../tests/proofs/ingestion-detection/dns-hold-status.rb): 6 of 6 cases passed on 0.5.2. |
| Not shown | Cache expiry at exactly 300 seconds and the warning cadence. |
| Limits | A line whose host-name subject does not resolve is not banned. Each distinct dead name can delay its jail by up to 4 seconds. The failure cache is lost on restart. An exclusion hold has no deadline ([RSK-007](risks.md#rsk-007)). |

## Controls at BND-010 The client and the operator's terminal

### CTL-053

| Field | Detail |
|---|---|
| What fail2zig does | The client escapes control characters and bidirectional marks in matched log lines in its table and plain output. |
| Stops | [THR-142](threats.md#thr-142) |
| Trade | Protects integrity. |
| Where | [`client/format/list.zig`](../../client/format/list.zig), [`client/format/history.zig`](../../client/format/history.zig), [`client/format/shared.zig`](../../client/format/shared.zig) |
| What you see | A control character shows as a visible escape. |
| Proven by | [`tests/proofs/operator-surfaces/retained-text-terminal-escaping.rb`](../../tests/proofs/operator-surfaces/retained-text-terminal-escaping.rb): 3 of 3 cases passed on 0.5.2. |
| Limits | JSON output carries the text as JSON strings. Configuration and error text is covered by [CTL-089](#ctl-089). |

### CTL-054

| Field | Detail |
|---|---|
| What fail2zig does | The client's lockout check also covers standing bans, promotion to a standing ban, and every entry in the first pass of a list load. |
| Stops | [THR-148](threats.md#thr-148), [THR-363](threats.md#thr-363) |
| Trade | Protects integrity. Costs availability. |
| Where | [`client/blocklist_load.zig`](../../client/blocklist_load.zig), [`client/guard.zig`](../../client/guard.zig) |
| What you see | A protected address, or a network containing one, is refused by the client. |
| Proven by | [`tests/proofs/operator-surfaces/preconnect-ban-protection.rb`](../../tests/proofs/operator-surfaces/preconnect-ban-protection.rb): 19 of 19 cases passed on 0.5.2. |

### CTL-055

| Field | Detail |
|---|---|
| What fail2zig does | The client checks the length a reply announces against its 1 MiB maximum before allocating memory for it. |
| Stops | [THR-149](threats.md#thr-149) |
| Trade | Protects availability, at some cost to availability. |
| Where | [`shared/protocol.zig`](../../shared/protocol.zig), [`client/socket.zig`](../../client/socket.zig) |
| What you see | An oversized reply is rejected before its body is read. |
| Proven by | [`tests/proofs/operator-surfaces/client-reply-size.rb`](../../tests/proofs/operator-surfaces/client-reply-size.rb): 2 of 2 cases passed on 0.5.2. |
| Not shown | Decoding of a body of exactly 1 MiB. The reply reader is not fuzzed yet. |
| Limits | A per-frame limit does not authenticate the sender ([CTL-082](#ctl-082)) or bound elapsed time ([CTL-108](#ctl-108)). |

### CTL-082

| Field | Detail |
|---|---|
| What fail2zig does | The client sends nothing until the socket is not a symbolic link, its directory is owned by root or the socket's owner and writable by no one else, and the listener's kernel credentials are the socket owner's or root's. |
| Stops | [THR-140](threats.md#thr-140), [THR-144](threats.md#thr-144) |
| Trade | Protects confidentiality. Costs availability. |
| Where | [`client/socket.zig`](../../client/socket.zig) |
| What you see | The client prints `refusing socket <path>: <reason>` and sends no request. |
| Proven by | [`tests/proofs/operator-surfaces/client-socket-identity.rb`](../../tests/proofs/operator-surfaces/client-socket-identity.rb): 7 of 7 cases passed on 0.5.2. |
| Limits | Only the socket's immediate directory is checked. An operator who points `--socket` into a directory another user owns accepts that user's listener. |

### CTL-089

| Field | Detail |
|---|---|
| What fail2zig does | The client escapes text supplied by the daemon and the configuration for the terminal in table and plain output, and encodes it as JSON strings in JSON output. |
| Stops | [THR-141](threats.md#thr-141) |
| Trade | Protects integrity. |
| Where | [`client/format/errors.zig`](../../client/format/errors.zig), [`client/format/shared.zig`](../../client/format/shared.zig), [`client/format/config.zig`](../../client/format/config.zig) |
| What you see | Control bytes print as escapes such as `\x1B` and `\n`; JSON output stays valid. |
| Proven by | [`tests/proofs/operator-surfaces/client-output-escaping.rb`](../../tests/proofs/operator-surfaces/client-output-escaping.rb): 5 of 5 cases passed on 0.5.4. |
| Limits | Plain output shows a literal backslash doubled, which a script parsing plain output must expect. |

### CTL-104

| Field | Detail |
|---|---|
| What fail2zig does | When the client cannot read every local address, its lockout check refuses the ban and names the cause. This covers standing bans, promotion and list loads. |
| Stops | [THR-147](threats.md#thr-147), [THR-363](threats.md#thr-363) |
| Trade | Protects availability, at some cost to availability. |
| Where | [`client/guard.zig`](../../client/guard.zig), [`client/blocklist_load.zig`](../../client/blocklist_load.zig) |
| What you see | The client prints the refusal with its cause and exits 1. |
| Proven by | [`tests/proofs/operator-surfaces/client-guard-discovery.rb`](../../tests/proofs/operator-surfaces/client-guard-discovery.rb): 8 of 8 cases passed on 0.5.2. |

### CTL-108

| Field | Detail |
|---|---|
| What fail2zig does | Each client request has one elapsed deadline taken at connect. Every send and receive is armed with the time left, so a peer that keeps sending slowly cannot hold a command past its timeout. |
| Stops | [THR-145](threats.md#thr-145) |
| Trade | Protects availability. |
| Where | [`client/socket.zig`](../../client/socket.zig) |
| What you see | The client exits 3 with `Daemon did not respond within <timeout>ms`. |
| Proven by | [`tests/proofs/operator-surfaces/client-deadline.rb`](../../tests/proofs/operator-surfaces/client-deadline.rb): 1 of 1 case passed on 0.5.2. |
| Limits | Each page of a list or status command gets the full timeout. |

### CTL-134

| Field | Detail |
|---|---|
| What fail2zig does | The client refuses a page of active bans that lacks a part the daemon always sends, and prints no ban from it. |
| Stops | [THR-398](threats.md#thr-398) |
| Trade | Protects integrity. Costs availability. |
| Where | [`client/main.zig`](../../client/main.zig), [`client/format/list.zig`](../../client/format/list.zig) |
| What you see | error: malformed scopes response from daemon at page N, exit 1, and nothing on standard output. |
| Proven by | [`tests/proofs/operator-surfaces/incomplete-ban-page.rb`](../../tests/proofs/operator-surfaces/incomplete-ban-page.rb): 3 of 3 cases passed on a development build after 0.5.5. |

## Controls at BND-011 A fail2ban installation read by the migration tools

### CTL-077

| Field | Detail |
|---|---|
| What fail2zig does | Migration opens the fail2ban database read-only and copies it into an owner-only snapshot of bounded size in a checked private staging directory. |
| Stops | [THR-345](threats.md#thr-345), [THR-346](threats.md#thr-346) |
| Trade | Protects confidentiality. Costs availability. |
| Where | [`engine/migration/sqlite_snapshot.zig`](../../engine/migration/sqlite_snapshot.zig), [`engine/config/fail2ban.zig`](../../engine/config/fail2ban.zig) |
| What you see | Planning refuses an unsafe staging directory or an unsupported source schema. |
| Proven by | [`tests/proofs/supply-config-migration/migration-snapshot-privacy.rb`](../../tests/proofs/supply-config-migration/migration-snapshot-privacy.rb): 4 of 4 cases passed on 0.5.2. |
| Not shown | The copy under size or work pressure. |
| Limits | Output the caller redirects is the caller's to protect. |

### CTL-078

| Field | Detail |
|---|---|
| What fail2zig does | A migration plan's content and the fingerprints of the files it covers are validated. A resumed run must use the same plan, and each completed step is recorded. |
| Stops | [THR-353](threats.md#thr-353), [THR-344](threats.md#thr-344) |
| Trade | Protects integrity. Costs availability. |
| Where | [`engine/migration/plan.zig`](../../engine/migration/plan.zig), [`engine/migration/journal.zig`](../../engine/migration/journal.zig), [`engine/cli/migrate_cutover.zig`](../../engine/cli/migrate_cutover.zig) |
| What you see | A different plan on a resumed run, or a covered file that changed, stops the run. |
| Proven by | [`tests/proofs/supply-config-migration/migration-plan-fingerprints.rb`](../../tests/proofs/supply-config-migration/migration-plan-fingerprints.rb): 8 of 8 cases passed on 0.5.2. |
| Limits | An unkeyed digest cannot prevent a writer from replacing the plan; [CTL-081](#ctl-081) restricts who can write it. On 0.5.0, stop the source before taking the snapshot and planning: a resumed run could import an earlier recovery copy after the source changed. 0.5.1 checks the stopped source again before staging. |

### CTL-079

| Field | Detail |
|---|---|
| What fail2zig does | Importing is two steps, staging and activation. Activation turns accepted permanent imports into standing bans and timed imports into active bans. |
| Stops | [THR-348](threats.md#thr-348), [THR-347](threats.md#thr-347) |
| Trade | Protects integrity. Costs availability. |
| Where | [`engine/store/migration.zig`](../../engine/store/migration.zig), [`engine/daemon/admin_migration.zig`](../../engine/daemon/admin_migration.zig) |
| What you see | A staged import has no effect until the run is activated. |
| Proven by | [`tests/proofs/supply-config-migration/migration-activation-gate.rb`](../../tests/proofs/supply-config-migration/migration-activation-gate.rb): 6 of 6 cases passed on 0.5.2. A disabled destination kept the run staged while another jail enforced its bans. The same run succeeded after the destination was enabled. An over-capacity import was refused. |
| Not shown | The cases check activation. They do not exercise arbitrary source action definitions ([THR-347](threats.md#thr-347)). |
| Limits | Staging and activation each use the destination's current exclusions and free capacity. |

### CTL-080

| Field | Detail |
|---|---|
| What fail2zig does | A rollback ends the bans the import run itself placed, active and standing, and leaves bans placed by anything else. |
| Stops | [THR-348](threats.md#thr-348) |
| Trade | Protects integrity. Costs availability. |
| Where | [`engine/store/migration.zig`](../../engine/store/migration.zig) |
| What you see | Rollback keeps a ban that something else has since claimed and withdraws the run's own. |
| Proven by | [`tests/proofs/supply-config-migration/migration-rollback-confirmation.rb`](../../tests/proofs/supply-config-migration/migration-rollback-confirmation.rb): 6 of 6 cases passed on 0.5.2. |
| Not shown | The proof uses a disposable stand-in for the source service and checks the destination during rollback. Enforcement by a live fail2ban is outside this proof. |

### CTL-081

| Field | Detail |
|---|---|
| What fail2zig does | Migration reads a plan only from a regular file owned by its reader or root that no one else can write, and stages imports from the recovery copy whose hash matched the plan. |
| Stops | [THR-340](threats.md#thr-340), [THR-349](threats.md#thr-349) |
| Trade | Protects integrity. Costs availability. |
| Where | [`engine/migration/plan.zig`](../../engine/migration/plan.zig), [`engine/cli/migrate_cutover.zig`](../../engine/cli/migrate_cutover.zig), [`docs/guides/migration-from-fail2ban.md`](../guides/migration-from-fail2ban.md) |
| What you see | `migrate` commands print `PlanFileUnsafe` or `NotRegularFile` and stop before reading the plan. |
| Proven by | [`tests/proofs/supply-config-migration/plan-file-ownership.rb`](../../tests/proofs/supply-config-migration/plan-file-ownership.rb): 6 of 6 cases passed on 0.5.2. |
| Limits | The continuity check rereads the snapshot after it was hashed, and a resumed cutover does not rehash the recovery copy. Both files sit in a staging directory only the migrating account can enter. |

### CTL-099

| Field | Detail |
|---|---|
| What fail2zig does | The destination jail's exclusions are applied before any imported ban, timed or permanent, is activated. |
| Stops | [THR-342](threats.md#thr-342) |
| Trade | Protects availability. |
| Where | [`engine/store/migration.zig`](../../engine/store/migration.zig), [`engine/daemon/admin_migration.zig`](../../engine/daemon/admin_migration.zig) |
| What you see | Skipped imports create no ban. The cutover report and migrate status give the total skipped, list addresses with reasons, and count any details omitted at the report limit. |
| Proven by | [`tests/proofs/supply-config-migration/migration-exclusions.rb`](../../tests/proofs/supply-config-migration/migration-exclusions.rb): 9 of 9 cases passed on 0.5.2. |

### CTL-103

| Field | Detail |
|---|---|
| What fail2zig does | Migration fingerprints every filter and action its plan classified, files that do not exist included, and refuses cutover when any of them changed, appeared or disappeared since planning. It reads only regular configuration files, from the descriptor it checked, within fixed size bounds. |
| Stops | [THR-341](threats.md#thr-341), [THR-352](threats.md#thr-352) |
| Trade | Protects integrity and availability, at some cost to availability. |
| Where | [`engine/migration/inspect.zig`](../../engine/migration/inspect.zig), [`engine/migration/plan.zig`](../../engine/migration/plan.zig), [`engine/cli/migrate_cutover.zig`](../../engine/cli/migrate_cutover.zig) |
| What you see | `migrate cutover` prints `plan drifted: filter-changed:<name>` and asks for a new plan. |
| Proven by | [`tests/proofs/supply-config-migration/migration-input-drift.rb`](../../tests/proofs/supply-config-migration/migration-input-drift.rb): 4 of 4 cases passed on 0.5.2. |
| Limits | A plan in an earlier plan format can finish status and rollback and must be made again before cutover. |

### CTL-111

| Field | Detail |
|---|---|
| What fail2zig does | A rollback records the restored database's SHA-256 before the original is moved aside, and syncs every staging file. A rerun completes an interrupted swap only when the fail2ban database matches that record; any other changed database stays failed. Any other failure ends the run as retryable, with nothing moved. |
| Stops | [THR-351](threats.md#thr-351) |
| Trade | Protects integrity and availability. |
| Where | [`engine/cli/migrate_cutover.zig`](../../engine/cli/migrate_cutover.zig) |
| What you see | A rerun after an interrupted swap reports that the source already holds the restored database and completes. |
| Proven by | [`tests/proofs/supply-config-migration/rollback-resume.rb`](../../tests/proofs/supply-config-migration/rollback-resume.rb): 9 of 9 cases passed on 0.5.2. |
| Limits | A fail2ban database changed by hand between the interrupted swap and the rerun needs the operator. |

## Controls at BND-012 The release channel and the installer

### CTL-018

| Field | Detail |
|---|---|
| What fail2zig does | With a custom state or socket path, the daemon, the client, the migration tool and the installer report the path and the systemd permission it needs. |
| Stops | [THR-313](threats.md#thr-313) |
| Trade | Protects availability, at some cost to availability. |
| Where | [`engine/main.zig`](../../engine/main.zig), [`client/main.zig`](../../client/main.zig), [`engine/cli/migrate.zig`](../../engine/cli/migrate.zig), [`engine/daemon/daemon.zig`](../../engine/daemon/daemon.zig), [`scripts/install.sh`](../../scripts/install.sh) |
| What you see | The operator sees the custom path and the grant it requires. |
| Proven by | [`tests/proofs/supply-config-migration/installer-custom-runtime-paths.rb`](../../tests/proofs/supply-config-migration/installer-custom-runtime-paths.rb): 3 of 3 cases passed on 0.5.2. |
| Limits | The operator must apply the grant; the installer does not widen the unit. |

### CTL-031

| Field | Detail |
|---|---|
| What fail2zig does | A release is published only by a merge to the main branch whose version has no tag. The release workflow builds both targets from a clean cache, runs the contract tests against the x86_64 executable it is about to publish, checks the package contents and attests every artifact. |
| Stops | [THR-300](threats.md#thr-300), [THR-301](threats.md#thr-301), [THR-304](threats.md#thr-304) |
| Trade | Protects integrity. Costs availability. |
| Where | [`.github/workflows/release.yml`](../../.github/workflows/release.yml), [`.github/scripts/release.py`](../../.github/scripts/release.py), [`.github/scripts/ci.py`](../../.github/scripts/ci.py), [`scripts/install.sh`](../../scripts/install.sh), [`README.md`](../../README.md), [`docs/operations/releases.md`](../operations/releases.md) |
| What you see | The release run builds, tests and attests the same bytes it publishes, and its tag points at the merged commit. |
| Proven by | Every release is published by its own [release workflow run](https://github.com/ul0gic/fail2zig/actions/workflows/release.yml), which builds both targets, tests the x86_64 executable and attests the package before publishing. |
| Not shown | An installed executable does not expose how it was built; this control is held by the release workflow and its attestations. |
| Limits | The release trusts the build runner and the reviewed workflow ([RSK-013](risks.md#rsk-013)) and the project's GitHub account ([ASM-019](guarantees.md#asm-019)). The installer's checksum check detects damage, not a replaced release; checking the attestation is the user's choice. |

### CTL-069

| Field | Detail |
|---|---|
| What fail2zig does | The installer compares each downloaded file with its SHA-256 in the release's checksum manifest before installing anything. |
| Stops | [THR-302](threats.md#thr-302) |
| Trade | Protects integrity. Costs availability. |
| Where | [`scripts/install.sh`](../../scripts/install.sh) |
| What you see | A mismatch stops the installation. |
| Proven by | [`tests/proofs/supply-config-migration/installer-payload-checksums.rb`](../../tests/proofs/supply-config-migration/installer-payload-checksums.rb): 4 of 4 cases passed on 0.5.2. |
| Limits | The manifest comes from the same release as the files, so the check detects damage, not a replaced release ([ASM-012](guarantees.md#asm-012), [ASM-019](guarantees.md#asm-019)). |

### CTL-070

| Field | Detail |
|---|---|
| What fail2zig does | Before upgrading over an existing state file, the installer looks for processes using it, validates the state path and takes the state lock. |
| Stops | [THR-307](threats.md#thr-307) |
| Trade | Protects integrity. Costs availability. |
| Where | [`scripts/install.sh`](../../scripts/install.sh) |
| What you see | The installer refuses when it finds an active writer or an unacceptable state path. |
| Proven by | [`tests/proofs/supply-config-migration/installer-native-state-admission.rb`](../../tests/proofs/supply-config-migration/installer-native-state-admission.rb): 2 of 2 cases passed on 0.5.2. |
| Not shown | The proof uses dry runs, which skip the live-writer check and the lock. The release upgrade check runs the installer for real. |
| Limits | Process visibility can miss a holder; the lock is the authority. |

### CTL-071

| Field | Detail |
|---|---|
| What fail2zig does | The installer creates the service account and group and sets fixed owners and modes on the state directory, the configuration and the executable. |
| Stops | [THR-305](threats.md#thr-305) |
| Trade | Protects confidentiality. |
| Where | [`scripts/install.sh`](../../scripts/install.sh) |
| What you see | State is readable only by the service account. The configuration is readable by root and the `fail2zig` group. |
| Proven by | [`tests/proofs/supply-config-migration/installed-permissions.rb`](../../tests/proofs/supply-config-migration/installed-permissions.rb): 11 of 11 cases passed on 0.5.2. |
| Limits | Group members can read the configuration ([RSK-015](risks.md#rsk-015)). |

### CTL-072

| Field | Detail |
|---|---|
| What fail2zig does | The installer maps the host architecture to a published target and stops before any download when there is none. |
| Stops | [THR-312](threats.md#thr-312) |
| Trade | Protects availability. |
| Where | [`scripts/install.sh`](../../scripts/install.sh) |
| What you see | An unrecognized architecture exits before the release is downloaded. |
| Proven by | [`tests/proofs/supply-config-migration/installer-architecture-selection.rb`](../../tests/proofs/supply-config-migration/installer-architecture-selection.rb): 3 of 3 cases passed on 0.5.2. |
| Limits | A supported architecture does not establish that the host's kernel or service manager is one the release was tested on ([GUAR-044](guarantees.md#guar-044)). |

### CTL-085

| Field | Detail |
|---|---|
| What fail2zig does | The installer refuses to install while the fail2zig service is active, a process runs the installed executable, or a process holds the state file open. A process name alone never refuses. |
| Stops | [THR-306](threats.md#thr-306) |
| Trade | Protects integrity. Costs availability. |
| Where | [`scripts/install.sh`](../../scripts/install.sh), [`docs/operations/installation.md`](../operations/installation.md) |
| What you see | The installer stops and names the active service, the process or the open state file. |
| Proven by | [`tests/proofs/supply-config-migration/installer-running-daemon.rb`](../../tests/proofs/supply-config-migration/installer-running-daemon.rb): 4 of 4 cases passed on 0.5.2. |
| Limits | A process still running a replaced executable is caught only by the state-holder scan and the lock. |

### CTL-086

| Field | Detail |
|---|---|
| What fail2zig does | A root install stages only under directories owned by root that others cannot write without the sticky bit, refuses a symbolic link or non-regular file before changing ownership or mode, and refuses while any process in its own mount namespace runs as the service account. |
| Stops | [THR-308](threats.md#thr-308), [THR-309](threats.md#thr-309) |
| Trade | Protects integrity. Costs availability. |
| Where | [`scripts/install.sh`](../../scripts/install.sh), [`docs/operations/installation.md`](../operations/installation.md) |
| What you see | The installer stops and names the staging directory, the linked path or the process running as the service account. |
| Proven by | [`tests/proofs/supply-config-migration/installer-path-trust.rb`](../../tests/proofs/supply-config-migration/installer-path-trust.rb): 9 of 9 cases passed on 0.5.2. |
| Limits | A sticky directory above the staging parent, such as `/tmp`, is trusted. The process scan is a snapshot. A container that shares the service account's uid and has the state directory mounted is not covered by the account check. |

### CTL-092

| Field | Detail |
|---|---|
| What fail2zig does | The installer accepts only release tags of the form `vMAJOR.MINOR.PATCH`, requires exactly one literal checksum entry per file, and bounds each download's size, the time of each attempt and the total staged size. |
| Stops | [THR-303](threats.md#thr-303), [THR-310](threats.md#thr-310) |
| Trade | Protects integrity. Costs availability. |
| Where | [`scripts/install.sh`](../../scripts/install.sh) |
| What you see | The installer stops and names the tag form, the manifest count or the size or time bound it hit. |
| Proven by | [`tests/proofs/supply-config-migration/installer-release-input.rb`](../../tests/proofs/supply-config-migration/installer-release-input.rb): 9 of 9 cases passed on 0.5.2. |
| Limits | One file can take up to four attempts of the per-attempt time bound, plus the waits between them. |

### CTL-109

| Field | Detail |
|---|---|
| What fail2zig does | An installer dry run downloads and verifies the release into a staging directory, validates the visible configuration with the verified executable, prints each change it would make, changes nothing installed and removes its staging directory. |
| Stops | [THR-314](threats.md#thr-314) |
| Trade | Protects integrity. |
| Where | [`scripts/install.sh`](../../scripts/install.sh), [`docs/operations/installation.md`](../operations/installation.md) |
| What you see | `fail2zig: DRY-RUN:` lines on standard error; installed files and the service process unchanged. |
| Proven by | [`tests/proofs/supply-config-migration/installer-dry-run.rb`](../../tests/proofs/supply-config-migration/installer-dry-run.rb): 4 of 4 cases passed on 0.5.2. |
| Limits | A dry run needs network access to the release host and runs the verified executable's read-only configuration check. |

## Controls at BND-013 The service manager and host environment

### CTL-017

| Field | Detail |
|---|---|
| What fail2zig does | At start the daemon raises its soft file-descriptor limit as far as the hard limit and its own ceiling allow, and compares what the configured jails need with the result before accepting the configuration. |
| Stops | [THR-267](threats.md#thr-267) |
| Trade | Protects availability, at some cost to availability. |
| Where | [`engine/runtime/resource_budget.zig`](../../engine/runtime/resource_budget.zig), [`engine/daemon/daemon.zig`](../../engine/daemon/daemon.zig) |
| What you see | Start-up fails with a file-descriptor error when the hard limit is too low. |
| Proven by | [`tests/proofs/supply-config-migration/descriptor-admission.rb`](../../tests/proofs/supply-config-migration/descriptor-admission.rb): 3 of 3 cases passed on 0.5.2. |
| Limits | Memory is a separate check ([RSK-020](risks.md#rsk-020)). |

### CTL-064

| Field | Detail |
|---|---|
| What fail2zig does | The daemon refuses to start when the clock is earlier than the latest time recorded in its state, and holds time-dependent work when a clock sample is uncertain. |
| Stops | [THR-261](threats.md#thr-261) |
| Trade | Protects integrity. Costs availability. |
| Where | [`engine/daemon/daemon.zig`](../../engine/daemon/daemon.zig), [`engine/platform/storage_health.zig`](../../engine/platform/storage_health.zig), [`engine/runtime/effect_runtime.zig`](../../engine/runtime/effect_runtime.zig), [`engine/store/receipts.zig`](../../engine/store/receipts.zig) |
| What you see | Start-up or enforcement reports clock uncertainty. |
| Proven by | [`tests/proofs/supply-config-migration/receipt-clock-startup-floor.rb`](../../tests/proofs/supply-config-migration/receipt-clock-startup-floor.rb): 2 of 2 cases passed on 0.5.2. |
| Not shown | A clock step while the daemon runs. |
| Limits | A forward step past a ban's deadline is treated as elapsed time ([RSK-011](risks.md#rsk-011)). |

### CTL-065

| Field | Detail |
|---|---|
| What fail2zig does | Before enforcing, the daemon checks that the configured network namespace is the one it runs in and takes an exclusive lock for that namespace. |
| Stops | [THR-263](threats.md#thr-263) |
| Trade | Protects integrity. Costs availability. |
| Where | [`engine/daemon/daemon.zig`](../../engine/daemon/daemon.zig), [`engine/daemon/recovery.zig`](../../engine/daemon/recovery.zig) |
| What you see | A second enforcing daemon in the same namespace, or a mismatched namespace setting, is refused. |
| Proven by | [`tests/proofs/enforcement-storage/namespace-owner-lock.rb`](../../tests/proofs/enforcement-storage/namespace-owner-lock.rb): 3 of 3 cases passed on 0.5.2. |
| Limits | The host controls namespace identity. |

### CTL-066

| Field | Detail |
|---|---|
| What fail2zig does | Readiness is reported to systemd only after the configuration is accepted and recovery has finished. |
| Stops | [THR-264](threats.md#thr-264) |
| Trade | Protects integrity. Costs availability. |
| Where | [`engine/platform/readiness.zig`](../../engine/platform/readiness.zig), [`engine/daemon/publish.zig`](../../engine/daemon/publish.zig) |
| What you see | `READY=1` arrives only after that. A failed start exits 1 without it. A reload sends `RELOADING=1`, then `READY=1`. |
| Proven by | [`tests/proofs/enforcement-storage/readiness-lifecycle.rb`](../../tests/proofs/enforcement-storage/readiness-lifecycle.rb) and [`tests/proofs/enforcement-storage/readiness-start-refusal.rb`](../../tests/proofs/enforcement-storage/readiness-start-refusal.rb): 9 of 9 cases passed on 0.5.2. The two scripts cover readiness through restart and reload, and refusal at startup. |
| Limits | A failed first send is retried ([CTL-091](#ctl-091)). |

### CTL-067

| Field | Detail |
|---|---|
| What fail2zig does | A reload triggered by `SIGHUP` is audited with the sender's uid as the kernel reports it. |
| Stops | [THR-265](threats.md#thr-265) |
| Trade | Protects integrity. |
| Where | [`engine/daemon/daemon.zig`](../../engine/daemon/daemon.zig), [`engine/daemon/reload.zig`](../../engine/daemon/reload.zig) |
| What you see | The audit line carries the signal sender's uid. |
| Proven by | [`tests/proofs/supply-config-migration/signal-reload-uid.rb`](../../tests/proofs/supply-config-migration/signal-reload-uid.rb): 1 of 1 case passed on 0.5.2. |
| Limits | Processes sharing a uid cannot be told apart. |

### CTL-068

| Field | Detail |
|---|---|
| What fail2zig does | The shipped systemd unit runs the daemon as the `fail2zig` user with three capabilities, filesystem and system-call restrictions, and no way to gain privileges. |
| Stops | [THR-272](threats.md#thr-272) |
| Trade | Protects integrity. Costs availability. |
| Where | [`deploy/fail2zig.service`](../../deploy/fail2zig.service) |
| What you see | The running service has the unit's user, capability set and restrictions. |
| Proven by | [`tests/proofs/enforcement-storage/service-confinement.rb`](../../tests/proofs/enforcement-storage/service-confinement.rb): 4 of 4 cases passed on 0.5.2. |
| Limits | Holds only when the daemon is started through the shipped unit ([ASM-002](guarantees.md#asm-002)). The three capabilities are significant ([GUAR-038](guarantees.md#guar-038)). |

### CTL-083

| Field | Detail |
|---|---|
| What fail2zig does | The daemon sends readiness only to the notification socket systemd provides, and its status line, which every local user can read, names jails and causes and never a path. |
| Stops | [THR-260](threats.md#thr-260), [THR-266](threats.md#thr-266) |
| Trade | Protects confidentiality. |
| Where | [`engine/daemon/publish.zig`](../../engine/daemon/publish.zig), [`engine/platform/sd_notify.zig`](../../engine/platform/sd_notify.zig), [`docs/reference/cli-fail2zig.md`](../reference/cli-fail2zig.md) |
| What you see | `systemctl status` shows the protection state and jail count, or the paused sources with jail names and causes. |
| Proven by | [`tests/proofs/enforcement-storage/status-line-privacy.rb`](../../tests/proofs/enforcement-storage/status-line-privacy.rb): 5 of 5 cases passed on 0.5.2. |
| Limits | The receiver is trusted as systemd provides it ([ASM-015](guarantees.md#asm-015)). |

### CTL-088

| Field | Detail |
|---|---|
| What fail2zig does | Every file-status lookup by path asks the kernel not to trigger an automount, so checking a path never mounts it. |
| Stops | [THR-269](threats.md#thr-269) |
| Trade | Protects availability. |
| Where | [`shared/sys.zig`](../../shared/sys.zig), [`engine/net/ipc_auth.zig`](../../engine/net/ipc_auth.zig) |
| What you see | A system-call trace shows `AT_NO_AUTOMOUNT` on every `statx` call that names a path. |
| Proven by | [`tests/proofs/enforcement-storage/metadata-no-automount.rb`](../../tests/proofs/enforcement-storage/metadata-no-automount.rb): 3 of 3 cases passed on 0.5.2. |
| Limits | A lookup on an already open descriptor resolves no path and needs no flag. |

### CTL-091

| Field | Detail |
|---|---|
| What fail2zig does | Readiness counts as delivered only after a `READY=1` send succeeds, and a failed send is repeated until one succeeds. |
| Stops | [THR-268](threats.md#thr-268) |
| Trade | Protects availability. |
| Where | [`engine/platform/sd_notify.zig`](../../engine/platform/sd_notify.zig), [`engine/daemon/publish.zig`](../../engine/daemon/publish.zig), [`docs/reference/cli-fail2zig.md`](../reference/cli-fail2zig.md) |
| What you see | The log records the failed first send once and the late delivery once. |
| Proven by | [`tests/proofs/enforcement-storage/readiness-retry.rb`](../../tests/proofs/enforcement-storage/readiness-retry.rb): 4 of 4 cases passed on 0.5.2. |
| Limits | If systemd's start timeout passes before any send succeeds, systemd stops the daemon as it would any late start. |

## Controls at BND-014 Support bundles and exports

### CTL-056

| Field | Detail |
|---|---|
| What fail2zig does | A support bundle replaces each recognized address with a label keyed for that bundle alone, and each recognized private path with `<path>`. |
| Stops | [THR-162](threats.md#thr-162) |
| Trade | Protects confidentiality. |
| Where | [`engine/cli/support_bundle.zig`](../../engine/cli/support_bundle.zig) |
| What you see | Addresses appear as family-prefixed labels and private paths as `<path>`. |
| Proven by | [`tests/proofs/operator-surfaces/bundle-label-isolation.rb`](../../tests/proofs/operator-surfaces/bundle-label-isolation.rb): 2 of 2 cases passed on 0.5.2. |
| Limits | Free text, unusual spellings and configured log paths can remain. The operator can choose to include addresses. |

### CTL-057

| Field | Detail |
|---|---|
| What fail2zig does | The writer creates a private temporary file for each named bundle or export. It publishes the complete file without replacing an existing destination. |
| Stops | [THR-164](threats.md#thr-164), [THR-387](threats.md#thr-387) |
| Trade | Protects confidentiality. Costs availability. |
| Where | [`client/exclusive_file.zig`](../../client/exclusive_file.zig), [`client/export.zig`](../../client/export.zig), [`client/blocklist_export.zig`](../../client/blocklist_export.zig), [`engine/cli/support_bundle.zig`](../../engine/cli/support_bundle.zig) |
| What you see | An existing destination is refused, and a new file is created with mode 0600. |
| Proven by | [`tests/proofs/operator-surfaces/bundle-exclusive-output.rb`](../../tests/proofs/operator-surfaces/bundle-exclusive-output.rb): 12 of 12 cases passed on 0.5.2. |
| Limits | If cleanup fails, a private temporary file can remain. The caller controls standard output. |

### CTL-058

| Field | Detail |
|---|---|
| What fail2zig does | The bundle keeps only per-family counts from the firewall reading and drops individual entries. |
| Stops | [THR-167](threats.md#thr-167) |
| Trade | Protects confidentiality. |
| Where | [`engine/cli/support_bundle.zig`](../../engine/cli/support_bundle.zig) |
| What you see | The firewall section holds counts and metadata, with no item list. |
| Proven by | [`tests/proofs/operator-surfaces/bundle-firewall-aggregate.rb`](../../tests/proofs/operator-surfaces/bundle-firewall-aggregate.rb): 2 of 2 cases passed on 0.5.2. |
| Limits | Other sections rely on the redaction in [CTL-056](#ctl-056) and [CTL-094](#ctl-094). |

### CTL-094

| Field | Detail |
|---|---|
| What fail2zig does | The support bundle runs `nft` only from `/usr/sbin`, keeps warnings from a JSON-format log file, replaces private paths and configured addresses, and writes its file only when complete, never over an existing one. |
| Stops | [THR-160](threats.md#thr-160), [THR-161](threats.md#thr-161), [THR-163](threats.md#thr-163), [THR-166](threats.md#thr-166), [THR-168](threats.md#thr-168) |
| Trade | Protects confidentiality. |
| Where | [`engine/cli/support_bundle.zig`](../../engine/cli/support_bundle.zig), [`docs/operations/support-bundle.md`](../operations/support-bundle.md) |
| What you see | A failed write exits 1 and leaves no file. |
| Proven by | [`tests/proofs/operator-surfaces/support-bundle-safety.rb`](../../tests/proofs/operator-surfaces/support-bundle-safety.rb): 7 of 7 cases passed on 0.5.2. |
| Limits | Free log text can still carry other host names and parts of paths that contain spaces. |

### CTL-098

| Field | Detail |
|---|---|
| What fail2zig does | A support bundle run as root reads only the journal as root. A child process drops to the `fail2zig` account, and verifies the drop, before any configuration, state or log read; the root process only writes the returned bytes, up to a fixed bound. |
| Stops | Supports protection against [THR-160](threats.md#thr-160), [THR-163](threats.md#thr-163) |
| Trade | Protects integrity. |
| Where | [`engine/cli/support_bundle.zig`](../../engine/cli/support_bundle.zig) |
| What you see | A system-call trace shows the drop before the first configuration read and no root read of configuration or state. |
| Proven by | [`tests/proofs/operator-surfaces/support-bundle-privsep.rb`](../../tests/proofs/operator-surfaces/support-bundle-privsep.rb): 5 of 5 cases passed on 0.5.2. |
| Not shown | This proof observes which account reads each input. [CTL-094](#ctl-094) checks helper selection and the contents of the bundle. |
| Limits | `journalctl` itself still runs as root, and the child has only the account's primary group. |

## Controls at BND-015 Blocklist files

### CTL-121

| Field | Detail |
|---|---|
| What fail2zig does | One ceiling counts every standing entry, whatever placed it: default 1,048,576, settable from 0 to 16,777,216. A request that would pass it is refused whole before anything is written, and a fourth strike at the ceiling is held as a 7-day ban. ipset sets are created at the maximum size. |
| Stops | [THR-367](threats.md#thr-367), [THR-381](threats.md#thr-381) |
| Trade | Protects availability, at some cost to availability. |
| Where | [`engine/store/standing_move.zig`](../../engine/store/standing_move.zig), [`engine/daemon/admin_list.zig`](../../engine/daemon/admin_list.zig), [`engine/store/standing_config.zig`](../../engine/store/standing_config.zig), [`engine/store/migration.zig`](../../engine/store/migration.zig), [`engine/firewall/inspection_tool_change.zig`](../../engine/firewall/inspection_tool_change.zig), [`engine/firewall/inspection_tool_read.zig`](../../engine/firewall/inspection_tool_read.zig) |
| What you see | A load over the ceiling is refused. A fourth-strike detection stays an active ban for seven days when there is no room for a standing one. |
| Proven by | [`tests/proofs/enforcement-storage/standing-ceiling.rb`](../../tests/proofs/enforcement-storage/standing-ceiling.rb): 12 of 12 cases passed on 0.5.2. All 11 ipset standing sets used the maximum size. With the ceiling at one, two imported bans were refused; they were activated after it was raised to two, and both stayed after it fell back to one. |
| Limits | Lowering the ceiling keeps existing entries. An upgrade carries permanent bans over even when the total exceeds it. |

### CTL-126

| Field | Detail |
|---|---|
| What fail2zig does | The client validates and hashes the complete regular file and reads it again to send the entries. It commits only when both passes match. |
| Stops | [THR-364](threats.md#thr-364), [THR-366](threats.md#thr-366), [THR-367](threats.md#thr-367) |
| Trade | Protects integrity and availability, at some cost to availability. |
| Where | [`client/blocklist_file.zig`](../../client/blocklist_file.zig), [`client/blocklist_load.zig`](../../client/blocklist_load.zig) |
| What you see | The client reports the first bad input and withholds the commit when the two reads differ. |
| Proven by | [`tests/proofs/enforcement-storage/list-file-checks.rb`](../../tests/proofs/enforcement-storage/list-file-checks.rb): 24 of 24 cases passed on 0.5.2. |
| Limits | The operator or designated updater must control the file and its path. The lockout guard applies in the calling client. |

### CTL-127

| Field | Detail |
|---|---|
| What fail2zig does | Range and exemption sets hold only the widest ranges, with narrower ones folded in. A new set is built whole beside the live one and switched in. Every claim stays in the state file, and a range is reported as not confirmed until the set that covers it is in the kernel. |
| Stops | [THR-380](threats.md#thr-380) |
| Trade | Protects integrity. Costs availability. |
| Where | [`engine/runtime/standing_build.zig`](../../engine/runtime/standing_build.zig), [`engine/store/standing_build_walk.zig`](../../engine/store/standing_build_walk.zig), [`engine/firewall/standing.zig`](../../engine/firewall/standing.zig) |
| What you see | Nested claims stay in the state file. Only the widest ranges reach the kernel. |
| Proven by | [`tests/proofs/enforcement-storage/standing-range-build.rb`](../../tests/proofs/enforcement-storage/standing-range-build.rb): 10 of 10 cases passed on 0.5.2. |
| Limits | Confirmation follows the switch. A large change to ranges takes work in proportion to the ranges in that address family. |

### CTL-132

| Field | Detail |
|---|---|
| What fail2zig does | A list entry wider than the minimum prefix for its address family is refused by the client and the daemon unless the load explicitly allows wide entries. The lockout guard stays on when they are allowed, and an entry that covers the host or the SSH peer also needs --force. |
| Stops | [THR-365](threats.md#thr-365) |
| Trade | Protects integrity. Costs availability. |
| Where | [`client/blocklist_load.zig`](../../client/blocklist_load.zig), [`engine/daemon/admin_list.zig`](../../engine/daemon/admin_list.zig), [`engine/ban/limits.zig`](../../engine/ban/limits.zig) |
| What you see | The loader reports the offending entry and line. The previous list stays in force after a refusal. |
| Proven by | [`tests/proofs/enforcement-storage/list-width-guard.rb`](../../tests/proofs/enforcement-storage/list-width-guard.rb): 22 of 22 cases passed on 0.5.2. |
| Limits | An explicit override can admit a wider entry. The lockout guard still applies. |
