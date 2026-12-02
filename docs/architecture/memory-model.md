---
title: 'Memory and durable resource limits'
description: 'How native admission, bounded storage and recovery preserve protection under resource pressure.'
sidebar_position: 2
category: Architecture
audience: engineer
last_verified: 2026-11-15
---

## What the limits mean

fail2zig bounds native ingestion, detection, retries, storage and administration.
It does not promise a whole-process RSS ceiling or zero allocation throughout
the daemon. Zig allocation checks, SQLite's separate heap and kernel/process
resources have different accounting boundaries.

The old tracker-only model is not the native runtime's durability contract.
Critical receipts, active protection owners and unresolved enforcement intent
are not evicted merely to make room for new traffic.

## Admission before work

Startup builds a resource plan and refuses configurations that cannot fit their
native memory or descriptor budgets. The default plan admits at most 64 enabled
jails and eight file incarnations per jail. All jails share one tracking pool of
65,536 tracked addresses and 65,536 live bans; a live ban holds no tracking entry.
When the pool is full the oldest idle tracked address whose firewall rule is
confirmed removed makes room, chosen from the 16 oldest; live bans are never
evicted, and a jail that reaches a limit reports `waiting (RetryCapacity)` and
resumes as room frees. The tracked figure is checked when an address is added, so
bans that expire can take it above 65,536 for a while
([resource boundaries](../architecture.md#resource-boundaries)). Rule programs also have explicit input and work limits.

| Configuration              | Default | Boundary                                                                                |
| -------------------------- | ------- | --------------------------------------------------------------------------------------- |
| `memory_ceiling_mb`        | 64      | Accepted and range-checked, minimum 16; no admission or runtime check reads it.         |
| `native_memory_ceiling_mb` | 512     | Native admission budget; the 65,536-ban plan is about 337 MiB with two enforcing jails. |
| `native_fd_ceiling`        | 8192    | Descriptor admission budget; at start the soft open-file limit is raised toward it, never past the hard limit. |

SQLite has a 64 MiB hard limit on its live allocations and a 32 MiB page-cache
target within that limit. Both ordinary allocations and page buffers count
toward the same heap total.

On Linux with 4 KiB system pages, the daemon can pack fifteen 4,368-byte
buffers into sixteen pages. It reserves 32 MiB of virtual address space and
touches pages as slots are used. When the last slot using a page is freed, the
daemon asks the kernel to discard that page. SQLite uses its original allocator
for other sizes, when all slots are occupied, or when the platform cannot
support this layout. A failed discard also sends new allocations to the original
allocator. OS page rounding and allocator bookkeeping contribute to process RSS.

Stored retry rows are bounded at the tracking limit plus 65,536, which is
131,072 by default.

Adding sources or native rules can change the admitted plan. A syntactically valid
configuration can still fail runtime admission; inspect the reported cause rather
than raising every limit without understanding the workload.

## Durable state is part of the budget

SQLite stores complete record receipts, source checkpoints, retry state, policy,
protection ownership, effect intent and confirmed history. Database pages and the
SQLite heap are bounded separately from Zig-owned allocations. Retention can
reclaim eligible history while required recovery anchors remain pinned.

```mermaid
flowchart LR
  A[Source record] --> B[Bounded admission]
  B --> C[Durable receipt and checkpoint]
  C --> D[Detection and policy]
  D --> E[Durable effect intent]
  E --> F[Dispatch and kernel readback]
```

New work is admitted only while the state file's used pages, plus the pages
owed to work already admitted, fit in 262,144 pages (1 GiB). At that line intake
waits while settlement, expiry, unban and cleanup keep writing. SQLite's own limit
is 16,384 pages higher, so the file can reach 1 GiB plus 64 MiB; a file past that
is refused at start. It never shrinks: rows removed by cleanup and retention free
pages for reuse inside it. Records are kept only while something needs them, and
the two per-address memory tables are trimmed back toward 65,536 rows each, a
threshold rather than a strict maximum, since rows whose address is still in use are
kept. `status` shows
allocated and used pages. The
[resource boundaries](../architecture.md#resource-boundaries) give the details.

Source acknowledgement and in-memory publication follow the relevant commit.
Original event and receipt times survive retries and restart, so retry does not
invent a fresh observation window or extend an existing deadline.

## Exhaustion and recovery

When required storage fails, affected ingestion pauses and health becomes degraded.
Existing protection is retained; the administrative surface remains available to
report the cause. When the state file reaches its page capacity, sources wait with
`StorageCapacity` instead; consumed history and memory can be given up early, and
the daemon counts and logs what it gave up. Capacity pressure never discards live
bans, pending work, unresolved effects or active owners.

Corrupt or incompatible state is refused at startup. Do not delete the database
or its sidecars to suppress a failure. Repair access or restore coherent state,
then verify ownership and source continuity before considering the daemon healthy.
See [upgrade and recovery guidance](../guides/upgrading.md).

## Measure the complete deployment

Use OS process metrics alongside `fail2zig status` and readiness. Include SQLite,
source count, journalctl children, backend helpers, database size and descriptor
use in a workload review. A parser microbenchmark cannot establish daemon memory,
end-to-end throughput or latency under storage pressure.

Release qualification supplies bounded-component and recovery evidence,
not a new comparative performance benchmark. The
[architecture document](../architecture.md)
defines the release's resource boundary.
