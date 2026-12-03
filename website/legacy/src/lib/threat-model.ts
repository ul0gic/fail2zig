/** Website STRIDE register, reconciled with the engine model and 0.4.9 security handoff.
 * The engine document groups threats by surface; these stable IDs group them by STRIDE.
 * Implementation notes are trusted, repository-authored HTML.
 */
export const THREAT_MODEL_VERSION = '0.4.9';
export const threatCategories = [
  {
    name: 'Spoofing',
    question: 'Who can impersonate a trusted source?',
    letter: 'S',
    slug: 'spoofing',
    threats: [
      {
        id: 'S-01',
        title: 'Unauthorized IPC access',
        boundary: 'TB-05',
        status: 'Mitigated',
        mitigation: 'Socket permissions and peer credentials distinguish monitoring from administration.',
        risk: 'Root or the daemon UID can change protection. Monitoring-group access exposes aggregate operational data but grants neither address-level queries nor mutation authority.',
        details:
          'The socket is mode <code>0660</code>. The shipped daemon runs as <code>fail2zig</code>; its configured service/monitor group can read aggregate status, metrics and redacted configuration. Ban lists, history, firewall inventory and mutations require uid 0 or the daemon UID, checked through <code>SO_PEERCRED</code>. The installer can select a custom group.',
      },
      {
        id: 'S-02',
        title: 'Spoofed source addresses',
        boundary: 'TB-02',
        status: 'Accepted',
        mitigation: 'Filters use the source address recorded by the service, matched by structural position.',
        risk: 'A service that trusts forged proxy headers can record a false address. Operators must configure trusted proxies correctly. Hostname ignore entries also trust the system resolver.',
        details:
          'fail2zig operates on the source IP the service records. If the service trusts attacker-supplied proxy headers, the attacker can appear as an ignore-listed IP — operators must configure the service to record the real source address. Filter design uses structural positions, not header substrings.',
      },
    ],
  },
  {
    name: 'Tampering',
    question: 'What can an attacker change?',
    letter: 'T',
    slug: 'tampering',
    threats: [
      {
        id: 'T-01',
        title: 'Configuration tampering',
        boundary: 'A.02',
        status: 'Mitigated',
        mitigation: 'Unsafe write permissions are rejected; configuration is validated before startup proceeds.',
        risk: 'A non-root owner produces a warning. Root access and filesystem integrity remain trust assumptions.',
        details:
          'The shipped configuration is <code>0640</code>, owned by <code>root:fail2zig</code>. Loading refuses world-writable files or files writable by a non-root group, and warns about a non-root owner. Validation runs before firewall or event-loop changes. Trusted administrators and filesystem integrity remain assumptions A.04 and A.02.',
      },
      {
        id: 'T-02',
        title: 'Persisted-state tampering',
        boundary: 'A.02',
        status: 'Mitigated',
        mitigation:
          'Private native state and transactional SQLite commits preserve recovery information; unusable state is refused.',
        risk: 'Database integrity checks are not authentication against an attacker who can rewrite the store. State-directory access and coherent backups remain trusted.',
        details:
          'SQLite holds receipts, checkpoints, retries, ownership, effect intent and confirmed history. The native parent and database must belong to the service UID. Corrupt or incompatible state causes startup refusal, not an empty-state reset. Preserve the database and WAL/SHM coherently; repair access or restore original state before recovery.',
      },
      {
        id: 'T-03',
        title: 'Forged service logs',
        boundary: 'TB-02',
        status: 'Accepted',
        mitigation: 'The model explicitly treats service-produced logs as authoritative input.',
        risk: 'A compromised service can fabricate failures or suppress them; fail2zig cannot establish their truth.',
        details:
          'A compromised service can forge any log content. This is covered by A.03 — fail2zig cannot distinguish a forged log from a real one. Operators should treat a compromised service as a precondition to investigate host integrity, not a fail2zig failure mode.',
      },
    ],
  },
  {
    name: 'Repudiation',
    question: 'Which actions leave a record?',
    letter: 'R',
    slug: 'repudiation',
    threats: [
      {
        id: 'R-01',
        title: 'Incomplete decision history',
        boundary: 'TB-05',
        status: 'Partial',
        mitigation:
          'Mutation audit lines record the command, target, jail, peer UID and outcome; durable state records administrative requests and confirmed history.',
        risk: 'History retention is bounded and is not a cryptographically authenticated audit archive.',
        details:
          '<code>fail2zig history</code> provides paginated confirmed history to administrators. Each mutation request writes an audit line when its outcome is known; its durable record is the <code>admin_requests</code> row. Administrative mutations return structured outcomes and revisions, distinguishing installed, partial and uncertain effects. Required recovery anchors stay pinned during retention. External audit retention needs its own protected storage and policy.',
      },
    ],
  },
  {
    name: 'Information disclosure',
    question: 'Who can read operational data?',
    letter: 'I',
    slug: 'information-disclosure',
    threats: [
      {
        id: 'I-01',
        title: 'Exposed operational endpoints',
        boundary: 'TB-06',
        status: 'Mitigated',
        mitigation: 'HTTP defaults to loopback; metrics_enabled = false removes the HTTP listener.',
        risk: 'Loopback is not authentication. Aggregate status remains visible to local callers, and HTTP shares the privileged daemon process.',
        details:
          'In v0.4.9, read-only HTTP serves <code>/metrics</code>, <code>/api/status</code> and <code>/api/health</code>; <code>/api/bans</code> returns 403. <code>/api/health</code> reports HTTP 200 when ready and 503 otherwise. Remote exposure needs operator access controls; disabling HTTP leaves IPC monitoring available.',
      },
      {
        id: 'I-02',
        title: 'Unauthorized ban-list access',
        boundary: 'TB-05',
        status: 'Mitigated',
        mitigation:
          'Ban lists, history and firewall inventory require root or the daemon UID, as do protection mutations.',
        risk: 'Aggregate monitoring still reveals host activity. Limit group membership and protect administrator access to address-level data.',
        details:
          'In v0.4.9, group members retain aggregate status, metrics and redacted configuration. Ban lists, history, firewall inventory and changes require uid 0 or the daemon UID. The HTTP ban-list endpoint returns 403.',
      },
      {
        id: 'I-03',
        title: 'Sensitive operational logs',
        boundary: 'TB-03',
        status: 'Mitigated',
        mitigation: 'Journal access controls restrict operational logs; info-level output excludes full log content.',
        risk: 'Ban IPs remain operational data. Debug output and journal-reader permissions need appropriate handling.',
        details:
          "Operational logs go to journald under the daemon's unit. Access follows journald's access model (per-user journal, systemd-journal group). fail2zig redacts log content in <code>info</code>-level output; full per-line decisions are only logged at <code>debug</code>.",
      },
    ],
  },
  {
    name: 'Denial of service',
    question: 'What happens under resource pressure?',
    letter: 'D',
    slug: 'denial-of-service',
    threats: [
      {
        id: 'D-01',
        title: 'State exhaustion from log floods',
        boundary: 'TB-03',
        status: 'Mitigated',
        mitigation:
          'Explicit admission, queue, retry and storage limits bound native processing without evicting critical protection state.',
        risk: 'Exhaustion can pause ingestion or require intervention. Admission budgets are not a guarantee against host OOM or a total RSS limit.',
        details:
          'Native resource plans cover sources, detection, retries and administration; SQLite has separate heap/page limits. Durable receipts, active owners and unresolved effect intent are retained. Storage failure pauses affected ingestion and exposes degraded health while preserving protection. Under tracking-pool pressure, idle partial counts may be evicted; a slow attacker can lose its accumulated count. Live bans are never evicted.',
      },
      {
        id: 'D-02',
        title: 'Pathological parser input',
        boundary: 'TB-03',
        status: 'Mitigated',
        mitigation: 'Compiled matchers and bounded native JSON rules limit record size and matching work.',
        risk: 'Finite input and work limits do not eliminate sustained CPU/I/O pressure or guarantee that every service log is truthful.',
        details:
          'Built-ins and custom native rules produce typed subjects without arbitrary regex execution or shell evaluation. The custom-rule path caps rule documents at 4 KiB and records at 2 KiB, with bounded fields, segments and work. These are path-specific limits, not a whole-daemon allocation guarantee.',
      },
      {
        id: 'D-03',
        title: 'Authorized-client IPC flooding',
        boundary: 'TB-05',
        status: 'Partial',
        mitigation: 'A bounded connection backlog limits queued connections.',
        risk: 'Per-client rate limiting is not implemented; an authorized client can degrade control-plane responsiveness.',
        details:
          'The connection backlog is bounded; per-client rate limiting remains future work. An authorized client can degrade control-plane responsiveness.',
      },
      {
        id: 'D-04',
        title: 'Slow or malformed HTTP requests',
        boundary: 'TB-06',
        status: 'Mitigated',
        mitigation: 'Request deadlines and bounded HTTP buffers/connections limit listener work.',
        risk: 'Clients can occupy finite slots. HTTP parsing remains in the privileged daemon process.',
        details:
          'HTTP is optional: <code>metrics_enabled = false</code> removes its listener while retaining IPC. Keep loopback binding or apply external access controls. Check readiness and protection status when assessing enforcement.',
      },
      {
        id: 'D-05',
        title: 'Unavailable firewall protection',
        boundary: 'TB-04',
        status: 'Mitigated',
        mitigation:
          'Persisted intent, kernel acknowledgements and owned-state readback distinguish installed protection from partial or uncertain effects.',
        risk: 'Observe-only mode blocks no traffic. Namespace and backend scope limits still apply, and uncertainty can require recovery.',
        details:
          'nftables confirms an atomic batch through the kernel acknowledgement; ipset and iptables confirm through readback. Ongoing checks reconcile owned rules. <code>global.firewall</code> selects the backend; an explicit selection never falls back. Automatic detection stops on permission denial. Unusable required enforcement refuses startup by default; explicit <code>on_no_backend = "log-only"</code> permits degraded observation. Overlapping jail owners retain independent protection. Effects stay in the current network namespace; custom selectors are unsupported. A configured <code>banip</code> entry replaces an existing ban expiry with its own, even if that shortens the ban.',
      },
    ],
  },
  {
    name: 'Elevation of privilege',
    question: 'What authority could an attacker gain?',
    letter: 'E',
    slug: 'elevation-of-privilege',
    threats: [
      {
        id: 'E-01',
        title: 'Parser compromise with daemon privileges',
        boundary: 'TB-03',
        status: 'Partial',
        mitigation:
          'ReleaseSafe checks, bounded parsing, a dedicated UID and the shipped systemd sandbox reduce exposure.',
        risk: 'SQLite C and HTTP share process privileges. These controls neither prove whole-process memory safety nor eliminate privileged compromise.',
        details:
          'The unit retains <code>CAP_NET_ADMIN</code>, <code>CAP_NET_RAW</code> and <code>CAP_DAC_READ_SEARCH</code>. NET_RAW permits raw IP sockets; AF_PACKET is excluded. Filesystem/syscall restrictions and <code>NoNewPrivileges</code> narrow authority, but there is no separate unprivileged HTTP process.',
      },
      {
        id: 'E-02',
        title: 'Log injection causes wrongful bans',
        boundary: 'TB-02',
        status: 'Mitigated',
        mitigation:
          'Structural source-IP matching, byte-class restrictions and ignore rules constrain ban decisions. SSH takes the client address from the connection field.',
        risk: 'Protection depends on trustworthy service log fields; forged authoritative fields remain outside the parser’s guarantee.',
        details:
          'Filters use the source-address field in supported log formats. The v0.4.9 SSH correction prevents an address typed into a username or banner from selecting the ban target. Byte-class restrictions prevent crafted payloads from spanning fields. <code>ignoreip</code> CIDRs always win. These controls depend on the service keeping attacker-controlled text separate from authoritative source-IP fields. The self-address ignore list refreshes at start or reload; a newly assigned host address is not covered until then.',
      },
      {
        id: 'E-03',
        title: 'Unauthorized unban requests',
        boundary: 'TB-05',
        status: 'Mitigated',
        mitigation:
          'Ban and unban mutations require root or the daemon UID, independently of monitoring-group membership.',
        risk: 'Trusted administrators can deliberately remove protection; the daemon does not defend against their authority.',
        details:
          'Peer credentials authorize mutation. A monitoring-group member cannot unban merely by connecting to the socket. Removing one jail owner does not release protection still owned by another jail. The client lockout guard is a convenience: an authorized caller can bypass it with <code>--force</code> or a direct socket request.',
      },
      {
        id: 'E-04',
        title: 'Compromised release artifacts',
        boundary: 'A.02',
        status: 'Mitigated',
        mitigation:
          'Release checksums and build-provenance attestations support verification; CI actions are pinned to commit SHAs.',
        risk: 'Provenance does not prove source or toolchain safety. Byte-identical reproducible builds are not claimed.',
        details:
          'Each release publishes <code>SHA256SUMS</code> and a SLSA build-provenance attestation, verifiable with <code>gh attestation verify</code>. GitHub Actions are pinned to full commit SHAs. These provide artifact integrity and provenance checks; byte-identical rebuilds are not claimed.',
      },
    ],
  },
] as const;
