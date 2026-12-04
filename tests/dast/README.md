# Runtime attack testing

Hostile, generated input against a running daemon through its real interfaces:
malformed and stalled control-socket clients, forged and oversized DNS replies,
log floods and crafted records. Each run checks that the daemon stays up, keeps
its limits and leaves protection unchanged.

These runs need the installed daemon and run on the lab target, like
`../proofs/`.
