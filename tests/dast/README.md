# Planned runtime attack testing

This directory contains no runnable suite. The planned cases cover
malformed and stalled control-socket clients, forged and oversized DNS replies,
log floods and crafted records. Each run would check that the daemon stays
up, keeps its limits and leaves protection unchanged.

The planned runs require an installed daemon on a lab host.
