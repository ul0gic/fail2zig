# Enforcement and storage proofs

Whether the kernel and the state file hold what the daemon reports. Proofs here cover these trust boundaries:

- BND-006 Other firewall administrators and tools -> the kernel state the daemon reads back and relies on
- BND-005 The state file as found on disk -> the daemon that reads it back
- BND-013 The service manager and host environment -> the daemon's start conditions
