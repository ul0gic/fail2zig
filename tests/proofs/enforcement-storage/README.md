# Enforcement and storage proofs

Whether the kernel and the state file hold what the daemon reports. The main [trust boundaries](../../../docs/security/threat-model.md#trust-boundaries) for this area are listed below. See the [proof index](../index.yaml) for every boundary associated with a script.

- [BND-006](../../../docs/security/threat-model.md#bnd-006) Other firewall administrators and tools -> the kernel state the daemon reads back and relies on
- [BND-005](../../../docs/security/threat-model.md#bnd-005) The state file as found on disk -> the daemon that reads it back
- [BND-013](../../../docs/security/threat-model.md#bnd-013) The service manager and host environment -> the daemon's start conditions
- [BND-015](../../../docs/security/threat-model.md#bnd-015) Blocklist publishers and local file writers -> the client and the standing bans loaded from a file
