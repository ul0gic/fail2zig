# Operator surfaces proofs

Who may read or change protection, and what operators see. The main [trust boundaries](../../../docs/security/threat-model.md#trust-boundaries) for this area are listed below. See the [proof index](../index.yaml) for every boundary associated with a script.

- [BND-002](../../../docs/security/threat-model.md#bnd-002) Local user -> admin socket
- [BND-003](../../../docs/security/threat-model.md#bnd-003) Any caller that can reach the port -> HTTP monitoring listener
- [BND-010](../../../docs/security/threat-model.md#bnd-010) The daemon's replies and the caller's environment -> the client and the operator's terminal
- [BND-014](../../../docs/security/threat-model.md#bnd-014) Daemon and host data -> support bundles, exports and their recipients
- [BND-015](../../../docs/security/threat-model.md#bnd-015) Blocklist publishers and local file writers -> the client and the standing bans loaded from a file
