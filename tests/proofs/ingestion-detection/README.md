# Ingestion and detection proofs

What gets read from logs and the journal, and who gets banned for it. The main [trust boundaries](../../../docs/security/threat-model.md#trust-boundaries) for this area are listed below. See the [proof index](../index.yaml) for every boundary associated with a script.

- [BND-001](../../../docs/security/threat-model.md#bnd-001) Remote client of a watched service -> detection and ban decisions
- [BND-007](../../../docs/security/threat-model.md#bnd-007) Any process that can write to the journal -> journal jails
- [BND-008](../../../docs/security/threat-model.md#bnd-008) Whoever can write or replace a watched log path -> the file source
- [BND-009](../../../docs/security/threat-model.md#bnd-009) DNS server and network path -> addresses used by custom rules and hostname exclusions
