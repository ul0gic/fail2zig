# Ingestion and detection proofs

What gets read from logs and the journal, and who gets banned for it. Proofs here cover these trust boundaries:

- BND-001 Remote client of a watched service -> detection and ban decisions
- BND-007 Any process that can write to the journal -> journal jails
- BND-008 Whoever can write or replace a watched log path -> the file source
- BND-009 DNS server and network path -> addresses used by custom rules and hostname exclusions
