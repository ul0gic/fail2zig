# Supply, configuration and migration proofs

What gets installed, what policy the daemon runs, and what migration imports. The main [trust boundaries](../../../docs/security/threat-model.md#trust-boundaries) for this area are listed below. See the [proof index](../index.yaml) for every boundary associated with a script.

- [BND-012](../../../docs/security/threat-model.md#bnd-012) The release channel -> the installer running as root
- [BND-004](../../../docs/security/threat-model.md#bnd-004) Whoever can write the configuration, rule, ignore or zone files -> the daemon's policy
- [BND-011](../../../docs/security/threat-model.md#bnd-011) A fail2ban configuration tree and database -> the migration tools
