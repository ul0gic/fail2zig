# Supply, configuration and migration proofs

What gets installed, what policy the daemon runs, and what migration imports. Proofs here cover these trust boundaries:

- BND-012 The release channel -> the installer running as root
- BND-004 Whoever can write the configuration, rule, ignore or zone files -> the daemon's policy
- BND-011 A fail2ban configuration tree and database -> the migration tools
