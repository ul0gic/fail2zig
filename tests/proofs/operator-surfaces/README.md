# Operator surfaces proofs

Who may read or change protection, and what operators see. Proofs here cover these trust boundaries:

- BND-002 Local user -> admin socket
- BND-003 Any caller that can reach the port -> HTTP monitoring listener
- BND-010 The daemon's replies and the caller's environment -> the client and the operator's terminal
- BND-014 Daemon and host diagnostics -> a support bundle and its selected reader
