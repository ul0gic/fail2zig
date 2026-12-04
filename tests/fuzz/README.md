# Fuzzing

Fuzz targets for the parsers that read untrusted bytes: log records, DNS
replies, control-socket frames, the client's reply reader and configuration.
Each target states the invariant it checks beyond "no crash or hang", for
example that damaged bytes never yield a peer address.

Fuzzing runs on a development host against the parsers directly, not against a
running daemon.
