# Planned parser fuzzing

This directory contains no runnable fuzz targets. The plan covers parsers for
log records, DNS replies, control-socket frames, client replies and configuration.
Each target would check for crashes, hangs and a parser-specific failure
such as extracting a peer address from damaged input.

The targets would exercise the parsers directly on a development host.
