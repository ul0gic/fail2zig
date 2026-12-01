# Embedded SQLite

Unmodified upstream SQLite **3.54.1** amalgamation, downloaded 2026-12-01 from
[the official release archive](https://sqlite.org/2026/sqlite-amalgamation-3540100.zip).
The archive SHA3-256 matches the hash published on the
[SQLite download page](https://sqlite.org/download.html):

`92281c86e2957f9b9305890f9ac04204caa7b677cc868dc326d942689df28e30`

Retained files and SHA-256:

- sqlite3.c: `0c657666d819f261cc4007526ad57e1669de9949df7a8ea847aa284a2bf0ee52`
- sqlite3.h: `d6c84557261893439b341d2e6c35187ae3ea24fbfd843ad94616f72d89242b8c`

SQLite is dedicated to the public domain; retain its upstream notices in these files.
See [SQLite copyright](https://sqlite.org/copyright.html). These upstream files are not
project-authored Zig or relicensed as project-authored AGPL code.

`build.zig` compiles the C amalgamation directly with Zig's C compiler and links it
statically. No source generator, configure script, Tcl, Python, installed SQLite library
or SQLite service is required. The command-line shell and extension header are omitted.

The build defines `SQLITE_OMIT_LOAD_EXTENSION=1`, which removes dynamic extension loading,
and `SQLITE_ENABLE_DBSTAT_VTAB=1`, which enables SQLite's `dbstat` virtual table. Both flags
are present in the diagnostic and release C flag sets in `build.zig`. The shipped support
bundle uses `dbstat` through `Store.footprint` to report table and index footprint details.
Default thread safety, mutexes and integrity features remain enabled. Connection setup
requires WAL, FULL synchronous commits, foreign keys and untrusted schema. Upstream
[compile options](https://sqlite.org/compile.html) document the build settings.

When updating, verify the archive against the upstream published hash, update these hashes
and the embedded-version test, and rerun transaction/restart/upgrade tests on supported
targets. Do not patch the amalgamation or adopt extra feature-removal flags silently.

The active daemon uses this statically embedded SQLite library for durable runtime state.
Legacy state migration and continuity requirements are documented separately from the
upstream amalgamation and its pinned provenance.
