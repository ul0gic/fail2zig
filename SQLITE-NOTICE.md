# Embedded SQLite notice

fail2zig statically embeds the unmodified upstream SQLite 3.54.1 amalgamation.
It was downloaded on 2026-12-01 from the
[official SQLite archive](https://sqlite.org/2026/sqlite-amalgamation-3540100.zip).
The archive SHA3-256 published by SQLite is:

`92281c86e2957f9b9305890f9ac04204caa7b677cc868dc326d942689df28e30`

Retained upstream files and SHA-256 identities:

- `sqlite3.c`: `0c657666d819f261cc4007526ad57e1669de9949df7a8ea847aa284a2bf0ee52`
- `sqlite3.h`: `d6c84557261893439b341d2e6c35187ae3ea24fbfd843ad94616f72d89242b8c`

SQLite is dedicated to the public domain. Its upstream notice is available at
[sqlite.org/copyright.html](https://sqlite.org/copyright.html). The embedded
SQLite files are not project-authored Zig and are not relicensed as fail2zig
AGPL code.

The amalgamation is compiled directly into the executable with
`SQLITE_OMIT_LOAD_EXTENSION=1`; fail2zig does not require an installed SQLite
library or database service.
