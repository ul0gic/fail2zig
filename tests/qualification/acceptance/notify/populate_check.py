#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Asserts one property per call for the notify population: healthy status JSON, or an exact kernel element count.
# Holds: A kernel dump with a duplicate subject or an element without a finite deadline never passes the count.

import json
from pathlib import Path
import re
import sys

mode, *args = sys.argv[1:]


def require(value, message):
    if not value:
        raise SystemExit(message)


def kernel(path):
    result = {}
    for line in Path(path).read_text().splitlines():
        if not line.startswith('elem '):
            continue
        words = line.split()
        key = words[1]
        require(key not in result, 'duplicate kernel subject ' + key)
        deadline = re.search(r'\bdeadline_ms=(\d+)\b', line)
        require(deadline is not None, 'missing finite kernel deadline')
        result[key] = int(deadline.group(1))
    return result


if mode == 'status':
    data = json.loads(Path(args[0]).read_text())
    require(data.get('storage') == 'healthy', 'storage is not healthy')
    require(data.get('protection') == 'active', 'protection is not active')
elif mode == 'count':
    okay = len(kernel(args[0])) == int(args[1])
    if len(args) > 2 and args[2] == 'quiet':
        sys.exit(0 if okay else 1)
    require(okay, 'kernel count mismatch')
else:
    raise SystemExit('unknown assertion mode')
