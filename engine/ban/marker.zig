// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Defines the marker token: an 8-byte non-zero random epoch, then an 8-byte big-endian generation counted from 0.
// Holds: A token is exactly one IPv6 address long, so the marker set and the stored IPv6 host scope carry it unchanged.

pub const Token = [16]u8;
