#!/usr/bin/env ruby
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Runs every indexed proof script for the selected controls and streams their case events.
# Holds: Each script must report its own cases even when another script proves the same control.

require_relative "proof"
require_relative "../case_runner"

CaseRunner.run(__dir__, "proofs", Proof::EVENT_PREFIX, Proof::EVENT_ENV => "1")
