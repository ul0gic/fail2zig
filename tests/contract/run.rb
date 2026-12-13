#!/usr/bin/env ruby
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Runs indexed contracts through the rootless test fixture.
# Holds: No contract starts as root.

require_relative "contract"
require_relative "../case_runner"

abort "contract tests must run without root" if Process.euid.zero?
CaseRunner.run(__dir__, "contracts", Contract::EVENT_PREFIX)
