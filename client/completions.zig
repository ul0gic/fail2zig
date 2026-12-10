// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Supplies the bash, zsh and fish completion scripts for the fail2zig command.
// Holds: Each script is a constant compiled into the binary; producing one reads no file, environment variable or socket.

pub fn generateBash() []const u8 {
    return bash_script;
}

pub fn generateZsh() []const u8 {
    return zsh_script;
}

pub fn generateFish() []const u8 {
    return fish_script;
}

const bash_script =
    \\#!/usr/bin/env bash
    \\# bash completion for fail2zig
    \\#
    \\# Install:
    \\#   fail2zig completions bash > /etc/bash_completion.d/fail2zig
    \\# or for current user:
    \\#   fail2zig completions bash > ~/.local/share/bash-completion/completions/fail2zig
    \\
    \\_fail2zig_client_completions() {
    \\    local cur prev words cword
    \\    _init_completion || return
    \\
    \\    local subcommands="status stats ban unban promote release lookup standing blocklist list jails reload version config history activity export firewall jail ignore repair-source support-bundle upgrade-check rule-test migrate completions help"
    \\    local global_flags="--socket --output --no-color --timeout --help --version"
    \\
    \\    # Flag-value completion for the previous word.
    \\    case "$prev" in
    \\        --output)
    \\            COMPREPLY=( $(compgen -W "table json plain" -- "$cur") )
    \\            return 0 ;;
    \\        --socket)
    \\            _filedir
    \\            return 0 ;;
    \\        --timeout)
    \\            COMPREPLY=( $(compgen -W "1000 3000 5000 10000 30000" -- "$cur") )
    \\            return 0 ;;
    \\        --jail)
    \\            COMPREPLY=( $(compgen -W "sshd nginx postfix dovecot" -- "$cur") )
    \\            return 0 ;;
    \\        --scope)
    \\            COMPREPLY=( $(compgen -W "host net" -- "$cur") )
    \\            return 0 ;;
    \\        --origin)
    \\            case " ${words[*]} " in
    \\                *" standing "*)
    \\                    COMPREPLY=( $(compgen -W "detection manual config import list" -- "$cur") ) ;;
    \\                *)
    \\                    COMPREPLY=( $(compgen -W "detection manual config" -- "$cur") ) ;;
    \\            esac
    \\            return 0 ;;
    \\        --out)
    \\            _filedir
    \\            return 0 ;;
    \\        --for|--duration|--since|--until|--address|--name)
    \\            return 0 ;;
    \\    esac
    \\
    \\    # Find the primary command (first non-flag after program name).
    \\    local cmd=""
    \\    local i=1
    \\    while [ $i -lt $cword ]; do
    \\        local w="${words[i]}"
    \\        case "$w" in
    \\            --socket|--output|--timeout)
    \\                i=$((i + 2)) ;;
    \\            -*)
    \\                i=$((i + 1)) ;;
    \\            *)
    \\                cmd="$w"
    \\                break ;;
    \\        esac
    \\    done
    \\
    \\    if [ -z "$cmd" ]; then
    \\        COMPREPLY=( $(compgen -W "$subcommands $global_flags" -- "$cur") )
    \\        return 0
    \\    fi
    \\
    \\    case "$cmd" in
    \\        status|stats|jails)
    \\            COMPREPLY=( $(compgen -W "--details $global_flags" -- "$cur") ) ;;
    \\        reload|version|config)
    \\            COMPREPLY=( $(compgen -W "$global_flags" -- "$cur") ) ;;
    \\        history)
    \\            COMPREPLY=( $(compgen -W "reset --address --jail --limit --cursor --details --all $global_flags" -- "$cur") ) ;;
    \\        activity)
    \\            COMPREPLY=( $(compgen -W "offenders candidates --limit --cursor $global_flags" -- "$cur") ) ;;
    \\        export)
    \\            COMPREPLY=( $(compgen -W "--out --since --until $global_flags" -- "$cur") ) ;;
    \\        firewall)
    \\            COMPREPLY=( $(compgen -W "show --limit --cursor --details withdraw $global_flags" -- "$cur") ) ;;
    \\        ban)
    \\            COMPREPLY=( $(compgen -W "--jail --duration --scope --force --permanent $global_flags" -- "$cur") ) ;;
    \\        unban)
    \\            COMPREPLY=( $(compgen -W "--jail --scope $global_flags" -- "$cur") ) ;;
    \\        promote)
    \\            COMPREPLY=( $(compgen -W "--force $global_flags" -- "$cur") ) ;;
    \\        release|lookup)
    \\            COMPREPLY=( $(compgen -W "$global_flags" -- "$cur") ) ;;
    \\        standing)
    \\            COMPREPLY=( $(compgen -W "--origin --limit --cursor $global_flags" -- "$cur") ) ;;
    \\        blocklist)
    \\            local action=""
    \\            local k=$((i + 1))
    \\            while [ $k -lt $cword ]; do
    \\                case "${words[k]}" in
    \\                    --socket|--output|--timeout|--name|--out)
    \\                        k=$((k + 2)) ;;
    \\                    -*)
    \\                        k=$((k + 1)) ;;
    \\                    *)
    \\                        action="${words[k]}"
    \\                        break ;;
    \\                esac
    \\            done
    \\            case "$action" in
    \\                load)
    \\                    if [[ "$cur" == -* ]]; then
    \\                        COMPREPLY=( $(compgen -W "--name --header --dry-run --force --allow-wide $global_flags" -- "$cur") )
    \\                    else
    \\                        _filedir
    \\                    fi ;;
    \\                export)
    \\                    COMPREPLY=( $(compgen -W "--out $global_flags" -- "$cur") ) ;;
    \\                remove|list)
    \\                    COMPREPLY=( $(compgen -W "$global_flags" -- "$cur") ) ;;
    \\                *)
    \\                    COMPREPLY=( $(compgen -W "load remove list export $global_flags" -- "$cur") ) ;;
    \\            esac ;;
    \\        jail)
    \\            COMPREPLY=( $(compgen -W "enable disable pause resume" -- "$cur") ) ;;
    \\        ignore)
    \\            local sub=""
    \\            local j=$((i + 1))
    \\            while [ $j -lt $cword ]; do
    \\                case "${words[j]}" in
    \\                    --socket|--output|--timeout|--jail)
    \\                        j=$((j + 2)) ;;
    \\                    -*)
    \\                        j=$((j + 1)) ;;
    \\                    *)
    \\                        sub="${words[j]}"
    \\                        break ;;
    \\                esac
    \\            done
    \\            case "$sub" in
    \\                add)
    \\                    COMPREPLY=( $(compgen -W "--jail --unban --for $global_flags" -- "$cur") ) ;;
    \\                remove|list)
    \\                    COMPREPLY=( $(compgen -W "--jail $global_flags" -- "$cur") ) ;;
    \\                *)
    \\                    COMPREPLY=( $(compgen -W "add remove list $global_flags" -- "$cur") ) ;;
    \\            esac ;;
    \\        list)
    \\            COMPREPLY=( $(compgen -W "--jail --origin --details --sort $global_flags" -- "$cur") ) ;;
    \\        migrate)
    \\            COMPREPLY=( $(compgen -W "inspect snapshot plan validate cutover status rollback --help" -- "$cur") ) ;;
    \\        rule-test)
    \\            COMPREPLY=( $(compgen -W "--file --record --journal --service --rule-file --config --jail --output --print-lines --help" -- "$cur") ) ;;
    \\        completions)
    \\            COMPREPLY=( $(compgen -W "bash zsh fish" -- "$cur") ) ;;
    \\        help)
    \\            COMPREPLY=( $(compgen -W "$subcommands" -- "$cur") ) ;;
    \\    esac
    \\}
    \\
    \\complete -F _fail2zig_client_completions fail2zig
    \\
;

const zsh_script =
    \\#compdef fail2zig
    \\# zsh completion for fail2zig
    \\#
    \\# Install:
    \\#   fail2zig completions zsh > /usr/share/zsh/site-functions/_fail2zig
    \\# or for current user, place in any directory in $fpath and reload:
    \\#   fail2zig completions zsh > ~/.zfunc/_fail2zig
    \\
    \\_fail2zig_client() {
    \\    local -a commands global_flags
    \\    commands=(
    \\        'status:Show daemon status'
    \\        'stats:Show retained enforcement statistics'
    \\        'ban:Ban an address or network for up to 7 days, or permanently'
    \\        'unban:End the active bans on an address and clear its strikes'
    \\        'promote:Make an active ban a standing (permanent) entry'
    \\        'release:End the standing entries that equal an address or network'
    \\        'lookup:Show where an address is banned, since when, why and until when'
    \\        'standing:Page the standing entries'
    \\        'blocklist:Load, remove, list and export block lists'
    \\        'list:List active bans'
    \\        'jails:List configured jails'
    \\        'reload:Apply supported changes live; restart-only settings require restart'
    \\        'version:Show client and daemon version'
    \\        'config:Show effective configuration'
    \\        'history:Page through ended bans (or: history reset)'
    \\        'activity:Bans placed per window, repeat offenders, promotion candidates'
    \\        'export:Write every ban record as JSON Lines'
    \\        'firewall:Inspect sampled fail2zig-owned kernel protection'
    \\        'jail:Enable, disable, pause or resume a jail'
    \\        'ignore:Manage per-jail exclusions (add, remove, list)'
    \\        'repair-source:Acknowledge a truncated or replaced file source (daemon stopped)'
    \\        'support-bundle:Write a redacted diagnostic bundle for a bug report'
    \\        'upgrade-check:Preview the upgrade of the configured state file'
    \\        'rule-test:Evaluate a log, one line or the journal against a rule (offline)'
    \\        'migrate:Inspect, plan and carry out a fail2ban migration (offline)'
    \\        'completions:Generate shell completion script'
    \\        'help:Show help for a command'
    \\    )
    \\
    \\    global_flags=(
    \\        '--socket[Unix socket path]:socket path:_files'
    \\        '--output[Output format]:format:(table json plain)'
    \\        '--no-color[Disable color output]'
    \\        '--timeout[Command timeout in ms]:timeout:(1000 3000 5000 10000 30000)'
    \\        '--help[Show help]'
    \\        '-h[Show help]'
    \\        '--version[Show version]'
    \\        '-V[Show version]'
    \\    )
    \\
    \\    _arguments -C \
    \\        $global_flags \
    \\        '1: :->command' \
    \\        '*:: :->args'
    \\
    \\    case $state in
    \\        command)
    \\            _describe -t commands 'fail2zig command' commands ;;
    \\        args)
    \\            case $words[1] in
    \\                ban)
    \\                    _arguments \
    \\                        '--jail[Target jail (required)]:jail name:' \
    \\                        '--duration[Ban length up to 7 days: seconds, or a duration such as 2m or 1h30m]:duration:' \
    \\                        '--scope[Scope: host, or net <cidr>]:scope:(host net)' \
    \\                        '--force[Ban even a loopback, host or SSH peer address]' \
    \\                        '--permanent[Place a standing entry that stays until released]' \
    \\                        $global_flags \
    \\                        '1:address or cidr:' ;;
    \\                promote)
    \\                    _arguments \
    \\                        '--force[Promote even a loopback, host or SSH peer address]' \
    \\                        $global_flags \
    \\                        '1:address or cidr:' ;;
    \\                release)
    \\                    _arguments $global_flags '1:address or cidr:' ;;
    \\                lookup)
    \\                    _arguments $global_flags '1:address:' ;;
    \\                standing)
    \\                    _arguments \
    \\                        '--origin[Show only entries of one origin]:origin:(detection manual config import list)' \
    \\                        '--limit[Rows per page (1..256)]:limit:' \
    \\                        '--cursor[Continue from next_cursor]:cursor:' \
    \\                        $global_flags ;;
    \\                blocklist)
    \\                    case $words[2] in
    \\                        load)
    \\                            _arguments \
    \\                                '--name[The list name]:list name:' \
    \\                                '--header[Skip line 1 of a file of lines]' \
    \\                                '--dry-run[Read the file and show the cost; load nothing]' \
    \\                                '--force[Load entries that cover a loopback, host or SSH peer address]' \
    \\                                '--allow-wide[Load entries wider than a list entry may be]' \
    \\                                $global_flags \
    \\                                '2:list file:_files' ;;
    \\                        remove)
    \\                            _arguments $global_flags '2:list name:' ;;
    \\                        export)
    \\                            _arguments \
    \\                                '--out[File to write, or - for standard output]:path:_files' \
    \\                                $global_flags \
    \\                                '2:list name:' ;;
    \\                        list)
    \\                            _arguments $global_flags ;;
    \\                        *)
    \\                            _arguments \
    \\                                '1:action:(load remove list export)' \
    \\                                $global_flags ;;
    \\                    esac ;;
    \\                unban)
    \\                    _arguments \
    \\                        '--jail[End only the bans of that jail]:jail name:' \
    \\                        '--scope[Scope: host, or net <cidr>]:scope:(host net)' \
    \\                        $global_flags \
    \\                        '1:address or cidr:' ;;
    \\                jail)
    \\                    _arguments \
    \\                        '1:action:(enable disable pause resume)' \
    \\                        '2:jail name:' ;;
    \\                ignore)
    \\                    case $words[2] in
    \\                        add)
    \\                            _arguments \
    \\                                '--jail[Target jail (required)]:jail name:' \
    \\                                '--unban[Also lift the jail bans inside the entry]' \
    \\                                '--for[Remove the entry after this duration, e.g. 2m or 1h30m]:duration:' \
    \\                                $global_flags \
    \\                                '2:address or cidr:' ;;
    \\                        remove)
    \\                            _arguments \
    \\                                '--jail[Target jail (required)]:jail name:' \
    \\                                $global_flags \
    \\                                '2:address or cidr:' ;;
    \\                        list)
    \\                            _arguments \
    \\                                '--jail[Show one jail]:jail name:' \
    \\                                $global_flags ;;
    \\                        *)
    \\                            _arguments \
    \\                                '1:action:(add remove list)' \
    \\                                $global_flags ;;
    \\                    esac ;;
    \\                list)
    \\                    _arguments \
    \\                        '--jail[Filter by jail]:jail name:' \
    \\                        '--origin[Show only bans of one origin]:origin:(detection manual config)' \
    \\                        '--details[Include ban counts in table output]' \
    \\                        '--sort[Sort by numeric IP address, then jail name]' \
    \\                        $global_flags ;;
    \\                status|stats|jails)
    \\                    _arguments '--details[Include table detail]' $global_flags ;;
    \\                history)
    \\                    _arguments \
    \\                        '--address[Only records of this address]:address:' \
    \\                        '--jail[Only records of this jail]:jail name:' \
    \\                        '--limit[Records per page (1..256)]:limit:' \
    \\                        '--cursor[Continue from next_cursor]:cursor:' \
    \\                        '--details[Include the matched log line]' \
    \\                        '--all[Accepted by history reset; strikes are per address]' \
    \\                        '1:subcommand:(reset)' \
    \\                        $global_flags ;;
    \\                activity)
    \\                    _arguments \
    \\                        '1:list:(offenders candidates)' \
    \\                        '--limit[Rows per page (1..256)]:limit:' \
    \\                        '--cursor[Continue from next_cursor]:cursor:' \
    \\                        $global_flags ;;
    \\                export)
    \\                    _arguments \
    \\                        '--out[File to write, or - for standard output]:path:_files' \
    \\                        '--since[Start: YYYY-MM-DD or YYYY-MM-DDTHH:MM:SSZ]:time:' \
    \\                        '--until[End: YYYY-MM-DD or YYYY-MM-DDTHH:MM:SSZ]:time:' \
    \\                        $global_flags ;;
    \\                firewall)
    \\                    _arguments \
    \\                        '1:action:(show withdraw)' \
    \\                        '--limit[Sample entries per page (1..256)]:limit:' \
    \\                        '--cursor[Continue the same retained observation]:cursor:' \
    \\                        '--details[Include verified owned structures, entry placement and identifiers]' \
    \\                        $global_flags ;;
    \\                migrate)
    \\                    _arguments '1:step:(inspect snapshot plan validate cutover status rollback)' ;;
    \\                rule-test)
    \\                    _arguments \
    \\                        '--file[Log file to evaluate]:path:_files' \
    \\                        '--record[One log line to evaluate]:line:' \
    \\                        '--journal[Read the journal]' \
    \\                        '--service[Compiled service rule]:service:' \
    \\                        '--rule-file[Native rule file]:path:_files' \
    \\                        '--config[Native configuration]:path:_files' \
    \\                        '--jail[Jail whose settings apply]:jail name:' \
    \\                        '--output[Output format]:format:(json table)' \
    \\                        '--print-lines[Include the raw lines]' ;;
    \\                completions)
    \\                    _arguments '1:shell:(bash zsh fish)' ;;
    \\                help)
    \\                    _describe -t commands 'subcommand' commands ;;
    \\                *)
    \\                    _arguments $global_flags ;;
    \\            esac ;;
    \\    esac
    \\}
    \\
    \\_fail2zig_client "$@"
    \\
;

const fish_script =
    \\# fish completion for fail2zig
    \\#
    \\# Install:
    \\#   fail2zig completions fish > ~/.config/fish/completions/fail2zig.fish
    \\
    \\# Helper: returns 0 if no primary command has been given yet.
    \\function __fail2zig_client_needs_command
    \\    set -l tokens (commandline -opc)
    \\    set -l skip_next 0
    \\    for i in (seq 2 (count $tokens))
    \\        set -l t $tokens[$i]
    \\        if test $skip_next -eq 1
    \\            set skip_next 0
    \\            continue
    \\        end
    \\        switch $t
    \\            case --socket --output --timeout
    \\                set skip_next 1
    \\            case '-*'
    \\                continue
    \\            case '*'
    \\                return 1
    \\        end
    \\    end
    \\    return 0
    \\end
    \\
    \\function __fail2zig_client_using_command
    \\    set -l cmd $argv[1]
    \\    set -l tokens (commandline -opc)
    \\    set -l skip_next 0
    \\    for i in (seq 2 (count $tokens))
    \\        set -l t $tokens[$i]
    \\        if test $skip_next -eq 1
    \\            set skip_next 0
    \\            continue
    \\        end
    \\        switch $t
    \\            case --socket --output --timeout
    \\                set skip_next 1
    \\            case '-*'
    \\                continue
    \\            case $cmd
    \\                return 0
    \\        end
    \\    end
    \\    return 1
    \\end
    \\
    \\# Primary subcommands
    \\complete -c fail2zig -f -n '__fail2zig_client_needs_command' -a 'status'       -d 'Show daemon status'
    \\complete -c fail2zig -f -n '__fail2zig_client_needs_command' -a 'stats'        -d 'Show retained enforcement statistics'
    \\complete -c fail2zig -f -n '__fail2zig_client_needs_command' -a 'ban'          -d 'Ban an address or network for up to 7 days, or permanently'
    \\complete -c fail2zig -f -n '__fail2zig_client_needs_command' -a 'unban'        -d 'End the active bans on an address and clear its strikes'
    \\complete -c fail2zig -f -n '__fail2zig_client_needs_command' -a 'promote'      -d 'Make an active ban a standing (permanent) entry'
    \\complete -c fail2zig -f -n '__fail2zig_client_needs_command' -a 'release'      -d 'End the standing entries that equal an address or network'
    \\complete -c fail2zig -f -n '__fail2zig_client_needs_command' -a 'lookup'       -d 'Show where an address is banned, since when, why and until when'
    \\complete -c fail2zig -f -n '__fail2zig_client_needs_command' -a 'standing'     -d 'Page the standing entries'
    \\complete -c fail2zig -f -n '__fail2zig_client_needs_command' -a 'blocklist'    -d 'Load, remove, list and export block lists'
    \\complete -c fail2zig -f -n '__fail2zig_client_needs_command' -a 'list'         -d 'List active bans'
    \\complete -c fail2zig -f -n '__fail2zig_client_needs_command' -a 'jails'        -d 'List configured jails'
    \\complete -c fail2zig -f -n '__fail2zig_client_needs_command' -a 'reload'       -d 'Apply supported changes live; restart-only settings require restart'
    \\complete -c fail2zig -f -n '__fail2zig_client_needs_command' -a 'version'      -d 'Show version'
    \\complete -c fail2zig -f -n '__fail2zig_client_needs_command' -a 'config'       -d 'Show effective configuration'
    \\complete -c fail2zig -f -n '__fail2zig_client_needs_command' -a 'history'      -d 'Page through ended bans'
    \\complete -c fail2zig -f -n '__fail2zig_client_needs_command' -a 'activity'     -d 'Bans placed per window, repeat offenders, promotion candidates'
    \\complete -c fail2zig -f -n '__fail2zig_client_needs_command' -a 'export'       -d 'Write every ban record as JSON Lines'
    \\complete -c fail2zig -f -n '__fail2zig_client_needs_command' -a 'firewall'     -d 'Inspect sampled fail2zig-owned kernel protection'
    \\complete -c fail2zig -f -n '__fail2zig_client_needs_command' -a 'jail'         -d 'Enable, disable, pause or resume a jail'
    \\complete -c fail2zig -f -n '__fail2zig_client_needs_command' -a 'ignore'       -d 'Manage per-jail exclusions (add, remove, list)'
    \\complete -c fail2zig -f -n '__fail2zig_client_needs_command' -a 'repair-source' -d 'Acknowledge a truncated or replaced file source (daemon stopped)'
    \\complete -c fail2zig -f -n '__fail2zig_client_needs_command' -a 'support-bundle' -d 'Write a redacted diagnostic bundle for a bug report'
    \\complete -c fail2zig -f -n '__fail2zig_client_needs_command' -a 'upgrade-check' -d 'Preview the upgrade of the configured state file'
    \\complete -c fail2zig -f -n '__fail2zig_client_needs_command' -a 'rule-test'    -d 'Evaluate a log, one line or the journal against a rule (offline)'
    \\complete -c fail2zig -f -n '__fail2zig_client_needs_command' -a 'migrate'      -d 'Inspect, plan and carry out a fail2ban migration (offline)'
    \\complete -c fail2zig -f -n '__fail2zig_client_needs_command' -a 'completions'  -d 'Generate completion script'
    \\complete -c fail2zig -f -n '__fail2zig_client_needs_command' -a 'help'         -d 'Show help'
    \\
    \\# Global flags
    \\complete -c fail2zig -l socket   -r -d 'Unix socket path'
    \\complete -c fail2zig -l output   -x -a 'table json plain' -d 'Output format'
    \\complete -c fail2zig -l no-color     -d 'Disable color output'
    \\complete -c fail2zig -l timeout  -x -a '1000 3000 5000 10000 30000' -d 'Command timeout (ms)'
    \\complete -c fail2zig -s h -l help    -d 'Show help'
    \\complete -c fail2zig -s V -l version -d 'Show version'
    \\
    \\# Subcommand-specific flags
    \\complete -c fail2zig -n '__fail2zig_client_using_command ban'   -l jail     -x -d 'Target jail'
    \\complete -c fail2zig -n '__fail2zig_client_using_command ban'   -l duration -x -d 'Ban length: seconds, or a duration such as 2m or 1h30m'
    \\complete -c fail2zig -n '__fail2zig_client_using_command ban'   -l scope    -x -a 'host net' -d 'Scope: host, or net <cidr>'
    \\complete -c fail2zig -n '__fail2zig_client_using_command ban'   -l force    -d 'Ban even a loopback, host or SSH peer address'
    \\complete -c fail2zig -n '__fail2zig_client_using_command ban'   -l permanent -d 'Place a standing entry that stays until released'
    \\complete -c fail2zig -n '__fail2zig_client_using_command promote' -l force -d 'Promote even a loopback, host or SSH peer address'
    \\complete -c fail2zig -n '__fail2zig_client_using_command standing' -l origin -x -a 'detection manual config import list' -d 'Show only entries of one origin'
    \\complete -c fail2zig -n '__fail2zig_client_using_command standing' -l limit  -x -d 'Rows per page (1..256)'
    \\complete -c fail2zig -n '__fail2zig_client_using_command standing' -l cursor -x -d 'Continue from next_cursor'
    \\complete -c fail2zig -n '__fail2zig_client_using_command unban' -l jail     -x -d 'End only the bans of that jail'
    \\complete -c fail2zig -n '__fail2zig_client_using_command unban' -l scope    -x -a 'host net' -d 'Scope: host, or net <cidr>'
    \\complete -c fail2zig -f -n '__fail2zig_client_using_command jail' -a 'enable disable pause resume'
    \\complete -c fail2zig -f -n '__fail2zig_client_using_command history' -a 'reset' -d 'Clear the strikes of an address; its records are kept'
    \\complete -c fail2zig -n '__fail2zig_client_using_command history' -l all -d 'Accepted by history reset; strikes are per address'
    \\complete -c fail2zig -n '__fail2zig_client_using_command list; and not __fail2zig_client_using_command blocklist'  -l jail     -x -d 'Filter by jail'
    \\complete -c fail2zig -n '__fail2zig_client_using_command list; and not __fail2zig_client_using_command ignore; and not __fail2zig_client_using_command blocklist'  -l origin -x -a 'detection manual config' -d 'Show only bans of one origin'
    \\complete -c fail2zig -n '__fail2zig_client_using_command list; and not __fail2zig_client_using_command ignore; and not __fail2zig_client_using_command blocklist'  -l details -d 'Include ban counts in table output'
    \\complete -c fail2zig -n '__fail2zig_client_using_command list; and not __fail2zig_client_using_command ignore; and not __fail2zig_client_using_command blocklist'  -l sort -d 'Sort by numeric IP address, then jail name'
    \\complete -c fail2zig -f -n '__fail2zig_client_using_command ignore'
    \\complete -c fail2zig -f -n '__fail2zig_client_using_command ignore; and not __fish_seen_subcommand_from add remove list' -a 'add remove list' -d 'Ignore subcommand'
    \\complete -c fail2zig -n '__fail2zig_client_using_command ignore; and __fish_seen_subcommand_from add remove list' -l jail -x -d 'Target jail'
    \\complete -c fail2zig -n '__fail2zig_client_using_command ignore; and __fish_seen_subcommand_from add' -l unban -d 'Also lift the jail bans inside the entry'
    \\complete -c fail2zig -n '__fail2zig_client_using_command ignore; and __fish_seen_subcommand_from add' -l for -x -d 'Remove the entry after this duration (e.g. 2m, 1h30m)'
    \\complete -c fail2zig -n '__fail2zig_client_using_command status' -l details -d 'Include table detail'
    \\complete -c fail2zig -n '__fail2zig_client_using_command stats' -l details -d 'Include additional counters'
    \\complete -c fail2zig -n '__fail2zig_client_using_command jails'  -l details -d 'Include table detail'
    \\complete -c fail2zig -n '__fail2zig_client_using_command history' -l address -x -d 'Only records of this address'
    \\complete -c fail2zig -n '__fail2zig_client_using_command history' -l jail   -x -d 'Only records of this jail'
    \\complete -c fail2zig -n '__fail2zig_client_using_command history' -l limit  -x -d 'Records per page (1..256)'
    \\complete -c fail2zig -n '__fail2zig_client_using_command history' -l cursor -x -d 'Continue from next_cursor'
    \\complete -c fail2zig -n '__fail2zig_client_using_command history' -l details -d 'Include the matched log line'
    \\complete -c fail2zig -f -n '__fail2zig_client_using_command activity; and not __fish_seen_subcommand_from offenders candidates' -a 'offenders candidates' -d 'Activity list'
    \\complete -c fail2zig -n '__fail2zig_client_using_command activity' -l limit  -x -d 'Rows per page (1..256)'
    \\complete -c fail2zig -n '__fail2zig_client_using_command activity' -l cursor -x -d 'Continue from next_cursor'
    \\complete -c fail2zig -n '__fail2zig_client_using_command export' -l out   -r -d 'File to write, or - for standard output'
    \\complete -c fail2zig -n '__fail2zig_client_using_command export; and not __fail2zig_client_using_command blocklist' -l since -x -d 'Start: YYYY-MM-DD or YYYY-MM-DDTHH:MM:SSZ'
    \\complete -c fail2zig -n '__fail2zig_client_using_command export; and not __fail2zig_client_using_command blocklist' -l until -x -d 'End: YYYY-MM-DD or YYYY-MM-DDTHH:MM:SSZ'
    \\complete -c fail2zig -f -n '__fail2zig_client_using_command blocklist; and not __fish_seen_subcommand_from load remove list export' -a 'load remove list export' -d 'Block list action'
    \\complete -c fail2zig -n '__fail2zig_client_using_command blocklist; and __fish_seen_subcommand_from load' -l name -x -d 'The list name'
    \\complete -c fail2zig -n '__fail2zig_client_using_command blocklist; and __fish_seen_subcommand_from load' -l header -d 'Skip line 1 of a file of lines'
    \\complete -c fail2zig -n '__fail2zig_client_using_command blocklist; and __fish_seen_subcommand_from load' -l dry-run -d 'Read the file and show the cost; load nothing'
    \\complete -c fail2zig -n '__fail2zig_client_using_command blocklist; and __fish_seen_subcommand_from load' -l force -d 'Load entries that cover a loopback, host or SSH peer address'
    \\complete -c fail2zig -n '__fail2zig_client_using_command blocklist; and __fish_seen_subcommand_from load' -l allow-wide -d 'Load entries wider than a list entry may be'
    \\complete -c fail2zig -f -n '__fail2zig_client_using_command firewall' -a 'show' -d 'Show retained firewall observation'
    \\complete -c fail2zig -f -n '__fail2zig_client_using_command firewall' -a 'withdraw' -d 'Remove kernel rules and hold enforcement off until restart'
    \\complete -c fail2zig -n '__fail2zig_client_using_command firewall' -l limit  -x -d 'Sample entries per page (1..256)'
    \\complete -c fail2zig -n '__fail2zig_client_using_command firewall' -l cursor -x -d 'Continue the same retained observation'
    \\complete -c fail2zig -n '__fail2zig_client_using_command firewall' -l details -d 'Include verified owned structures, entry placement and identifiers'
    \\
    \\complete -c fail2zig -f -n '__fail2zig_client_using_command migrate; and not __fish_seen_subcommand_from inspect snapshot plan validate cutover status rollback' -a 'inspect snapshot plan validate cutover status rollback' -d 'Migration step'
    \\complete -c fail2zig -n '__fail2zig_client_using_command rule-test' -l file -r -d 'Log file to evaluate'
    \\complete -c fail2zig -n '__fail2zig_client_using_command rule-test' -l record -x -d 'One log line to evaluate'
    \\complete -c fail2zig -n '__fail2zig_client_using_command rule-test' -l journal -d 'Read the journal'
    \\complete -c fail2zig -n '__fail2zig_client_using_command rule-test' -l service -x -d 'Compiled service rule'
    \\complete -c fail2zig -n '__fail2zig_client_using_command rule-test' -l rule-file -r -d 'Native rule file'
    \\complete -c fail2zig -n '__fail2zig_client_using_command rule-test' -l output -x -a 'json table' -d 'Output format'
    \\complete -c fail2zig -n '__fail2zig_client_using_command rule-test' -l print-lines -d 'Include the raw lines'
    \\
    \\# `completions` subcommand: shell argument
    \\complete -c fail2zig -f -n '__fail2zig_client_using_command completions' -a 'bash zsh fish'
    \\
;
