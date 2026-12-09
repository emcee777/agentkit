//! `agentkit completions` — Zero-dependency idiomatic shell completion scripts
//! for Bash (3.2+ compatible), Zsh, and Fish covering `agentkit` and `agentshield`.

/// Supported target shells for completion generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShellKind {
    Bash,
    Zsh,
    Fish,
}

impl ShellKind {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "bash" => Ok(Self::Bash),
            "zsh" => Ok(Self::Zsh),
            "fish" => Ok(Self::Fish),
            other => Err(format!(
                "unsupported shell '{other}'; expected one of: bash, zsh, fish"
            )),
        }
    }
}

/// Generate a complete, zero-dependency shell completion script for `agentkit` and `agentshield`.
#[must_use]
pub fn generate_completions(shell: ShellKind) -> &'static str {
    match shell {
        ShellKind::Bash => BASH_COMPLETIONS,
        ShellKind::Zsh => ZSH_COMPLETIONS,
        ShellKind::Fish => FISH_COMPLETIONS,
    }
}

const BASH_COMPLETIONS: &str = r#"# AgentKit & AgentShield bash completions (Bash 3.2+ compatible)
# Install: eval "$(agentkit completions bash)"

_agentkit_completions() {
    local cur prev cmd
    COMPREPLY=()
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev=""
    if [ "$COMP_CWORD" -gt 0 ]; then
        prev="${COMP_WORDS[COMP_CWORD-1]}"
    fi
    cmd=""
    if [ "$COMP_CWORD" -gt 1 ]; then
        cmd="${COMP_WORDS[1]}"
    fi

    if [ "$COMP_CWORD" -eq 1 ]; then
        COMPREPLY=( $(compgen -W "doctor demo status install uninstall mcp-config completions --help --version" -- "$cur") )
        return 0
    fi

    case "$cmd" in
        doctor)
            COMPREPLY=( $(compgen -W "--json --help" -- "$cur") )
            ;;
        demo)
            COMPREPLY=( $(compgen -W "--no-color --help" -- "$cur") )
            ;;
        status)
            if [ "$prev" = "--dir" ]; then
                COMPREPLY=( $(compgen -d -- "$cur") )
            else
                COMPREPLY=( $(compgen -W "--dir --json --help" -- "$cur") )
            fi
            ;;
        install)
            if [ "$prev" = "--agent" ]; then
                COMPREPLY=( $(compgen -W "claude codex antigravity gemini cursor all" -- "$cur") )
            elif [ "$prev" = "--binary" ]; then
                COMPREPLY=( $(compgen -f -- "$cur") )
            else
                COMPREPLY=( $(compgen -W "--agent --dry-run --binary --help" -- "$cur") )
            fi
            ;;
        uninstall)
            if [ "$prev" = "--agent" ]; then
                COMPREPLY=( $(compgen -W "claude codex antigravity gemini cursor all" -- "$cur") )
            else
                COMPREPLY=( $(compgen -W "--agent --dry-run --help" -- "$cur") )
            fi
            ;;
        mcp-config)
            if [ "$prev" = "--agent" ]; then
                COMPREPLY=( $(compgen -W "claude codex antigravity gemini cursor" -- "$cur") )
            elif [ "$prev" = "--tools" ]; then
                COMPREPLY=( $(compgen -W "post mem mux post,mem,mux post,mem" -- "$cur") )
            else
                COMPREPLY=( $(compgen -W "--agent --tools --help" -- "$cur") )
            fi
            ;;
        completions)
            COMPREPLY=( $(compgen -W "bash zsh fish --help" -- "$cur") )
            ;;
    esac
}

_agentshield_completions() {
    local cur prev cmd
    COMPREPLY=()
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev=""
    if [ "$COMP_CWORD" -gt 0 ]; then
        prev="${COMP_WORDS[COMP_CWORD-1]}"
    fi
    cmd=""
    if [ "$COMP_CWORD" -gt 1 ]; then
        cmd="${COMP_WORDS[1]}"
    fi

    if [ "$COMP_CWORD" -eq 1 ]; then
        COMPREPLY=( $(compgen -W "hook check explain approve install uninstall init doctor scan audit packs bench --help --version" -- "$cur") )
        return 0
    fi

    case "$cmd" in
        check|explain)
            if [ "$prev" = "--cwd" ]; then
                COMPREPLY=( $(compgen -d -- "$cur") )
            else
                COMPREPLY=( $(compgen -W "--cwd --json --help" -- "$cur") )
            fi
            ;;
        approve)
            COMPREPLY=( $(compgen -W "--list --ttl --peer --help" -- "$cur") )
            ;;
        install)
            if [ "$prev" = "--agent" ]; then
                COMPREPLY=( $(compgen -W "claude codex antigravity gemini cursor all" -- "$cur") )
            elif [ "$prev" = "--binary" ]; then
                COMPREPLY=( $(compgen -f -- "$cur") )
            else
                COMPREPLY=( $(compgen -W "--agent --dry-run --binary --help" -- "$cur") )
            fi
            ;;
        uninstall)
            if [ "$prev" = "--agent" ]; then
                COMPREPLY=( $(compgen -W "claude codex antigravity gemini cursor all" -- "$cur") )
            else
                COMPREPLY=( $(compgen -W "--agent --dry-run --help" -- "$cur") )
            fi
            ;;
        init)
            if [ "$prev" = "--preset" ]; then
                COMPREPLY=( $(compgen -W "balanced strict ci paranoid" -- "$cur") )
            else
                COMPREPLY=( $(compgen -W "--project --force --preset --help" -- "$cur") )
            fi
            ;;
        scan)
            if [ "$prev" = "--format" ]; then
                COMPREPLY=( $(compgen -W "text json sarif" -- "$cur") )
            else
                COMPREPLY=( $(compgen -W "--format --help" -- "$cur") )
            fi
            ;;
        audit)
            if [ "$prev" = "--since" ]; then
                COMPREPLY=( $(compgen -W "24h 7d 30d" -- "$cur") )
            elif [ "$prev" = "--format" ]; then
                COMPREPLY=( $(compgen -W "table json" -- "$cur") )
            else
                COMPREPLY=( $(compgen -W "--limit --json --stats --since --format --help" -- "$cur") )
            fi
            ;;
        bench)
            COMPREPLY=( $(compgen -W "--iterations --corpus --help" -- "$cur") )
            ;;
        hook|doctor|packs)
            COMPREPLY=( $(compgen -W "--help" -- "$cur") )
            ;;
    esac
}

complete -F _agentkit_completions agentkit
complete -F _agentshield_completions agentshield
"#;

const ZSH_COMPLETIONS: &str = r#"#compdef agentkit agentshield
# AgentKit & AgentShield zsh completions
# Install: eval "$(agentkit completions zsh)"

_agentkit() {
    local -a commands
    commands=(
        'doctor:Check binaries, agent hooks, and live AgentShield probes'
        'demo:Run zero-side-effect interactive showcase'
        'status:Display project Control Room summary dashboard'
        'install:Wire AgentShield PreToolUse hooks into coding agents'
        'uninstall:Remove AgentShield hooks from coding agents'
        'mcp-config:Generate copy-paste-ready MCP server configuration'
        'completions:Generate shell completion scripts (bash, zsh, fish)'
    )

    _arguments -C \
        '(-h --help)'{-h,--help}'[Show help]' \
        '(-V --version)'{-V,--version}'[Show version]' \
        '1:command:->cmd' \
        '*::arg:->args'

    case "$state" in
        cmd)
            _describe -t commands 'agentkit command' commands
            ;;
        args)
            case "${words[1]}" in
                doctor)
                    _arguments '--json[Output JSON report]' '(-h --help)'{-h,--help}'[Show help]'
                    ;;
                demo)
                    _arguments '--no-color[Disable ANSI colors]' '(-h --help)'{-h,--help}'[Show help]'
                    ;;
                status)
                    _arguments \
                        '--dir[Project directory]:directory:_files -/' \
                        '--json[Output JSON report]' \
                        '(-h --help)'{-h,--help}'[Show help]'
                    ;;
                install)
                    _arguments \
                        '--agent[Target coding agent]:agent:(claude codex antigravity gemini cursor all)' \
                        '--dry-run[Preview changes without writing files]' \
                        '--binary[Custom agentshield binary path]:binary:_files' \
                        '(-h --help)'{-h,--help}'[Show help]'
                    ;;
                uninstall)
                    _arguments \
                        '--agent[Target coding agent]:agent:(claude codex antigravity gemini cursor all)' \
                        '--dry-run[Preview removal without writing files]' \
                        '(-h --help)'{-h,--help}'[Show help]'
                    ;;
                mcp-config)
                    _arguments \
                        '--agent[Target coding agent]:agent:(claude codex antigravity gemini cursor)' \
                        '--tools[Comma-separated MCP tools]:tools:(post,mem,mux post,mem post mem mux)' \
                        '(-h --help)'{-h,--help}'[Show help]'
                    ;;
                completions)
                    _arguments '1:shell:(bash zsh fish)' '(-h --help)'{-h,--help}'[Show help]'
                    ;;
            esac
            ;;
    esac
}

_agentshield() {
    local -a commands
    commands=(
        'hook:Run as agent PreToolUse/BeforeTool hook'
        'check:Evaluate a shell command string'
        'explain:Explain AST trace and rule evaluation'
        'approve:Grant single-use human approval for a blocked command'
        'install:Install AgentShield hook into coding agent configs'
        'uninstall:Remove AgentShield hooks from coding agent configs'
        'init:Initialize policy.toml or monotonic .agentshield.toml'
        'doctor:Diagnose installation, policy validity, and self-tests'
        'scan:Scan scripts, Dockerfiles, Makefiles, and workflows'
        'audit:Inspect audit log entries or forensic statistics'
        'packs:List built-in safety packs'
        'bench:Benchmark evaluation latency and security corpus'
    )

    _arguments -C \
        '(-h --help)'{-h,--help}'[Show help]' \
        '(-V --version)'{-V,--version}'[Show version]' \
        '1:command:->cmd' \
        '*::arg:->args'

    case "$state" in
        cmd)
            _describe -t commands 'agentshield command' commands
            ;;
        args)
            case "${words[1]}" in
                check|explain)
                    _arguments \
                        '--cwd[Working directory override]:directory:_files -/' \
                        '--json[Output JSON]' \
                        '1:command:'
                    ;;
                approve)
                    _arguments \
                        '--list[List pending denials]' \
                        '--ttl[Approval TTL in seconds]:seconds:' \
                        '--peer[Dual-custody peer identity]:reviewer:' \
                        '1:code:'
                    ;;
                install)
                    _arguments \
                        '--agent[Target coding agent]:agent:(claude codex antigravity gemini cursor all)' \
                        '--dry-run[Preview without writing]' \
                        '--binary[Custom agentshield binary path]:binary:_files'
                    ;;
                uninstall)
                    _arguments \
                        '--agent[Target coding agent]:agent:(claude codex antigravity gemini cursor all)' \
                        '--dry-run[Preview removal]'
                    ;;
                init)
                    _arguments \
                        '--project[Create monotonic .agentshield.toml]' \
                        '--force[Overwrite existing file]' \
                        '--preset[Policy preset]:preset:(balanced strict ci paranoid)'
                    ;;
                scan)
                    _arguments \
                        '--format[Output format]:format:(text json sarif)' \
                        '*:path:_files'
                    ;;
                audit)
                    _arguments \
                        '--limit[Maximum entries]:count:' \
                        '--json[Output JSON]' \
                        '--stats[Show forensic statistics]' \
                        '--since[Time window]:window:(24h 7d 30d)' \
                        '--format[Output format]:format:(table json)'
                    ;;
                bench)
                    _arguments \
                        '--iterations[Iterations per command]:count:' \
                        '--corpus[Run full security benchmark corpus]'
                    ;;
            esac
            ;;
    esac
}

if (( $+functions[compdef] )); then
    compdef _agentkit agentkit
    compdef _agentshield agentshield
fi
"#;

const FISH_COMPLETIONS: &str = r#"# AgentKit & AgentShield fish completions
# Install: agentkit completions fish > ~/.config/fish/completions/agentkit.fish

# agentkit subcommands
complete -c agentkit -f
complete -c agentkit -n '__fish_use_subcommand' -a 'doctor' -d 'Check binaries, agent hooks, and live AgentShield probes'
complete -c agentkit -n '__fish_use_subcommand' -a 'demo' -d 'Run zero-side-effect interactive showcase'
complete -c agentkit -n '__fish_use_subcommand' -a 'status' -d 'Display project Control Room summary dashboard'
complete -c agentkit -n '__fish_use_subcommand' -a 'install' -d 'Wire AgentShield PreToolUse hooks into coding agents'
complete -c agentkit -n '__fish_use_subcommand' -a 'uninstall' -d 'Remove AgentShield hooks from coding agents'
complete -c agentkit -n '__fish_use_subcommand' -a 'mcp-config' -d 'Generate copy-paste-ready MCP server configuration'
complete -c agentkit -n '__fish_use_subcommand' -a 'completions' -d 'Generate shell completion scripts'

# agentkit flags
complete -c agentkit -n '__fish_seen_subcommand_from doctor' -l json -d 'Output JSON report'
complete -c agentkit -n '__fish_seen_subcommand_from demo' -l no-color -d 'Disable ANSI colors'
complete -c agentkit -n '__fish_seen_subcommand_from status' -l dir -r -F -d 'Project directory'
complete -c agentkit -n '__fish_seen_subcommand_from status' -l json -d 'Output JSON report'
complete -c agentkit -n '__fish_seen_subcommand_from install' -l agent -r -a 'claude codex antigravity gemini cursor all' -d 'Target coding agent'
complete -c agentkit -n '__fish_seen_subcommand_from install' -l dry-run -d 'Preview changes without writing'
complete -c agentkit -n '__fish_seen_subcommand_from install' -l binary -r -F -d 'Custom agentshield binary path'
complete -c agentkit -n '__fish_seen_subcommand_from uninstall' -l agent -r -a 'claude codex antigravity gemini cursor all' -d 'Target coding agent'
complete -c agentkit -n '__fish_seen_subcommand_from uninstall' -l dry-run -d 'Preview removal without writing'
complete -c agentkit -n '__fish_seen_subcommand_from mcp-config' -l agent -r -a 'claude codex antigravity gemini cursor' -d 'Target coding agent'
complete -c agentkit -n '__fish_seen_subcommand_from mcp-config' -l tools -r -a 'post,mem,mux post,mem post mem mux' -d 'Comma-separated MCP tools'
complete -c agentkit -n '__fish_seen_subcommand_from completions' -a 'bash zsh fish' -d 'Target shell'

# agentshield subcommands
complete -c agentshield -f
complete -c agentshield -n '__fish_use_subcommand' -a 'hook' -d 'Run as agent PreToolUse/BeforeTool hook'
complete -c agentshield -n '__fish_use_subcommand' -a 'check' -d 'Evaluate a shell command string'
complete -c agentshield -n '__fish_use_subcommand' -a 'explain' -d 'Explain AST trace and rule evaluation'
complete -c agentshield -n '__fish_use_subcommand' -a 'approve' -d 'Grant single-use human approval'
complete -c agentshield -n '__fish_use_subcommand' -a 'install' -d 'Install AgentShield hook into coding agents'
complete -c agentshield -n '__fish_use_subcommand' -a 'uninstall' -d 'Remove AgentShield hook from coding agents'
complete -c agentshield -n '__fish_use_subcommand' -a 'init' -d 'Initialize policy.toml or .agentshield.toml'
complete -c agentshield -n '__fish_use_subcommand' -a 'doctor' -d 'Diagnose installation and self-tests'
complete -c agentshield -n '__fish_use_subcommand' -a 'scan' -d 'Scan scripts, Dockerfiles, Makefiles, and workflows'
complete -c agentshield -n '__fish_use_subcommand' -a 'audit' -d 'View recent audit entries or forensic stats'
complete -c agentshield -n '__fish_use_subcommand' -a 'packs' -d 'List built-in safety packs'
complete -c agentshield -n '__fish_use_subcommand' -a 'bench' -d 'Benchmark evaluation latency and corpus'

# agentshield flags
complete -c agentshield -n '__fish_seen_subcommand_from check explain' -l cwd -r -F -d 'Working directory override'
complete -c agentshield -n '__fish_seen_subcommand_from check explain' -l json -d 'Output JSON report'
complete -c agentshield -n '__fish_seen_subcommand_from approve' -l list -d 'List pending denials'
complete -c agentshield -n '__fish_seen_subcommand_from approve' -l ttl -r -d 'Approval TTL in seconds'
complete -c agentshield -n '__fish_seen_subcommand_from approve' -l peer -r -d 'Dual-custody peer identity'
complete -c agentshield -n '__fish_seen_subcommand_from install' -l agent -r -a 'claude codex antigravity gemini cursor all' -d 'Target coding agent'
complete -c agentshield -n '__fish_seen_subcommand_from install' -l dry-run -d 'Preview changes'
complete -c agentshield -n '__fish_seen_subcommand_from install' -l binary -r -F -d 'Custom agentshield binary path'
complete -c agentshield -n '__fish_seen_subcommand_from uninstall' -l agent -r -a 'claude codex antigravity gemini cursor all' -d 'Target coding agent'
complete -c agentshield -n '__fish_seen_subcommand_from uninstall' -l dry-run -d 'Preview removal'
complete -c agentshield -n '__fish_seen_subcommand_from init' -l project -d 'Create monotonic .agentshield.toml'
complete -c agentshield -n '__fish_seen_subcommand_from init' -l force -d 'Overwrite existing file'
complete -c agentshield -n '__fish_seen_subcommand_from init' -l preset -r -a 'balanced strict ci paranoid' -d 'Policy preset'
complete -c agentshield -n '__fish_seen_subcommand_from scan' -l format -r -a 'text json sarif' -d 'Output format'
complete -c agentshield -n '__fish_seen_subcommand_from audit' -l limit -r -d 'Maximum entries to show'
complete -c agentshield -n '__fish_seen_subcommand_from audit' -l json -d 'Output JSON'
complete -c agentshield -n '__fish_seen_subcommand_from audit' -l stats -d 'Show forensic audit statistics'
complete -c agentshield -n '__fish_seen_subcommand_from audit' -l since -r -a '24h 7d 30d' -d 'Stats lookback window'
complete -c agentshield -n '__fish_seen_subcommand_from audit' -l format -r -a 'table json' -d 'Stats output format'
complete -c agentshield -n '__fish_seen_subcommand_from bench' -l iterations -r -d 'Iterations per command'
complete -c agentshield -n '__fish_seen_subcommand_from bench' -l corpus -d 'Run full security benchmark corpus'
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn completions_cover_agentkit_and_agentshield_for_all_three_shells() {
        let bash = generate_completions(ShellKind::Bash);
        assert!(bash.contains("complete -F _agentkit_completions agentkit"));
        assert!(bash.contains("complete -F _agentshield_completions agentshield"));
        assert!(bash.contains("mcp-config"));
        assert!(bash.contains("completions"));
        assert!(bash.contains("--preset"));

        let zsh = generate_completions(ShellKind::Zsh);
        assert!(zsh.starts_with("#compdef agentkit agentshield"));
        assert!(zsh.contains("_agentkit()"));
        assert!(zsh.contains("_agentshield()"));
        assert!(zsh.contains("compdef _agentkit agentkit"));

        let fish = generate_completions(ShellKind::Fish);
        assert!(fish.contains("complete -c agentkit"));
        assert!(fish.contains("complete -c agentshield"));
        assert!(fish.contains("__fish_use_subcommand"));
        assert!(fish.contains("mcp-config"));
    }

    #[test]
    fn shell_kind_rejects_unknown_shell() {
        assert_eq!(ShellKind::parse("bash"), Ok(ShellKind::Bash));
        assert_eq!(ShellKind::parse("ZSH"), Ok(ShellKind::Zsh));
        assert_eq!(ShellKind::parse("fish"), Ok(ShellKind::Fish));
        assert!(ShellKind::parse("powershell").is_err());
    }
}
