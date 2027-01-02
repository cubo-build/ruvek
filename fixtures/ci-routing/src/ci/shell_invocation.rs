use crate::shell_words::invocation;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ShellInvocation<'a> {
    Inline(&'a str),
    ScriptFile(&'a str),
    Unknown,
}

pub(super) fn shell_invocation(words: &[String]) -> Option<ShellInvocation<'_>> {
    let (shell, args) = invocation(words).split_first()?;
    matches!(shell.as_str(), "bash" | "sh").then(|| parse(args.iter().map(String::as_str)))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Operand {
    ScriptFile,
    Command,
    Stdin,
}

impl Operand {
    fn after(self, options: &str) -> Self {
        if options.contains('c') {
            Self::Command
        } else if options.contains('s') && self != Self::Command {
            Self::Stdin
        } else {
            self
        }
    }

    fn resolve(self, operand: Option<&str>) -> ShellInvocation<'_> {
        match (self, operand) {
            (Self::Command, Some(command)) => ShellInvocation::Inline(command),
            (Self::ScriptFile, Some(path)) if plain_path(path) => ShellInvocation::ScriptFile(path),
            _ => ShellInvocation::Unknown,
        }
    }
}

pub(super) fn enables_noexec(words: &[String]) -> bool {
    let Some((command, args)) = invocation(words).split_first() else {
        return false;
    };
    let mut args = args.iter().map(String::as_str);
    let mut noexec = false;
    while command == "set"
        && let Some(options) = args.next().and_then(short_options)
    {
        let Some(names) = option_names(options, &mut args) else {
            return noexec;
        };
        noexec |= sets_noexec(options, &names);
    }
    noexec
}

fn parse<'a>(mut args: impl Iterator<Item = &'a str>) -> ShellInvocation<'a> {
    let mut operand = Operand::ScriptFile;
    let mut noexec = false;
    while let Some(arg) = args.next() {
        let resolved = match arg {
            "--" => operand.resolve(args.next()),
            "--init-file" | "--rcfile" => match args.next() {
                Some(file) if !file.starts_with('-') => continue,
                _ => ShellInvocation::Unknown,
            },
            long if long.starts_with("--") => continue,
            _ => match short_options(arg) {
                Some(options) => {
                    let Some(names) = option_names(options, &mut args) else {
                        return ShellInvocation::Unknown;
                    };
                    noexec |= sets_noexec(options, &names);
                    operand = operand.after(options);
                    continue;
                }
                None => operand.resolve(Some(arg)),
            },
        };
        return if noexec {
            ShellInvocation::Unknown
        } else {
            resolved
        };
    }
    ShellInvocation::Unknown
}

fn option_names<'a>(
    options: &str,
    args: &mut impl Iterator<Item = &'a str>,
) -> Option<Vec<&'a str>> {
    let wanted = options
        .bytes()
        .filter(|option| matches!(option, b'o' | b'O'))
        .count();
    let names: Vec<&str> = args.take(wanted).collect();
    (names.len() == wanted && !names.iter().any(|name| name.starts_with('-'))).then_some(names)
}

fn sets_noexec(options: &str, names: &[&str]) -> bool {
    options.contains('n') || names.contains(&"noexec")
}

fn short_options(arg: &str) -> Option<&str> {
    arg.strip_prefix('-').filter(|options| {
        !options.is_empty() && options.bytes().all(|option| option.is_ascii_alphabetic())
    })
}

fn plain_path(path: &str) -> bool {
    !path.is_empty() && !path.starts_with('-') && !path.contains(['$', '`'])
}

#[cfg(test)]
mod tests {
    use super::{ShellInvocation, enables_noexec, shell_invocation};

    fn words(command: &[&str]) -> Vec<String> {
        command.iter().map(|word| (*word).to_owned()).collect()
    }

    #[test]
    fn script_files_after_options_are_script_files() {
        for command in [
            &["bash", "verify.sh"][..],
            &["bash", "-e", "verify.sh"],
            &["sh", "-eu", "verify.sh"],
            &["bash", "-o", "pipefail", "verify.sh"],
            &["bash", "--norc", "-x", "verify.sh"],
            &["bash", "--rcfile", "startup.sh", "verify.sh"],
            &["bash", "-e", "--", "verify.sh"],
        ] {
            assert_eq!(
                shell_invocation(&words(command)),
                Some(ShellInvocation::ScriptFile("verify.sh")),
                "{command:?}"
            );
        }
    }

    #[test]
    fn inline_commands_win_over_script_files() {
        for command in [
            &["bash", "-c", "cargo test"][..],
            &["bash", "-ec", "cargo test"],
            &["bash", "-sc", "cargo test"],
            &["bash", "-c", "-e", "cargo test"],
            &["bash", "-c", "--", "cargo test"],
        ] {
            assert_eq!(
                shell_invocation(&words(command)),
                Some(ShellInvocation::Inline("cargo test")),
                "{command:?}"
            );
        }
    }

    #[test]
    fn unresolvable_operands_are_unknown() {
        for command in [
            &["bash"][..],
            &["bash", "-e"],
            &["bash", "-c"],
            &["bash", "-o"],
            &["bash", "-s", "verify.sh"],
            &["bash", "--", "-c"],
            &["bash", "$SCRIPT"],
            &["bash", "`which verify`"],
            &["bash", "--rcfile", "-c", "cargo test"],
            &["bash", "-o", "-c", "cargo test"],
        ] {
            assert_eq!(
                shell_invocation(&words(command)),
                Some(ShellInvocation::Unknown),
                "{command:?}"
            );
        }
        assert_eq!(shell_invocation(&words(&["./verify.sh"])), None);
    }

    #[test]
    fn quoted_literal_paths_with_spaces_are_script_files() {
        assert_eq!(
            shell_invocation(&words(&["bash", "-e", "ci/my verify.sh"])),
            Some(ShellInvocation::ScriptFile("ci/my verify.sh"))
        );
    }

    #[test]
    fn syntax_only_runs_are_unknown() {
        for command in [
            &["bash", "-n", "verify.sh"][..],
            &["sh", "-en", "verify.sh"],
            &["bash", "-o", "noexec", "verify.sh"],
            &["bash", "-eo", "noexec", "verify.sh"],
            &["bash", "-n", "-c", "cargo test"],
            &["bash", "-o", "noexec", "-c", "cargo test"],
        ] {
            assert_eq!(
                shell_invocation(&words(command)),
                Some(ShellInvocation::Unknown),
                "{command:?}"
            );
        }
    }

    #[test]
    fn set_enables_noexec_only_for_n_or_noexec() {
        for (command, noexec) in [
            (&["set", "-n"][..], true),
            (&["set", "-eun"], true),
            (&["set", "-o", "noexec"], true),
            (&["set", "-e", "-o", "noexec"], true),
            (&["set", "-euo", "pipefail"], false),
            (&["set", "-e"], false),
            (&["echo", "-n"], false),
            (&["set", "--", "-n"], false),
        ] {
            assert_eq!(enables_noexec(&words(command)), noexec, "{command:?}");
        }
    }
}
