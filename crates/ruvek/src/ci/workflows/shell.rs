// Shell command tokenizer with heredoc boundary handling, subshell-scoped
// `noexec` tracking, inline shell unwrapping, and line offset reporting.

use std::collections::VecDeque;

const MAX_INLINE_DEPTH: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ActiveCommand {
    /// Zero-based line offset from the start of the `run:` script.
    pub(crate) line_offset: usize,
    pub(crate) words: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ShellDepthExceeded {
    pub(crate) line_offset: usize,
    pub(crate) max_depth: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum RunnerOs {
    /// Statically proven non-Windows runner (default `run:` shell is POSIX).
    NonWindows,
    /// Statically proven Windows runner (default `run:` shell is `pwsh`).
    Windows,
    /// Dynamic or unspecified `runs-on` that may select Windows at runtime.
    Unproven,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum StepShell {
    /// POSIX `sh` / `bash` shell that executes the script.
    Posix,
    /// POSIX `sh` / `bash` shell configured with `-n` or `-o noexec` before the script operand.
    PosixNoExec,
    /// Omitted `shell:` on a job whose `runs-on` may select Windows.
    Unproven,
    /// Non-POSIX or custom shell whose execution boundaries are unsupported.
    Unsupported(String),
}

/// Classifies an effective GitHub Actions `shell:` template (explicit step
/// `shell:`, inherited `defaults.run.shell`, or runner default).
pub(crate) fn classify_shell(shell: Option<&str>, runner_os: RunnerOs) -> StepShell {
    let Some(raw) = shell.map(str::trim).filter(|s| !s.is_empty()) else {
        return match runner_os {
            RunnerOs::NonWindows => StepShell::Posix,
            RunnerOs::Windows => StepShell::Unsupported("pwsh".to_owned()),
            RunnerOs::Unproven => StepShell::Unproven,
        };
    };

    let Some(words) = tokenize_shell_template(raw) else {
        return StepShell::Unsupported(raw.to_owned());
    };
    let invoked = invocation(&words);
    if invoked.len() != words.len() {
        return StepShell::Unsupported(raw.to_owned());
    }
    let Some((program, args)) = invoked.split_first() else {
        return StepShell::Unsupported(raw.to_owned());
    };
    if !is_posix_shell(program) {
        return StepShell::Unsupported(raw.to_owned());
    }
    if args.is_empty() {
        return StepShell::Posix;
    }
    match parse_shell_args(args.iter().map(String::as_str)) {
        ShellInvocation::NoExec(Some(target)) if target.contains("{0}") => StepShell::PosixNoExec,
        ShellInvocation::Script(target) | ShellInvocation::Inline(target)
            if target.contains("{0}") =>
        {
            StepShell::Posix
        }
        ShellInvocation::NoExec(_)
        | ShellInvocation::Script(_)
        | ShellInvocation::Inline(_)
        | ShellInvocation::Stdin
        | ShellInvocation::Other => StepShell::Unsupported(raw.to_owned()),
    }
}

fn tokenize_shell_template(template: &str) -> Option<Vec<String>> {
    let mut commands = tokenize(template).into_iter();
    match (commands.next(), commands.next()) {
        (Some(ShellCommand::Words { words, .. }), None) if !words.is_empty() => Some(words),
        _ => None,
    }
}

fn is_posix_shell(program: &str) -> bool {
    matches!(
        program,
        "bash" | "sh" | "/bin/bash" | "/bin/sh" | "/usr/bin/bash" | "/usr/bin/sh"
    )
}

#[derive(Debug)]
enum ShellCommand {
    Words {
        line_offset: usize,
        words: Vec<String>,
    },
    Heredoc {
        line_offset: usize,
        body: String,
    },
    EnterSubshell,
    ExitSubshell,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ShellInvocation<'a> {
    Inline(&'a str),
    Stdin,
    Script(&'a str),
    NoExec(Option<&'a str>),
    Other,
}

/// Extracts all active executable shell commands from a `run:` script.
///
/// Comments, inert heredoc bodies (fed to non-executing commands), and
/// commands disabled by `set -n` / `set -o noexec` (scoped to their shell or
/// subshell) are excluded. Inline `bash -c` / `sh -c` invocations and
/// executable shell heredocs (e.g. `bash <<'EOF'`, `cat <<'EOF' | sh`) are
/// recursively unpacked unless invoked with `-n` / `-o noexec`.
///
/// Returns `Err(ShellDepthExceeded)` when nested shell unwrapping exceeds
/// [`MAX_INLINE_DEPTH`].
pub(crate) fn executable_commands(script: &str) -> Result<Vec<ActiveCommand>, ShellDepthExceeded> {
    let mut active = Vec::new();
    collect_commands(script, 0, 0, &mut active)?;
    Ok(active)
}

fn collect_commands(
    script: &str,
    base_line_offset: usize,
    inline_depth: usize,
    out: &mut Vec<ActiveCommand>,
) -> Result<(), ShellDepthExceeded> {
    if inline_depth > MAX_INLINE_DEPTH {
        return Err(ShellDepthExceeded {
            line_offset: base_line_offset,
            max_depth: MAX_INLINE_DEPTH,
        });
    }
    let mut stream = tokenize(script).into_iter();
    while let Some(command) = stream.next() {
        match command {
            ShellCommand::EnterSubshell | ShellCommand::ExitSubshell => continue,
            ShellCommand::Heredoc { line_offset, body } => {
                collect_commands(&body, base_line_offset + line_offset, inline_depth + 1, out)?;
            }
            ShellCommand::Words { line_offset, words } => {
                if enables_noexec(&words) {
                    skip_shell(&mut stream);
                    continue;
                }
                let abs_offset = base_line_offset + line_offset;
                match shell_invocation(&words) {
                    Some(ShellInvocation::NoExec(_)) => {
                        // `bash -n ...` / `sh -n ...` only syntax-checks; do not treat as executed.
                        continue;
                    }
                    Some(ShellInvocation::Inline(inline_script)) => {
                        out.push(ActiveCommand {
                            line_offset: abs_offset,
                            words: words.clone(),
                        });
                        collect_commands(inline_script, abs_offset, inline_depth + 1, out)?;
                    }
                    Some(
                        ShellInvocation::Stdin
                        | ShellInvocation::Script(_)
                        | ShellInvocation::Other,
                    )
                    | None => {
                        out.push(ActiveCommand {
                            line_offset: abs_offset,
                            words,
                        });
                    }
                }
            }
        }
    }
    Ok(())
}

fn skip_shell(stream: &mut std::vec::IntoIter<ShellCommand>) {
    let mut children = 0;
    for command in stream {
        match command {
            ShellCommand::EnterSubshell => children += 1,
            ShellCommand::ExitSubshell if children == 0 => break,
            ShellCommand::ExitSubshell => children -= 1,
            ShellCommand::Words { .. } | ShellCommand::Heredoc { .. } => {}
        }
    }
}

#[derive(Debug, Clone)]
struct PendingHeredoc {
    delimiter: String,
    strip_tabs: bool,
    command_index: usize,
    pipeline_end: Option<usize>,
}

fn tokenize(script: &str) -> Vec<ShellCommand> {
    let mut output = Tokens::default();
    let mut quote = None;
    let mut chars = script.chars().peekable();
    let mut line_offset = 0usize;
    let mut pending_heredocs: VecDeque<PendingHeredoc> = VecDeque::new();
    let mut line_start_cmd = 0usize;

    while let Some(character) = chars.next() {
        // Keep GitHub Actions `${{ ... }}` expressions intact as part of the
        // current word even when they contain whitespace or shell operators.
        if character == '$' && starts_expression(&chars) {
            output.touch_line(line_offset);
            output.word.push('$');
            read_expression(&mut chars, &mut output.word, &mut line_offset);
            continue;
        }

        if quote.is_none() && output.embedded == 0 && character == '<' && chars.peek() == Some(&'<')
        {
            chars.next();
            if chars.peek() == Some(&'<') {
                // Here-string `<<<`: consume third `<` and keep tokenizing normally.
                chars.next();
                output.finish_word();
                continue;
            }
            let strip_tabs = chars.next_if_eq(&'-').is_some();
            while matches!(chars.peek(), Some(' ' | '\t')) {
                chars.next();
            }
            let delimiter = read_heredoc_delimiter(&mut chars);
            if !delimiter.is_empty() {
                pending_heredocs.push_back(PendingHeredoc {
                    delimiter,
                    strip_tabs,
                    command_index: output.commands.len(),
                    pipeline_end: None,
                });
            }
            output.finish_word();
            continue;
        }

        match (quote, character) {
            (Some('\'') | None, '\'') | (Some('"') | None, '"') => {
                output.touch_line(line_offset);
                quote = quote.is_none().then_some(character);
            }
            (Some('\''), '\\') => {
                output.touch_line(line_offset);
                output.word.push(character);
            }
            (_, '\\') => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                    line_offset += 1;
                } else if let Some(escaped) = chars.next() {
                    output.touch_line(line_offset);
                    output.word.push(escaped);
                }
            }
            (None, '(' | ')') => output.parenthesis(character, chars.peek().copied(), line_offset),
            (None, '\n') if output.embedded > 0 => {
                line_offset += 1;
                output.word.push(character);
            }
            (None, _) if output.embedded > 0 => output.word.push(character),
            (None, '#') if output.word.is_empty() => {
                while let Some(&next) = chars.peek() {
                    if next == '\n' {
                        break;
                    }
                    chars.next();
                }
                output.finish_command();
            }
            (None, '\n') => {
                output.finish_command();
                line_offset += 1;
                let line_end_cmd = output.commands.len();
                while let Some(heredoc) = pending_heredocs.pop_front() {
                    let body_start = line_offset;
                    let body = consume_heredoc(&mut chars, &heredoc, &mut line_offset);
                    let end = heredoc.pipeline_end.unwrap_or(line_end_cmd);
                    if heredoc_is_executable(
                        &output.commands,
                        line_start_cmd,
                        heredoc.command_index,
                        end,
                    ) {
                        output.commands.push(ShellCommand::Heredoc {
                            line_offset: body_start,
                            body,
                        });
                    }
                }
                line_start_cmd = output.commands.len();
            }
            (None, '|') => {
                output.finish_command();
                if chars.next_if_eq(&'|').is_some() {
                    // Logical OR `||` ends the current pipeline.
                    let end = output.commands.len();
                    for heredoc in &mut pending_heredocs {
                        heredoc.pipeline_end.get_or_insert(end);
                    }
                }
            }
            (None, ';' | '&') => {
                output.finish_command();
                let end = output.commands.len();
                for heredoc in &mut pending_heredocs {
                    heredoc.pipeline_end.get_or_insert(end);
                }
            }
            (None, ' ' | '\t' | '\r') => output.finish_word(),
            (_, '\n') => {
                line_offset += 1;
                output.word.push(character);
            }
            _ => {
                output.touch_line(line_offset);
                output.word.push(character);
            }
        }
    }
    output.finish_command();
    output.commands
}

fn starts_expression(chars: &std::iter::Peekable<std::str::Chars<'_>>) -> bool {
    let mut lookahead = chars.clone();
    lookahead.next() == Some('{') && lookahead.next() == Some('{')
}

fn read_expression(
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
    word: &mut String,
    line_offset: &mut usize,
) {
    // Consume the opening `{{`.
    if let Some(ch) = chars.next() {
        word.push(ch);
    }
    if let Some(ch) = chars.next() {
        word.push(ch);
    }
    let mut in_single_quote = false;
    while let Some(ch) = chars.next() {
        if ch == '\n' {
            *line_offset += 1;
        }
        word.push(ch);
        if ch == '\'' {
            if in_single_quote && chars.peek() == Some(&'\'') {
                if let Some(escaped) = chars.next() {
                    word.push(escaped);
                }
            } else {
                in_single_quote = !in_single_quote;
            }
        } else if !in_single_quote && ch == '}' && chars.peek() == Some(&'}') {
            if let Some(close) = chars.next() {
                word.push(close);
            }
            break;
        }
    }
}

fn heredoc_is_executable(
    commands: &[ShellCommand],
    line_start_cmd: usize,
    heredoc_cmd_index: usize,
    line_end_cmd: usize,
) -> bool {
    // Check the command that directly owns the heredoc (e.g. `bash <<'EOF'`,
    // `sh -eu <<EOF`) as well as any downstream command on the same line
    // receiving its output (e.g. `cat <<'EOF' | bash`).
    let start = heredoc_cmd_index.max(line_start_cmd);
    let Some(slice) = commands.get(start..line_end_cmd) else {
        return false;
    };
    slice.iter().any(|cmd| match cmd {
        ShellCommand::Words { words, .. } => {
            matches!(shell_invocation(words), Some(ShellInvocation::Stdin))
        }
        ShellCommand::EnterSubshell | ShellCommand::ExitSubshell | ShellCommand::Heredoc { .. } => {
            false
        }
    })
}

fn read_heredoc_delimiter(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) -> String {
    let mut delimiter = String::new();
    let mut quote: Option<char> = None;
    while let Some(&ch) = chars.peek() {
        match (quote, ch) {
            (None, ' ' | '\t' | '\r' | '\n' | ';' | '&' | '|' | '<' | '>' | '(' | ')') => break,
            (None, '\'' | '"') => {
                quote = Some(ch);
                chars.next();
            }
            (Some(open), c) if c == open => {
                quote = None;
                chars.next();
            }
            (None, '\\') => {
                chars.next();
                if let Some(escaped) = chars.next() {
                    delimiter.push(escaped);
                }
            }
            (_, c) => {
                chars.next();
                delimiter.push(c);
            }
        }
    }
    delimiter
}

fn consume_heredoc(
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
    heredoc: &PendingHeredoc,
    line_offset: &mut usize,
) -> String {
    let mut body = String::new();
    let mut line = String::new();
    for ch in chars.by_ref() {
        if ch == '\n' {
            *line_offset += 1;
            let trimmed = line.trim_end_matches('\r');
            let candidate = if heredoc.strip_tabs {
                trimmed.trim_start_matches('\t')
            } else {
                trimmed
            };
            if candidate == heredoc.delimiter {
                return body;
            }
            body.push_str(candidate);
            body.push('\n');
            line.clear();
        } else {
            line.push(ch);
        }
    }
    if !line.is_empty() {
        let trimmed = line.trim_end_matches('\r');
        let candidate = if heredoc.strip_tabs {
            trimmed.trim_start_matches('\t')
        } else {
            trimmed
        };
        if candidate != heredoc.delimiter {
            body.push_str(candidate);
        }
    }
    body
}

#[derive(Default)]
struct Tokens {
    commands: Vec<ShellCommand>,
    words: Vec<String>,
    word: String,
    command_line: Option<usize>,
    subshells: usize,
    embedded: usize,
}

impl Tokens {
    fn touch_line(&mut self, line_offset: usize) {
        if self.command_line.is_none() {
            self.command_line = Some(line_offset);
        }
    }

    fn finish_word(&mut self) {
        if !self.word.is_empty() {
            self.words.push(std::mem::take(&mut self.word));
        }
    }

    fn finish_command(&mut self) {
        self.finish_word();
        if !self.words.is_empty() {
            let line_offset = self.command_line.take().unwrap_or(0);
            self.commands.push(ShellCommand::Words {
                line_offset,
                words: std::mem::take(&mut self.words),
            });
        } else {
            self.command_line = None;
        }
    }

    fn parenthesis(&mut self, character: char, next: Option<char>, line_offset: usize) {
        match character {
            '(' if self.word.is_empty() && self.words.is_empty() => {
                self.subshells += 1;
                self.commands.push(ShellCommand::EnterSubshell);
            }
            '(' if self.embedded > 0
                || self.word.ends_with(['$', '=', '<', '>'])
                || next == Some(')') =>
            {
                self.touch_line(line_offset);
                self.embedded += 1;
                self.word.push(character);
            }
            ')' if self.embedded > 0 => {
                self.embedded -= 1;
                self.word.push(character);
            }
            ')' if self.subshells > 0 => {
                self.finish_command();
                self.subshells -= 1;
                self.commands.push(ShellCommand::ExitSubshell);
            }
            _ => {
                self.touch_line(line_offset);
                self.word.push(character);
            }
        }
    }
}

pub(crate) fn invocation(words: &[String]) -> &[String] {
    let start = words.iter().position(|word| {
        !matches!(word.as_str(), "env" | "time" | "command") && !is_assignment(word)
    });
    start
        .and_then(|index| words.get(index..))
        .unwrap_or_default()
}

pub(crate) fn is_assignment(word: &str) -> bool {
    word.split_once('=').is_some_and(|(name, _)| {
        !name.is_empty()
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    })
}

fn shell_invocation(words: &[String]) -> Option<ShellInvocation<'_>> {
    let (shell, args) = invocation(words).split_first()?;
    is_posix_shell(shell).then(|| parse_shell_args(args.iter().map(String::as_str)))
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
            (Self::Command, None) => ShellInvocation::Other,
            (Self::Stdin, _) => ShellInvocation::Stdin,
            (Self::ScriptFile, None) => ShellInvocation::Stdin,
            (Self::ScriptFile, Some(script)) => ShellInvocation::Script(script),
        }
    }
}

fn enables_noexec(words: &[String]) -> bool {
    let Some((command, args)) = invocation(words).split_first() else {
        return false;
    };
    let mut args = args.iter().map(String::as_str);
    let mut noexec = false;
    while command == "set"
        && let Some((enable, options)) = args.next().and_then(signed_short_options)
    {
        let Some(names) = option_names(options, &mut args) else {
            return noexec;
        };
        if sets_noexec(options, &names) {
            noexec = enable;
        }
    }
    noexec
}

fn parse_shell_args<'a>(mut args: impl Iterator<Item = &'a str>) -> ShellInvocation<'a> {
    let mut operand = Operand::ScriptFile;
    let mut noexec = false;
    while let Some(arg) = args.next() {
        let resolved = match arg {
            "--" => operand.resolve(args.next()),
            "--init-file" | "--rcfile" => match args.next() {
                Some(file) if !file.starts_with('-') && !file.contains("{0}") => continue,
                _ => ShellInvocation::Other,
            },
            long if long.starts_with("--") => {
                if long.contains("{0}") {
                    return ShellInvocation::Other;
                }
                continue;
            }
            _ => match signed_short_options(arg) {
                Some((enable, options)) => {
                    let Some(names) = option_names(options, &mut args) else {
                        return if noexec {
                            ShellInvocation::NoExec(None)
                        } else {
                            ShellInvocation::Other
                        };
                    };
                    if sets_noexec(options, &names) {
                        noexec = enable;
                    }
                    if enable {
                        operand = operand.after(options);
                    }
                    continue;
                }
                None => operand.resolve(Some(arg)),
            },
        };
        return into_noexec_if_set(noexec, resolved);
    }
    let resolved = operand.resolve(None);
    into_noexec_if_set(noexec, resolved)
}

fn into_noexec_if_set(noexec: bool, resolved: ShellInvocation<'_>) -> ShellInvocation<'_> {
    if !noexec {
        return resolved;
    }
    match resolved {
        ShellInvocation::Script(target) | ShellInvocation::Inline(target) => {
            ShellInvocation::NoExec(Some(target))
        }
        ShellInvocation::Stdin | ShellInvocation::NoExec(_) => ShellInvocation::NoExec(None),
        ShellInvocation::Other => ShellInvocation::Other,
    }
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
    (names.len() == wanted
        && !names
            .iter()
            .any(|name| name.starts_with('-') || name.contains("{0}")))
    .then_some(names)
}

fn sets_noexec(options: &str, names: &[&str]) -> bool {
    options.contains('n') || names.contains(&"noexec")
}

fn signed_short_options(arg: &str) -> Option<(bool, &str)> {
    let (enable, options) = arg
        .strip_prefix('-')
        .map(|opts| (true, opts))
        .or_else(|| arg.strip_prefix('+').map(|opts| (false, opts)))?;
    (!options.is_empty() && options.bytes().all(|option| option.is_ascii_alphabetic()))
        .then_some((enable, options))
}
