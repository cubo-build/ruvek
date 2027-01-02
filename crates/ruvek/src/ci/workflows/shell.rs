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

#[derive(Debug)]
enum ShellCommand {
    Words {
        line_offset: usize,
        words: Vec<String>,
    },
    EnterSubshell,
    ExitSubshell,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ShellInvocation<'a> {
    Inline(&'a str),
    NoExec,
    Other,
}

/// Extracts all active executable shell commands from a `run:` script.
///
/// Comments, inert heredoc bodies, and commands disabled by `set -n` / `set -o noexec`
/// (scoped to their shell or subshell) are excluded. Inline `bash -c` / `sh -c`
/// invocations are recursively unpacked unless invoked with `-n` / `-o noexec`.
pub(crate) fn executable_commands(script: &str) -> Vec<ActiveCommand> {
    let mut active = Vec::new();
    collect_commands(script, 0, 0, &mut active);
    active
}

fn collect_commands(
    script: &str,
    base_line_offset: usize,
    inline_depth: usize,
    out: &mut Vec<ActiveCommand>,
) {
    if inline_depth > MAX_INLINE_DEPTH {
        return;
    }
    let mut stream = tokenize(script).into_iter();
    while let Some(command) = stream.next() {
        let ShellCommand::Words { line_offset, words } = command else {
            continue;
        };
        if enables_noexec(&words) {
            skip_shell(&mut stream);
            continue;
        }
        let abs_offset = base_line_offset + line_offset;
        match shell_invocation(&words) {
            Some(ShellInvocation::NoExec) => {
                // `bash -n ...` / `sh -n ...` only syntax-checks; do not treat as executed.
                continue;
            }
            Some(ShellInvocation::Inline(inline_script)) => {
                out.push(ActiveCommand {
                    line_offset: abs_offset,
                    words: words.clone(),
                });
                collect_commands(inline_script, abs_offset, inline_depth + 1, out);
            }
            Some(ShellInvocation::Other) | None => {
                out.push(ActiveCommand {
                    line_offset: abs_offset,
                    words,
                });
            }
        }
    }
}

fn skip_shell(stream: &mut std::vec::IntoIter<ShellCommand>) {
    let mut children = 0;
    for command in stream {
        match command {
            ShellCommand::EnterSubshell => children += 1,
            ShellCommand::ExitSubshell if children == 0 => break,
            ShellCommand::ExitSubshell => children -= 1,
            ShellCommand::Words { .. } => {}
        }
    }
}

#[derive(Debug, Clone)]
struct PendingHeredoc {
    delimiter: String,
    strip_tabs: bool,
}

fn tokenize(script: &str) -> Vec<ShellCommand> {
    let mut output = Tokens::default();
    let mut quote = None;
    let mut chars = script.chars().peekable();
    let mut line_offset = 0usize;
    let mut pending_heredocs: VecDeque<PendingHeredoc> = VecDeque::new();

    while let Some(character) = chars.next() {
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
                while let Some(heredoc) = pending_heredocs.pop_front() {
                    consume_heredoc(&mut chars, &heredoc, &mut line_offset);
                }
            }
            (None, ';' | '&' | '|') => output.finish_command(),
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
) {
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
                return;
            }
            line.clear();
        } else {
            line.push(ch);
        }
    }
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
    matches!(shell.as_str(), "bash" | "sh" | "/bin/bash" | "/bin/sh")
        .then(|| parse_shell_args(args.iter().map(String::as_str)))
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
            _ => ShellInvocation::Other,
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
        && let Some(options) = args.next().and_then(short_options)
    {
        let Some(names) = option_names(options, &mut args) else {
            return noexec;
        };
        noexec |= sets_noexec(options, &names);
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
                Some(file) if !file.starts_with('-') => continue,
                _ => ShellInvocation::Other,
            },
            long if long.starts_with("--") => continue,
            _ => match short_options(arg) {
                Some(options) => {
                    let Some(names) = option_names(options, &mut args) else {
                        return if noexec {
                            ShellInvocation::NoExec
                        } else {
                            ShellInvocation::Other
                        };
                    };
                    noexec |= sets_noexec(options, &names);
                    operand = operand.after(options);
                    continue;
                }
                None => operand.resolve(Some(arg)),
            },
        };
        return if noexec {
            ShellInvocation::NoExec
        } else {
            resolved
        };
    }
    if noexec {
        ShellInvocation::NoExec
    } else {
        ShellInvocation::Other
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
