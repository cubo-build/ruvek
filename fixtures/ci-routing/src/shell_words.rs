#[derive(Debug)]
pub(crate) enum ShellCommand {
    Words(Vec<String>),
    EnterSubshell,
    ExitSubshell,
}

#[cfg(feature = "deps")]
pub(crate) fn commands(script: &str) -> Vec<Vec<String>> {
    tokenize(script, false)
        .into_iter()
        .filter_map(|command| match command {
            ShellCommand::Words(words) => Some(words),
            ShellCommand::EnterSubshell | ShellCommand::ExitSubshell => None,
        })
        .collect()
}

#[cfg(feature = "ci")]
pub(crate) fn shell_commands(script: &str) -> std::vec::IntoIter<ShellCommand> {
    tokenize(script, true).into_iter()
}

fn tokenize(script: &str, grouped: bool) -> Vec<ShellCommand> {
    let mut output = Tokens::default();
    let mut quote = None;
    let mut chars = script.chars().peekable();
    while let Some(character) = chars.next() {
        match (quote, character) {
            (Some('\'') | None, '\'') | (Some('"') | None, '"') => {
                quote = quote.is_none().then_some(character);
            }
            (Some('\''), '\\') => output.word.push(character),
            (_, '\\') => output
                .word
                .extend(chars.next().filter(|escaped| *escaped != '\n')),
            (None, '(' | ')') if grouped => output.parenthesis(character, chars.peek().copied()),
            (None, _) if output.embedded > 0 => output.word.push(character),
            (None, '#') if output.word.is_empty() => {
                for _ in chars.by_ref().take_while(|next| *next != '\n') {}
                output.finish_command();
            }
            (None, '\n' | ';' | '&' | '|') => output.finish_command(),
            (None, ' ' | '\t' | '\r') => output.finish_word(),
            _ => output.word.push(character),
        }
    }
    output.finish_command();
    output.commands
}

#[derive(Default)]
struct Tokens {
    commands: Vec<ShellCommand>,
    words: Vec<String>,
    word: String,
    subshells: usize,
    embedded: usize,
}

impl Tokens {
    fn finish_word(&mut self) {
        if !self.word.is_empty() {
            self.words.push(std::mem::take(&mut self.word));
        }
    }

    fn finish_command(&mut self) {
        self.finish_word();
        if !self.words.is_empty() {
            self.commands
                .push(ShellCommand::Words(std::mem::take(&mut self.words)));
        }
    }

    fn parenthesis(&mut self, character: char, next: Option<char>) {
        match character {
            '(' if self.word.is_empty() && self.words.is_empty() => {
                self.subshells += 1;
                self.commands.push(ShellCommand::EnterSubshell);
            }
            '(' if self.embedded > 0
                || self.word.ends_with(['$', '=', '<', '>'])
                || next == Some(')') =>
            {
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
            _ => self.word.push(character),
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

fn is_assignment(word: &str) -> bool {
    word.split_once('=').is_some_and(|(name, _)| {
        !name.is_empty()
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    })
}
