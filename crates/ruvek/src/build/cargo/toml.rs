//! A minimal TOML lexer for inspecting Cargo configuration.

/// One TOML token. Values that are neither strings nor punctuation (numbers,
/// booleans, dates, bare keys) are [`Token::Bare`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Token {
    Newline,
    Open,
    Close,
    OpenBrace,
    CloseBrace,
    Equals,
    Comma,
    Dot,
    Str(String),
    Bare(String),
}

/// Why a document could not be read.
pub(crate) type LexError = String;

/// Splits `text` into tokens, dropping comments and blank space.
pub(crate) fn tokens(text: &str) -> Result<Vec<Token>, LexError> {
    let mut lexer = Lexer {
        chars: text.chars().collect(),
        at: 0,
        out: Vec::new(),
    };
    lexer.run()?;
    Ok(lexer.out)
}

struct Lexer {
    chars: Vec<char>,
    at: usize,
    out: Vec<Token>,
}

impl Lexer {
    fn peek(&self, ahead: usize) -> Option<char> {
        self.chars.get(self.at + ahead).copied()
    }

    fn starts_with(&self, pattern: &str) -> bool {
        pattern
            .chars()
            .enumerate()
            .all(|(index, ch)| self.peek(index) == Some(ch))
    }

    fn run(&mut self) -> Result<(), LexError> {
        while let Some(ch) = self.peek(0) {
            let token = match ch {
                '\n' => Some(Token::Newline),
                '[' => Some(Token::Open),
                ']' => Some(Token::Close),
                '{' => Some(Token::OpenBrace),
                '}' => Some(Token::CloseBrace),
                '=' => Some(Token::Equals),
                ',' => Some(Token::Comma),
                '.' => Some(Token::Dot),
                _ => None,
            };
            if let Some(token) = token {
                self.out.push(token);
                self.at += 1;
            } else if ch == '#' {
                while self.peek(0).is_some_and(|ch| ch != '\n') {
                    self.at += 1;
                }
            } else if ch == '"' || ch == '\'' {
                let text = self.string(ch)?;
                self.out.push(Token::Str(text));
            } else if ch.is_whitespace() {
                self.at += 1;
            } else {
                self.bare();
            }
        }
        Ok(())
    }

    fn bare(&mut self) {
        let mut word = String::new();
        while let Some(ch) = self.peek(0) {
            if ch.is_whitespace() || "[]{}=,.\"'#".contains(ch) {
                break;
            }
            word.push(ch);
            self.at += 1;
        }
        self.out.push(Token::Bare(word));
    }

    fn string(&mut self, quote: char) -> Result<String, LexError> {
        let triple: String = [quote; 3].iter().collect();
        let multi = self.starts_with(&triple);
        self.at += if multi { 3 } else { 1 };
        if multi {
            if self.starts_with("\r\n") {
                self.at += 2;
            } else if self.peek(0) == Some('\n') {
                self.at += 1;
            }
        }
        let mut text = String::new();
        loop {
            let closing = if multi {
                self.starts_with(&triple) && self.peek(3) != Some(quote)
            } else {
                self.peek(0) == Some(quote)
            };
            if closing {
                self.at += if multi { 3 } else { 1 };
                return Ok(text);
            }
            match self.peek(0) {
                None => return Err("unterminated string".to_owned()),
                Some('\n') if !multi => return Err("newline in a string".to_owned()),
                Some('\\') if quote == '"' => self.escape(&mut text, multi)?,
                Some(ch) => {
                    text.push(ch);
                    self.at += 1;
                }
            }
        }
    }

    fn escape(&mut self, text: &mut String, multi: bool) -> Result<(), LexError> {
        let next = self.peek(1).ok_or("unterminated escape")?;
        self.at += 2;
        let simple = match next {
            'b' => Some('\u{8}'),
            't' => Some('\t'),
            'n' => Some('\n'),
            'f' => Some('\u{c}'),
            'r' => Some('\r'),
            'e' => Some('\u{1b}'),
            '"' => Some('"'),
            '\\' => Some('\\'),
            _ => None,
        };
        if let Some(ch) = simple {
            text.push(ch);
        } else if next == 'u' || next == 'U' || next == 'x' {
            let width = match next {
                'x' => 2,
                'u' => 4,
                _ => 8,
            };
            let hex: String = (0..width).filter_map(|index| self.peek(index)).collect();
            let ch = u32::from_str_radix(&hex, 16)
                .ok()
                .filter(|_| hex.len() == width)
                .and_then(char::from_u32)
                .ok_or("bad unicode escape")?;
            text.push(ch);
            self.at += width;
        } else if multi && next.is_whitespace() {
            while self.peek(0).is_some_and(char::is_whitespace) {
                self.at += 1;
            }
        } else {
            return Err(format!("unknown escape '\\{next}'"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{Token, tokens};

    fn strings(text: &str) -> Vec<String> {
        tokens(text)
            .unwrap()
            .into_iter()
            .filter_map(|token| match token {
                Token::Str(text) => Some(text),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn reads_every_string_form_and_drops_comments() {
        let text =
            "a = [\"x\\\\y\\u0041\", 'c:\\d', # 'no'\n\"\"\"m\n\\\n  n\"\"\", '''l\n'q'''']\n";
        assert_eq!(strings(text), ["x\\yA", "c:\\d", "m\nn", "l\n'q'"]);
    }

    #[test]
    fn rejects_broken_strings() {
        assert!(tokens("a = \"open\n\"").is_err());
        assert!(tokens("a = \"\\q\"").is_err());
        assert!(tokens("a = 'never closed").is_err());
    }

    #[test]
    fn trims_opening_crlf_in_multiline_strings_without_rewriting_body() {
        let lf = "a = \"\"\"\ntarget out\"\"\"\nb = '''\ntarget out'''\n";
        let crlf = "a = \"\"\"\r\ntarget out\"\"\"\r\nb = '''\r\ntarget out'''\r\n";
        assert_eq!(strings(lf), ["target out", "target out"]);
        assert_eq!(strings(crlf), strings(lf));
        let preserved = "a = \"\"\"\r\n\r\nkeep\"\"\"\r\nb = \"\"\" \r\nspace\"\"\"\r\nc = '''line1\r\nline2'''\r\nd = \"\"\"\r\na\\rb\"\"\"\r\n";
        assert_eq!(
            strings(preserved),
            ["\r\nkeep", " \r\nspace", "line1\r\nline2", "a\rb"]
        );
    }
}
