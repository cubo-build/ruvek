use std::fmt::Write as _;
use std::str::Chars;

use super::BaselineEntry;

pub(crate) fn render(entry: &BaselineEntry) -> String {
    format!(
        "rule = {}\nkey = {}\ncount = {}\n",
        quote(entry.rule()),
        quote(entry.key()),
        entry.count()
    )
}

pub(crate) fn parse(text: &str) -> Result<BaselineEntry, String> {
    let (mut rule, mut key, mut count) = (None, None, None);
    for line in text.lines().map(str::trim).filter(|line| !line.is_empty()) {
        let (name, value) = line
            .split_once('=')
            .ok_or_else(|| format!("`{line}` is not `name = value`"))?;
        let value = value.trim();
        match name.trim() {
            "rule" => set(&mut rule, "rule", unquote(value)?)?,
            "key" => set(&mut key, "key", unquote(value)?)?,
            "count" => set(&mut count, "count", parse_count(value)?)?,
            other => return Err(format!("unknown field `{other}`")),
        }
    }
    Ok(BaselineEntry::new(
        rule.ok_or("missing `rule`")?,
        key.ok_or("missing `key`")?,
        count.ok_or("missing `count`")?,
    ))
}

fn set<T>(slot: &mut Option<T>, name: &str, value: T) -> Result<(), String> {
    match slot.replace(value) {
        None => Ok(()),
        Some(_) => Err(format!("`{name}` is set twice")),
    }
}

fn parse_count(value: &str) -> Result<usize, String> {
    let plain = !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit());
    if !plain || (value.starts_with('0') && value.len() > 1) {
        return Err(format!("count `{value}` is not a plain decimal number"));
    }
    match value.parse::<usize>() {
        Ok(0) => Err("count is 0; delete the entry".to_owned()),
        Ok(count) => Ok(count),
        Err(error) => Err(format!("count `{value}`: {error}")),
    }
}

fn quote(text: &str) -> String {
    let mut quoted = String::from('"');
    for ch in text.chars() {
        match ch {
            '"' => quoted.push_str("\\\""),
            '\\' => quoted.push_str("\\\\"),
            ch if ch.is_control() => {
                let _ = write!(quoted, "\\u{:04X}", u32::from(ch));
            }
            ch => quoted.push(ch),
        }
    }
    quoted.push('"');
    quoted
}

fn unquote(value: &str) -> Result<String, String> {
    let inner = value
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .ok_or_else(|| format!("`{value}` is not a quoted string"))?;
    let mut text = String::new();
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' => text.push(unescape(&mut chars)?),
            '"' => return Err(format!("unescaped quote in `{value}`")),
            ch if ch.is_control() => return Err(format!("control character in `{value}`")),
            ch => text.push(ch),
        }
    }
    Ok(text)
}

fn unescape(chars: &mut Chars<'_>) -> Result<char, String> {
    match chars.next() {
        Some('"') => Ok('"'),
        Some('\\') => Ok('\\'),
        Some('u') => {
            let digits: String = chars.take(4).collect();
            let all_hex = digits.len() == 4 && digits.bytes().all(|byte| byte.is_ascii_hexdigit());
            let code = u32::from_str_radix(&digits, 16).ok().filter(|_| all_hex);
            code.and_then(char::from_u32)
                .ok_or_else(|| format!("invalid escape `\\u{digits}`"))
        }
        Some(other) => Err(format!("invalid escape `\\{other}`")),
        None => Err("invalid escape `\\`".to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::{parse, render};
    use crate::baseline::BaselineEntry;

    #[test]
    fn renders_three_plain_toml_lines() {
        let entry = BaselineEntry::new("no-panic", "src/app.rs", 3);
        assert_eq!(
            render(&entry),
            "rule = \"no-panic\"\nkey = \"src/app.rs\"\ncount = 3\n"
        );
    }

    #[test]
    fn round_trips_awkward_keys() {
        for key in ["src/app.rs", "a \"b\" \\ c", "tab\there", "ünï = côde", ""] {
            let entry = BaselineEntry::new("no-panic", key, 7);
            assert_eq!(parse(&render(&entry)), Ok(entry), "{key}");
        }
    }

    #[test]
    fn accepts_any_field_order_blank_lines_and_crlf() {
        let text = "\r\ncount=2\r\n\r\n  key = \"src/a.rs\"  \r\nrule = \"no-panic\"\r\n";
        assert_eq!(
            parse(text),
            Ok(BaselineEntry::new("no-panic", "src/a.rs", 2))
        );
    }

    fn assert_rejected(cases: &[(&str, &str)]) {
        for (text, reason) in cases {
            let error = parse(text).unwrap_err();
            assert!(error.contains(reason), "{text:?}: {error}");
        }
    }

    fn with_count(count: &str) -> String {
        format!("rule = \"r\"\nkey = \"k\"\ncount = {count}\n")
    }

    fn with_key(key: &str) -> String {
        format!("rule = \"r\"\nkey = {key}\ncount = 1\n")
    }

    #[test]
    fn rejects_missing_repeated_and_unknown_fields() {
        assert_rejected(&[
            ("", "missing `rule`"),
            ("rule = \"r\"\ncount = 1\n", "missing `key`"),
            ("rule = \"r\"\nkey = \"k\"\n", "missing `count`"),
            (&format!("{}count = 1\n", with_count("1")), "set twice"),
            (
                &format!("{}note = \"x\"\n", with_count("1")),
                "unknown field",
            ),
            ("[r]\n\"k\" = 1\n", "is not `name = value`"),
            (
                &format!("# note\n{}", with_count("1")),
                "is not `name = value`",
            ),
        ]);
    }

    #[test]
    fn rejects_counts_that_are_not_plain_positive_numbers() {
        assert_rejected(&[(&with_count("0"), "count is 0")]);
        for count in [
            "", "-1", "+1", "01", "1_0", "\"1\"", "1 # one", "1.0", "lots",
        ] {
            assert_rejected(&[(&with_count(count), "not a plain decimal")]);
        }
        let overflow = format!("{}0", usize::MAX);
        assert!(parse(&with_count(&overflow)).is_err());
    }

    #[test]
    fn rejects_strings_that_are_not_strictly_quoted() {
        assert_rejected(&[
            (&with_key("k"), "not a quoted string"),
            (&with_key("\"k"), "not a quoted string"),
            (&with_key("'k'"), "not a quoted string"),
            (&with_key("\"a\"b\""), "unescaped quote"),
            (&with_key("\"a\\n\""), "invalid escape"),
            (&with_key("\"a\\u12\""), "invalid escape"),
            (&with_key("\"a\\uD800\""), "invalid escape"),
            (&with_key("\"a\\\""), "invalid escape"),
            (&with_key("\"a\tb\""), "control character"),
        ]);
    }
}
