// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

use std::fmt::{self, Write as _};
use std::io::{self, Write};

pub(crate) struct Quoted<'a>(pub(crate) &'a str);

impl fmt::Display for Quoted<'_> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_char('"')?;
        for ch in self.0.chars() {
            match ch {
                '"' => out.write_str("\\\"")?,
                '\\' => out.write_str("\\\\")?,
                '\n' => out.write_str("\\n")?,
                '\r' => out.write_str("\\r")?,
                '\t' => out.write_str("\\t")?,
                '\0'..='\u{1f}' => write!(out, "\\u{:04x}", u32::from(ch))?,
                _ => out.write_char(ch)?,
            }
        }
        out.write_char('"')
    }
}

pub(crate) fn array<T>(
    out: &mut dyn Write,
    items: impl IntoIterator<Item = T>,
    emit: impl Fn(&mut dyn Write, T) -> io::Result<()>,
) -> io::Result<()> {
    out.write_all(b"[")?;
    for (index, item) in items.into_iter().enumerate() {
        if index > 0 {
            out.write_all(b",")?;
        }
        emit(out, item)?;
    }
    out.write_all(b"]")
}

#[cfg(test)]
mod tests {
    use super::Quoted;

    #[test]
    fn escapes_all_json_controls_and_preserves_unicode_scalars() {
        let controls: String = ('\0'..='\u{1f}').collect();
        assert_eq!(
            Quoted(&controls).to_string(),
            concat!(
                r#""\u0000\u0001\u0002\u0003\u0004\u0005\u0006\u0007"#,
                r#"\u0008\t\n\u000b\u000c\r\u000e\u000f"#,
                r#"\u0010\u0011\u0012\u0013\u0014\u0015\u0016\u0017"#,
                r#"\u0018\u0019\u001a\u001b\u001c\u001d\u001e\u001f""#,
            )
        );
        assert_eq!(Quoted("\"\\é漢🦀").to_string(), r#""\"\\é漢🦀""#);
    }
}
