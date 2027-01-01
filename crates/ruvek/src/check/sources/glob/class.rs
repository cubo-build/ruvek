#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Class {
    members: Vec<Member>,
    negated: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Member {
    Range(u8, u8),
    Named(Named),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Named {
    Alnum,
    Alpha,
    Blank,
    Cntrl,
    Digit,
    Graph,
    Lower,
    Print,
    Punct,
    Space,
    Upper,
    Xdigit,
}

impl Class {
    pub(super) fn parse(raw: &[u8]) -> Option<(Self, &[u8])> {
        let negated = raw.starts_with(b"!") || raw.starts_with(b"^");
        let mut raw = if negated { raw.get(1..)? } else { raw };
        let mut members = Vec::new();
        loop {
            if !members.is_empty()
                && let Some(tail) = raw.strip_prefix(b"]")
            {
                return Some((Self { members, negated }, tail));
            }
            let (member, tail) = Member::parse(raw)?;
            members.push(member);
            raw = tail;
        }
    }

    pub(super) fn matches(&self, byte: u8) -> bool {
        self.members.iter().any(|member| member.matches(byte)) != self.negated
    }
}

impl Member {
    fn parse(raw: &[u8]) -> Option<(Self, &[u8])> {
        if let Some(named) = raw.strip_prefix(b"[:") {
            let end = named.windows(2).position(|pair| pair == b":]")?;
            let name = Named::parse(named.get(..end)?)?;
            return Some((Self::Named(name), named.get(end + 2..)?));
        }
        let (start, tail) = literal(raw)?;
        if let Some(end) = tail.strip_prefix(b"-").filter(|end| !end.starts_with(b"]")) {
            let (end, rest) = literal(end)?;
            return Some((Self::Range(start, end), rest));
        }
        Some((Self::Range(start, start), tail))
    }

    fn matches(&self, byte: u8) -> bool {
        match self {
            Self::Range(start, end) => (*start..=*end).contains(&byte),
            Self::Named(name) => name.matches(byte),
        }
    }
}

impl Named {
    fn parse(name: &[u8]) -> Option<Self> {
        Some(match name {
            b"alnum" => Self::Alnum,
            b"alpha" => Self::Alpha,
            b"blank" => Self::Blank,
            b"cntrl" => Self::Cntrl,
            b"digit" => Self::Digit,
            b"graph" => Self::Graph,
            b"lower" => Self::Lower,
            b"print" => Self::Print,
            b"punct" => Self::Punct,
            b"space" => Self::Space,
            b"upper" => Self::Upper,
            b"xdigit" => Self::Xdigit,
            _ => return None,
        })
    }

    fn matches(&self, byte: u8) -> bool {
        match self {
            Self::Alnum => byte.is_ascii_alphanumeric(),
            Self::Alpha => byte.is_ascii_alphabetic(),
            Self::Blank => matches!(byte, b' ' | b'\t'),
            Self::Cntrl => byte.is_ascii_control(),
            Self::Digit => byte.is_ascii_digit(),
            Self::Graph => byte.is_ascii_graphic(),
            Self::Lower => byte.is_ascii_lowercase(),
            Self::Print => byte.is_ascii_graphic() || byte == b' ',
            Self::Punct => byte.is_ascii_punctuation(),
            Self::Space => byte.is_ascii_whitespace() || byte == b'\x0b',
            Self::Upper => byte.is_ascii_uppercase(),
            Self::Xdigit => byte.is_ascii_hexdigit(),
        }
    }
}

fn literal(raw: &[u8]) -> Option<(u8, &[u8])> {
    let (byte, tail) = raw.strip_prefix(b"\\").unwrap_or(raw).split_first()?;
    Some((*byte, tail))
}
