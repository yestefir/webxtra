//! Tokens of the playbook script language.

use super::Error;

#[derive(Clone, Debug, PartialEq)]
pub enum Tok {
    Ident(String),
    Str(String),
    Int(i64),
    /// A number with a unit suffix, in milliseconds.
    Duration(u64),
    LBrace,
    RBrace,
    LParen,
    RParen,
    LBracket,
    RBracket,
    Comma,
    Plus,
    Minus,
    Eq,
    Ne,
    Match,
    NoMatch,
    Gt,
    Ge,
    Lt,
    Le,
    Eof,
}

#[derive(Clone, Debug)]
pub struct Token {
    pub tok: Tok,
    pub line: u32,
    pub col: u32,
}

pub fn lex(source: &str) -> Result<Vec<Token>, Error> {
    let chars: Vec<char> = source.chars().collect();
    let mut tokens = Vec::new();
    let (mut index, mut line, mut col) = (0usize, 1u32, 1u32);
    macro_rules! bump {
        () => {{
            let c = chars[index];
            index += 1;
            if c == '\n' {
                line += 1;
                col = 1;
            } else {
                col += 1;
            }
            c
        }};
    }
    while index < chars.len() {
        let c = chars[index];
        let (start_line, start_col) = (line, col);
        let at = |tok| Token {
            tok,
            line: start_line,
            col: start_col,
        };
        match c {
            c if c.is_whitespace() => {
                bump!();
            }
            '#' => {
                while index < chars.len() && chars[index] != '\n' {
                    bump!();
                }
            }
            '{' | '}' | '(' | ')' | '[' | ']' | ',' | '+' | '-' => {
                bump!();
                tokens.push(at(match c {
                    '{' => Tok::LBrace,
                    '}' => Tok::RBrace,
                    '(' => Tok::LParen,
                    ')' => Tok::RParen,
                    '[' => Tok::LBracket,
                    ']' => Tok::RBracket,
                    ',' => Tok::Comma,
                    '+' => Tok::Plus,
                    _ => Tok::Minus,
                }));
            }
            '=' | '!' | '~' | '>' | '<' => {
                bump!();
                let next = chars.get(index).copied();
                let tok = match (c, next) {
                    ('=', Some('=')) => {
                        bump!();
                        Tok::Eq
                    }
                    ('!', Some('=')) => {
                        bump!();
                        Tok::Ne
                    }
                    ('!', Some('~')) => {
                        bump!();
                        Tok::NoMatch
                    }
                    ('~', _) => Tok::Match,
                    ('>', Some('=')) => {
                        bump!();
                        Tok::Ge
                    }
                    ('<', Some('=')) => {
                        bump!();
                        Tok::Le
                    }
                    ('>', _) => Tok::Gt,
                    ('<', _) => Tok::Lt,
                    _ => {
                        return Err(Error::at(
                            start_line,
                            start_col,
                            format!("unexpected character {c:?}"),
                        ));
                    }
                };
                tokens.push(at(tok));
            }
            '"' => {
                bump!();
                let mut text = String::new();
                loop {
                    if index >= chars.len() {
                        return Err(Error::at(start_line, start_col, "unterminated string"));
                    }
                    match bump!() {
                        '"' => break,
                        '\\' => {
                            if index >= chars.len() {
                                return Err(Error::at(
                                    start_line,
                                    start_col,
                                    "unterminated string",
                                ));
                            }
                            match bump!() {
                                'n' => text.push('\n'),
                                'r' => text.push('\r'),
                                't' => text.push('\t'),
                                '0' => text.push('\0'),
                                '"' => text.push('"'),
                                '\\' => text.push('\\'),
                                'x' => {
                                    let hex: String = chars
                                        .get(index..index + 2)
                                        .map(|part| part.iter().collect())
                                        .unwrap_or_default();
                                    let value = u8::from_str_radix(&hex, 16).map_err(|_| {
                                        Error::at(line, col, "\\x needs two hex digits")
                                    })?;
                                    bump!();
                                    bump!();
                                    text.push(char::from(value));
                                }
                                other => {
                                    return Err(Error::at(
                                        line,
                                        col,
                                        format!("unknown escape \\{other}"),
                                    ));
                                }
                            }
                        }
                        other => text.push(other),
                    }
                }
                tokens.push(at(Tok::Str(text)));
            }
            'r' if matches!(chars.get(index + 1), Some('"' | '#')) => {
                bump!();
                let mut hashes = 0usize;
                while chars.get(index) == Some(&'#') {
                    bump!();
                    hashes += 1;
                }
                if chars.get(index) != Some(&'"') {
                    return Err(Error::at(start_line, start_col, "malformed raw string"));
                }
                bump!();
                let mut text = String::new();
                loop {
                    if index >= chars.len() {
                        return Err(Error::at(start_line, start_col, "unterminated raw string"));
                    }
                    if chars[index] == '"'
                        && (0..hashes).all(|n| chars.get(index + 1 + n) == Some(&'#'))
                    {
                        bump!();
                        for _ in 0..hashes {
                            bump!();
                        }
                        break;
                    }
                    text.push(bump!());
                }
                tokens.push(at(Tok::Str(text)));
            }
            c if c.is_ascii_digit() => {
                let mut digits = String::new();
                while index < chars.len() && chars[index].is_ascii_digit() {
                    digits.push(bump!());
                }
                let value: u64 = digits.parse().map_err(|_| {
                    Error::at(start_line, start_col, "number does not fit in 64 bits")
                })?;
                let unit = match chars.get(index) {
                    Some('s') => Some(1_000u64),
                    Some('m') => Some(60_000),
                    Some('h') => Some(3_600_000),
                    Some('d') => Some(86_400_000),
                    _ => None,
                };
                if let Some(unit) = unit
                    && !chars
                        .get(index + 1)
                        .is_some_and(|next| next.is_alphanumeric() || *next == '_')
                {
                    bump!();
                    let millis = value
                        .checked_mul(unit)
                        .ok_or_else(|| Error::at(start_line, start_col, "duration is too long"))?;
                    tokens.push(at(Tok::Duration(millis)));
                } else {
                    let value = i64::try_from(value).map_err(|_| {
                        Error::at(start_line, start_col, "number does not fit in 63 bits")
                    })?;
                    tokens.push(at(Tok::Int(value)));
                }
            }
            c if c.is_ascii_alphabetic() || c == '_' => {
                let mut name = String::new();
                while index < chars.len()
                    && (chars[index].is_ascii_alphanumeric() || chars[index] == '_')
                {
                    name.push(bump!());
                }
                tokens.push(at(Tok::Ident(name)));
            }
            other => {
                return Err(Error::at(
                    start_line,
                    start_col,
                    format!("unexpected character {other:?}"),
                ));
            }
        }
    }
    tokens.push(Token {
        tok: Tok::Eof,
        line,
        col,
    });
    Ok(tokens)
}
