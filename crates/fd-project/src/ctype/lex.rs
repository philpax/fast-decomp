//! Tokens of the `types.h` dialect: C's identifiers, integer literals and punctuation, plus `@`
//! (explicit offsets and sizes) and `::` (C++-qualified names). Comments are skipped; the parser
//! handles preprocessor lines.

/// A position in a source text: 1-based line and column (in characters).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Loc {
    pub line: u32,
    pub column: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tok<'s> {
    Ident(&'s str),
    /// An integer literal's value (suffixes `u`, `l` dropped).
    Int(u128),
    /// A literal that is not an integer (a float, a character, a string): refused where it
    /// appears.
    Other(&'s str),
    Punct(&'static str),
    /// A line starting with `#` (its text).
    Directive(&'s str),
}

#[derive(Clone, Copy, Debug)]
pub struct Token<'s> {
    pub tok: Tok<'s>,
    pub loc: Loc,
}

/// The punctuation the dialect uses, longest first.
const PUNCT: &[&str] = &[
    "...", "::", "<<", ">>", "{", "}", "(", ")", "[", "]", ";", ",", "*", "&", "=", ":", "@", "+", "-", "/",
    "%", "|", "^", "~", "<", ">", "!", "?", ".",
];

/// Tokens of `text`, or the location of what cannot be read.
pub fn lex(text: &str) -> Result<Vec<Token<'_>>, (Loc, String)> {
    let mut tokens = Vec::new();
    lex_into(text, &mut tokens)?;
    Ok(tokens)
}

/// Retains the token prefix on error, so a recognized directive can diagnose bad arguments.
pub(super) fn lex_into<'s>(text: &'s str, tokens: &mut Vec<Token<'s>>) -> Result<(), (Loc, String)> {
    let bytes = text.as_bytes();
    let mut at = 0usize;
    let mut line = 1u32;
    let mut line_start = 0usize;
    let mut at_line_start = true;
    let loc_of = |at: usize, line: u32, line_start: usize| Loc {
        line,
        column: text.get(line_start..at).map_or(1, |s| s.chars().count() as u32 + 1),
    };
    while at < bytes.len() {
        let b = bytes[at];
        match b {
            b'\n' => {
                at += 1;
                line += 1;
                line_start = at;
                at_line_start = true;
            }
            b' ' | b'\t' | b'\r' | 0x0c | 0x0b => at += 1,
            b'/' if bytes.get(at + 1) == Some(&b'/') => {
                while at < bytes.len() && bytes[at] != b'\n' {
                    at += 1;
                }
            }
            b'/' if bytes.get(at + 1) == Some(&b'*') => {
                let start = loc_of(at, line, line_start);
                at += 2;
                loop {
                    if at + 1 >= bytes.len() {
                        return Err((start, "this comment is not closed (`*/` is missing)".to_string()));
                    }
                    if bytes[at] == b'*' && bytes[at + 1] == b'/' {
                        at += 2;
                        break;
                    }
                    if bytes[at] == b'\n' {
                        line += 1;
                        line_start = at + 1;
                    }
                    at += 1;
                }
            }
            b'#' if at_line_start => {
                let loc = loc_of(at, line, line_start);
                let start = at;
                // A directive runs to the end of the line, continued by a final backslash.
                while at < bytes.len() && bytes[at] != b'\n' {
                    if bytes[at] == b'\\' && bytes.get(at + 1) == Some(&b'\n') {
                        at += 2;
                        line += 1;
                        line_start = at;
                        continue;
                    }
                    at += 1;
                }
                let directive = text.get(start..at).unwrap_or("").trim();
                tokens.push(Token { tok: Tok::Directive(directive), loc });
            }
            b'a'..=b'z' | b'A'..=b'Z' | b'_' | b'$' => {
                let loc = loc_of(at, line, line_start);
                let start = at;
                while at < bytes.len()
                    && (bytes[at].is_ascii_alphanumeric() || matches!(bytes[at], b'_' | b'$'))
                {
                    at += 1;
                }
                tokens.push(Token { tok: Tok::Ident(&text[start..at]), loc });
                at_line_start = false;
            }
            b'0'..=b'9' => {
                let loc = loc_of(at, line, line_start);
                let start = at;
                while at < bytes.len()
                    && (bytes[at].is_ascii_alphanumeric() || bytes[at] == b'.' || bytes[at] == b'\'')
                {
                    at += 1;
                }
                let word = &text[start..at];
                let tok = match integer(word) {
                    Some(value) => Tok::Int(value),
                    None => Tok::Other(word),
                };
                tokens.push(Token { tok, loc });
                at_line_start = false;
            }
            b'"' | b'\'' => {
                let loc = loc_of(at, line, line_start);
                let start = at;
                at += 1;
                while at < bytes.len() && bytes[at] != b && bytes[at] != b'\n' {
                    at += if bytes[at] == b'\\' { 2 } else { 1 };
                }
                at = (at + 1).min(bytes.len());
                tokens.push(Token { tok: Tok::Other(text.get(start..at).unwrap_or("")), loc });
                at_line_start = false;
            }
            _ => {
                let loc = loc_of(at, line, line_start);
                let rest = &bytes[at..];
                let Some(&p) = PUNCT.iter().find(|p| rest.starts_with(p.as_bytes())) else {
                    let c = text[at..].chars().next().unwrap_or('?');
                    return Err((loc, format!("unexpected character `{c}`")));
                };
                tokens.push(Token { tok: Tok::Punct(p), loc });
                at += p.len();
                at_line_start = false;
            }
        }
    }
    Ok(())
}

/// A C integer literal (decimal, `0x` hexadecimal, `0b` binary, `0` octal; suffixes `u`, `l`,
/// `ll` in any case; digit separators `'`).
pub fn integer(word: &str) -> Option<u128> {
    let mut w: String = word.chars().filter(|&c| c != '\'').collect();
    while w.ends_with(['u', 'U', 'l', 'L']) {
        w.pop();
    }
    let (digits, radix) = if let Some(h) = w.strip_prefix("0x").or_else(|| w.strip_prefix("0X")) {
        (h, 16)
    } else if let Some(b) = w.strip_prefix("0b").or_else(|| w.strip_prefix("0B")) {
        (b, 2)
    } else if w.len() > 1 && w.starts_with('0') {
        (&w[1..], 8)
    } else {
        (w.as_str(), 10)
    };
    if digits.is_empty() {
        return None;
    }
    u128::from_str_radix(digits, radix).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_and_locations() {
        let text =
            "struct P @size(0x10) {\n  int32_t h @ 0x8; // c\n  /* x\n y */ char n[4];\n};\n#define X 1\n";
        let t = lex(text).unwrap();
        let toks: Vec<String> = t
            .iter()
            .map(|t| match &t.tok {
                Tok::Ident(s) => s.to_string(),
                Tok::Int(v) => format!("#{v}"),
                Tok::Punct(p) => p.to_string(),
                Tok::Other(o) => format!("?{o}"),
                Tok::Directive(d) => format!("!{d}"),
            })
            .collect();
        assert_eq!(
            toks.join(" "),
            "struct P @ size ( #16 ) { int32_t h @ #8 ; char n [ #4 ] ; } ; !#define X 1"
        );
        assert_eq!(t[8].loc, Loc { line: 2, column: 3 });
        let n = t.iter().find(|t| t.tok == Tok::Ident("n")).unwrap();
        assert_eq!(n.loc, Loc { line: 4, column: 12 });
    }

    #[test]
    fn literals() {
        assert_eq!(integer("0x1F"), Some(31));
        assert_eq!(integer("017"), Some(15));
        assert_eq!(integer("0"), Some(0));
        assert_eq!(integer("10ull"), Some(10));
        assert_eq!(integer("0b101"), Some(5));
        assert_eq!(integer("1'000"), Some(1000));
        assert_eq!(integer("1.5"), None);
        assert_eq!(integer("0x"), None);
    }

    #[test]
    fn unclosed_comment_and_bad_character() {
        assert_eq!(lex("int a; /* x").unwrap_err().0, Loc { line: 1, column: 8 });
        assert!(lex("int a\u{1};").is_err());
    }
}
