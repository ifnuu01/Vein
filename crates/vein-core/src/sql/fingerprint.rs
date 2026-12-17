//! Token-based PostgreSQL SQL fingerprinting with deterministic fallback.

use super::{SqlDialect, sha256_hex};
use serde::{Deserialize, Serialize};
use sqlparser::dialect::{Dialect, MySqlDialect, PostgreSqlDialect};
use sqlparser::tokenizer::{Token, Tokenizer, Whitespace};

/// Normalized SQL pattern and deterministic SHA-256 hex fingerprint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SqlFingerprint {
    pub normalized: String,
    pub hash: String,
}

/// Computes a stable normalized SQL pattern and SHA-256 hex fingerprint using
/// the `sqlparser` PostgreSQL tokenizer.
///
/// Always succeeds and returns a deterministic fingerprint even when AST
/// parsing or tokenization fails.
#[must_use]
pub fn fingerprint_sql(sql: &str) -> SqlFingerprint {
    fingerprint_sql_for_dialect(sql, SqlDialect::Postgres)
}

/// Computes a stable normalized SQL pattern and SHA-256 hex fingerprint using
/// the requested `sqlparser` dialect tokenizer.
#[must_use]
pub fn fingerprint_sql_for_dialect(sql: &str, dialect: SqlDialect) -> SqlFingerprint {
    fingerprint_sql_with_literals_for_dialect(sql, dialect).0
}

/// Computes [`SqlFingerprint`] and reports whether the raw SQL contained any
/// non-placeholder numeric or string literal tokens prior to normalization.
#[must_use]
pub(super) fn fingerprint_sql_with_literals_for_dialect(
    sql: &str,
    dialect: SqlDialect,
) -> (SqlFingerprint, bool) {
    let pg = PostgreSqlDialect {};
    let mysql = MySqlDialect {};
    let dialect_ref: &dyn Dialect = match dialect {
        SqlDialect::Postgres => &pg,
        SqlDialect::Mysql => &mysql,
    };
    let (normalized, has_raw_literals) = match Tokenizer::new(dialect_ref, sql).tokenize() {
        Ok(tokens) => (
            normalize_tokens(&tokens, dialect),
            tokens_contain_raw_literal(&tokens, dialect),
        ),
        Err(_) => (normalize_fallback(sql), true),
    };
    let hash = sha256_hex(normalized.as_bytes());
    (SqlFingerprint { normalized, hash }, has_raw_literals)
}

fn tokens_contain_raw_literal(tokens: &[Token], dialect: SqlDialect) -> bool {
    tokens.iter().any(|token| {
        if dialect == SqlDialect::Mysql && matches!(token, Token::DoubleQuotedString(_)) {
            return true;
        }
        matches!(
            token,
            Token::Number(_, _)
                | Token::SingleQuotedString(_)
                | Token::DollarQuotedString(_)
                | Token::SingleQuotedByteStringLiteral(_)
                | Token::DoubleQuotedByteStringLiteral(_)
                | Token::TripleSingleQuotedString(_)
                | Token::TripleDoubleQuotedString(_)
                | Token::TripleSingleQuotedByteStringLiteral(_)
                | Token::TripleDoubleQuotedByteStringLiteral(_)
                | Token::SingleQuotedRawStringLiteral(_)
                | Token::DoubleQuotedRawStringLiteral(_)
                | Token::TripleSingleQuotedRawStringLiteral(_)
                | Token::TripleDoubleQuotedRawStringLiteral(_)
                | Token::NationalStringLiteral(_)
                | Token::QuoteDelimitedStringLiteral(_)
                | Token::NationalQuoteDelimitedStringLiteral(_)
                | Token::EscapedStringLiteral(_)
                | Token::UnicodeStringLiteral(_)
                | Token::HexStringLiteral(_)
        )
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum NormToken {
    Word { text: String, quoted: bool },
    Placeholder,
    InListCollapsed,
    LParen,
    RParen,
    Comma,
    Period,
    SemiColon,
    DoubleColon,
    Op(String),
}

fn normalize_tokens(tokens: &[Token], dialect: SqlDialect) -> String {
    let mut raw: Vec<NormToken> = Vec::with_capacity(tokens.len());

    for token in tokens {
        push_normalized_token(token, dialect, &mut raw);
    }

    while matches!(raw.last(), Some(NormToken::SemiColon)) {
        raw.pop();
    }

    let collapsed = collapse_in_lists(&raw);
    render_norm_tokens(&collapsed)
}

fn push_normalized_token(token: &Token, dialect: SqlDialect, raw: &mut Vec<NormToken>) {
    match token {
        Token::Whitespace(
            Whitespace::Space
            | Whitespace::Newline
            | Whitespace::Tab
            | Whitespace::SingleLineComment { .. }
            | Whitespace::MultiLineComment(_),
        )
        | Token::EOF => {}
        Token::Word(w) => {
            if let Some(quote) = w.quote_style {
                let text = match quote {
                    '"' => format!("\"{}\"", w.value.replace('"', "\"\"")),
                    other => format!("{other}{}{other}", w.value),
                };
                raw.push(NormToken::Word { text, quoted: true });
            } else {
                raw.push(NormToken::Word {
                    text: w.value.to_ascii_lowercase(),
                    quoted: false,
                });
            }
        }
        Token::Number(_, _) => {
            if is_unary_sign(raw) {
                raw.pop();
            }
            raw.push(NormToken::Placeholder);
        }
        Token::SingleQuotedString(_)
        | Token::DollarQuotedString(_)
        | Token::SingleQuotedByteStringLiteral(_)
        | Token::DoubleQuotedByteStringLiteral(_)
        | Token::TripleSingleQuotedString(_)
        | Token::TripleDoubleQuotedString(_)
        | Token::TripleSingleQuotedByteStringLiteral(_)
        | Token::TripleDoubleQuotedByteStringLiteral(_)
        | Token::SingleQuotedRawStringLiteral(_)
        | Token::DoubleQuotedRawStringLiteral(_)
        | Token::TripleSingleQuotedRawStringLiteral(_)
        | Token::TripleDoubleQuotedRawStringLiteral(_)
        | Token::NationalStringLiteral(_)
        | Token::QuoteDelimitedStringLiteral(_)
        | Token::NationalQuoteDelimitedStringLiteral(_)
        | Token::EscapedStringLiteral(_)
        | Token::UnicodeStringLiteral(_)
        | Token::HexStringLiteral(_)
        | Token::Placeholder(_) => raw.push(NormToken::Placeholder),
        Token::DoubleQuotedString(s) => {
            if dialect == SqlDialect::Mysql {
                raw.push(NormToken::Placeholder);
            } else {
                raw.push(NormToken::Word {
                    text: format!("\"{}\"", s.replace('"', "\"\"")),
                    quoted: true,
                });
            }
        }
        Token::LParen => raw.push(NormToken::LParen),
        Token::RParen => raw.push(NormToken::RParen),
        Token::Comma => raw.push(NormToken::Comma),
        Token::Period => raw.push(NormToken::Period),
        Token::SemiColon => raw.push(NormToken::SemiColon),
        Token::DoubleColon => raw.push(NormToken::DoubleColon),
        other => raw.push(NormToken::Op(other.to_string())),
    }
}

fn is_unary_sign(prev: &[NormToken]) -> bool {
    let Some(NormToken::Op(op)) = prev.last() else {
        return false;
    };
    if op != "-" && op != "+" {
        return false;
    }
    match prev.len().checked_sub(2).and_then(|i| prev.get(i)) {
        None => true,
        Some(NormToken::LParen | NormToken::Comma | NormToken::Op(_) | NormToken::SemiColon) => {
            true
        }
        Some(NormToken::Word {
            text,
            quoted: false,
        }) => matches!(
            text.as_str(),
            "select"
                | "where"
                | "and"
                | "or"
                | "not"
                | "values"
                | "set"
                | "return"
                | "returning"
                | "limit"
                | "offset"
                | "between"
                | "case"
                | "when"
                | "then"
                | "else"
                | "having"
                | "on"
        ),
        Some(
            NormToken::Word { quoted: true, .. }
            | NormToken::Placeholder
            | NormToken::InListCollapsed
            | NormToken::RParen
            | NormToken::Period
            | NormToken::DoubleColon,
        ) => false,
    }
}

fn collapse_in_lists(tokens: &[NormToken]) -> Vec<NormToken> {
    let mut out = Vec::with_capacity(tokens.len());
    let mut i = 0;

    while i < tokens.len() {
        let is_in_keyword = matches!(
            &tokens[i],
            NormToken::Word { text, quoted: false } if text == "in"
        );
        if is_in_keyword
            && tokens.get(i + 1) == Some(&NormToken::LParen)
            && let Some(end_paren) = match_placeholder_list(tokens, i + 1)
        {
            out.push(tokens[i].clone());
            out.push(NormToken::InListCollapsed);
            i = end_paren + 1;
            continue;
        }
        out.push(tokens[i].clone());
        i += 1;
    }

    out
}

/// Matches `(?, ?, ...)` starting at `lparen_idx` (≥ 1 `?`) and returns the `RParen` index.
fn match_placeholder_list(tokens: &[NormToken], lparen_idx: usize) -> Option<usize> {
    let mut idx = lparen_idx + 1;
    if tokens.get(idx) != Some(&NormToken::Placeholder) {
        return None;
    }
    idx += 1;
    loop {
        match tokens.get(idx)? {
            NormToken::RParen => return Some(idx),
            NormToken::Comma => {
                idx += 1;
                if tokens.get(idx) != Some(&NormToken::Placeholder) {
                    return None;
                }
                idx += 1;
            }
            NormToken::Word { .. }
            | NormToken::Placeholder
            | NormToken::InListCollapsed
            | NormToken::LParen
            | NormToken::Period
            | NormToken::SemiColon
            | NormToken::DoubleColon
            | NormToken::Op(_) => return None,
        }
    }
}

fn render_norm_tokens(tokens: &[NormToken]) -> String {
    let mut out = String::new();
    let mut prev: Option<&NormToken> = None;

    for tok in tokens {
        if let Some(p) = prev
            && needs_space(p, tok)
        {
            out.push(' ');
        }
        match tok {
            NormToken::Word { text, .. } => out.push_str(text),
            NormToken::Placeholder => out.push('?'),
            NormToken::InListCollapsed => out.push_str("(?+)"),
            NormToken::LParen => out.push('('),
            NormToken::RParen => out.push(')'),
            NormToken::Comma => out.push(','),
            NormToken::Period => out.push('.'),
            NormToken::SemiColon => out.push(';'),
            NormToken::DoubleColon => out.push_str("::"),
            NormToken::Op(s) => out.push_str(s),
        }
        prev = Some(tok);
    }

    out
}

fn needs_space(prev: &NormToken, next: &NormToken) -> bool {
    if matches!(
        prev,
        NormToken::LParen | NormToken::Period | NormToken::DoubleColon
    ) {
        return false;
    }
    if matches!(
        next,
        NormToken::RParen
            | NormToken::Comma
            | NormToken::Period
            | NormToken::SemiColon
            | NormToken::DoubleColon
    ) {
        return false;
    }
    if matches!(next, NormToken::LParen)
        && let NormToken::Word { text, quoted } = prev
        && !quoted
        && !matches!(
            text.as_str(),
            "in" | "values"
                | "and"
                | "or"
                | "not"
                | "where"
                | "as"
                | "using"
                | "on"
                | "exists"
                | "set"
                | "from"
                | "join"
                | "into"
                | "select"
                | "return"
                | "returning"
                | "case"
                | "when"
                | "then"
                | "else"
        )
    {
        return false;
    }
    true
}

/// Deterministic fallback normalizer when `sqlparser` tokenization itself fails
/// (e.g., unterminated string literal or vendor extension syntax).
fn normalize_fallback(sql: &str) -> String {
    let bytes = sql.as_bytes();
    let mut out = String::with_capacity(sql.len());
    let mut i = 0;
    let mut last_was_space = true;

    while i < bytes.len() {
        let ch = bytes[i];
        if ch == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i = skip_block_comment(bytes, i + 2);
            continue;
        }
        if ch == b'-' && bytes.get(i + 1) == Some(&b'-') {
            i = skip_line_comment(bytes, i + 2);
            continue;
        }
        if ch == b'\'' {
            i = skip_single_quoted(bytes, i + 1);
            out.push('?');
            last_was_space = false;
            continue;
        }
        if ch == b'"' {
            i = copy_double_quoted(bytes, i, &mut out);
            last_was_space = false;
            continue;
        }
        if ch == b'$' && bytes.get(i + 1).is_some_and(u8::is_ascii_digit) {
            i = skip_digits(bytes, i + 1);
            out.push('?');
            last_was_space = false;
            continue;
        }
        if ch.is_ascii_digit()
            && (last_was_space || out.ends_with(['(', ',', '=', '>', '<', '+', '-', '*', '/']))
        {
            i = skip_number(bytes, i);
            out.push('?');
            last_was_space = false;
            continue;
        }
        if ch.is_ascii_whitespace() {
            if !last_was_space {
                out.push(' ');
                last_was_space = true;
            }
            i += 1;
            continue;
        }
        out.push(char::from(ch).to_ascii_lowercase());
        last_was_space = false;
        i += 1;
    }

    out.trim().trim_end_matches(';').trim().to_owned()
}

fn skip_block_comment(bytes: &[u8], mut i: usize) -> usize {
    while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
        i += 1;
    }
    (i + 2).min(bytes.len())
}

fn skip_line_comment(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i] != b'\n' {
        i += 1;
    }
    i
}

fn skip_single_quoted(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() {
        if bytes[i] != b'\'' {
            i += 1;
            continue;
        }
        if bytes.get(i + 1) == Some(&b'\'') {
            i += 2;
            continue;
        }
        return i + 1;
    }
    i
}

fn copy_double_quoted(bytes: &[u8], mut i: usize, out: &mut String) -> usize {
    out.push('"');
    i += 1;
    while i < bytes.len() {
        let c = char::from(bytes[i]);
        out.push(c);
        i += 1;
        if c != '"' {
            continue;
        }
        if bytes.get(i) == Some(&b'"') {
            out.push('"');
            i += 1;
            continue;
        }
        break;
    }
    i
}

fn skip_digits(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    i
}

fn skip_number(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
        i += 1;
    }
    i
}
