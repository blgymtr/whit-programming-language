//! Lexer for Whit M1 (v0.1).
//! Diagnostic range: E0001–E0049.

use crate::span::{Diagnostic, Span};
use crate::token::{Token, TokenKind};

pub fn lex(source: &str) -> Result<Vec<Token>, Vec<Diagnostic>> {
    let mut lexer = Lexer::new(source);
    lexer.run()
}

struct Lexer<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    tokens: Vec<Token>,
    diags: Vec<Diagnostic>,
}

impl<'a> Lexer<'a> {
    fn new(src: &'a str) -> Self {
        let mut pos = 0;
        // Ignore leading UTF-8 BOM (EF BB BF) while preserving real byte offsets.
        if src.as_bytes().starts_with(&[0xEF, 0xBB, 0xBF]) {
            pos = 3;
        }
        Self {
            src,
            bytes: src.as_bytes(),
            pos,
            tokens: Vec::new(),
            diags: Vec::new(),
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn peek_at(&self, delta: usize) -> Option<u8> {
        self.bytes.get(self.pos + delta).copied()
    }

    fn advance(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    fn run(&mut self) -> Result<Vec<Token>, Vec<Diagnostic>> {
        while let Some(b) = self.peek() {
            match b {
                b' ' | b'\t' => {
                    self.pos += 1;
                }
                b'\r' => {
                    let start = self.pos;
                    self.pos += 1;
                    if self.peek() == Some(b'\n') {
                        self.pos += 1;
                    }
                    self.tokens
                        .push(Token::new(TokenKind::Newline, Span::new(start, self.pos)));
                }
                b'\n' => {
                    let start = self.pos;
                    self.pos += 1;
                    self.tokens
                        .push(Token::new(TokenKind::Newline, Span::new(start, self.pos)));
                }
                b'/' if self.peek_at(1) == Some(b'/') => {
                    // Line comment: stop before \r or \n so newline token is emitted.
                    self.pos += 2;
                    while let Some(c) = self.peek() {
                        if c == b'\n' || c == b'\r' {
                            break;
                        }
                        self.pos += 1;
                    }
                }
                b'/' if self.peek_at(1) == Some(b'*') => {
                    self.lex_block_comment();
                }
                b'"' => {
                    self.lex_string();
                }
                b'0'..=b'9' => {
                    self.lex_number();
                }
                b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                    self.lex_ident_or_keyword();
                }
                _ => {
                    self.lex_punct_or_op();
                }
            }
        }

        let end = self.bytes.len();
        self.tokens
            .push(Token::new(TokenKind::Eof, Span::new(end, end)));

        if self.diags.is_empty() {
            Ok(std::mem::take(&mut self.tokens))
        } else {
            Err(std::mem::take(&mut self.diags))
        }
    }

    fn lex_block_comment(&mut self) {
        let start = self.pos;
        self.pos += 2; // consume /*
        let mut saw_newline = false;
        while self.pos < self.bytes.len() {
            if self.peek() == Some(b'*') && self.peek_at(1) == Some(b'/') {
                self.pos += 2;
                if saw_newline {
                    self.tokens
                        .push(Token::new(TokenKind::Newline, Span::new(start, self.pos)));
                }
                return;
            }
            if self.peek() == Some(b'\n') {
                saw_newline = true;
            }
            self.pos += 1;
        }
        self.diags.push(
            Diagnostic::error(
                "E0001",
                "unterminated block comment",
                Span::new(start, self.pos),
            )
            .with_hint("add closing `*/`"),
        );
    }

    fn lex_string(&mut self) {
        let start = self.pos;
        self.pos += 1; // opening '"'
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            match b {
                b'"' => {
                    self.pos += 1;
                    self.tokens.push(Token::new(
                        TokenKind::StrLit(out),
                        Span::new(start, self.pos),
                    ));
                    return;
                }
                b'\n' | b'\r' => {
                    self.diags.push(
                        Diagnostic::error(
                            "E0002",
                            "unterminated string literal",
                            Span::new(start, self.pos),
                        )
                        .with_hint("close the string with `\"` or use `\\n` for a newline"),
                    );
                    return;
                }
                b'\\' => {
                    let esc_start = self.pos;
                    self.pos += 1;
                    let Some(esc) = self.advance() else {
                        self.diags.push(Diagnostic::error(
                            "E0002",
                            "unterminated string literal",
                            Span::new(start, self.pos),
                        ));
                        return;
                    };
                    match esc {
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'\\' => out.push('\\'),
                        b'"' => out.push('"'),
                        b'0' => out.push('\0'),
                        _ => {
                            // Advance past full UTF-8 char if non-ASCII
                            let ch_end = self.next_char_boundary(esc_start + 1);
                            self.pos = ch_end;
                            self.diags.push(
                                Diagnostic::error(
                                    "E0003",
                                    format!(
                                        "unknown escape sequence `\\{}`",
                                        &self.src[esc_start + 1..ch_end]
                                    ),
                                    Span::new(esc_start, ch_end),
                                )
                                .with_hint("supported escapes are \\n, \\r, \\t, \\\\, \\\", \\0"),
                            );
                        }
                    }
                }
                _ => {
                    let ch = self.src[self.pos..].chars().next().unwrap();
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        self.diags.push(
            Diagnostic::error(
                "E0002",
                "unterminated string literal",
                Span::new(start, self.pos),
            )
            .with_hint("add a closing `\"`"),
        );
    }

    fn lex_number(&mut self) {
        let start = self.pos;
        let is_hex = self.peek() == Some(b'0')
            && matches!(self.peek_at(1), Some(b'x' | b'X'));

        let mut value: u64 = 0;
        let mut overflow = false;
        let mut digits = 0usize;

        if is_hex {
            self.pos += 2;
            while let Some(b) = self.peek() {
                if b == b'_' {
                    self.pos += 1;
                    continue;
                }
                let d = match b {
                    b'0'..=b'9' => (b - b'0') as u64,
                    b'a'..=b'f' => (b - b'a' + 10) as u64,
                    b'A'..=b'F' => (b - b'A' + 10) as u64,
                    _ => break,
                };
                digits += 1;
                self.pos += 1;
                if let Some(v) = value.checked_mul(16).and_then(|v| v.checked_add(d)) {
                    value = v;
                } else {
                    overflow = true;
                }
            }
            if digits == 0 {
                let bad_end = self.consume_ident_tail();
                self.diags.push(
                    Diagnostic::error(
                        "E0004",
                        "hexadecimal literal requires at least one hex digit",
                        Span::new(start, bad_end),
                    )
                    .with_hint("write digits 0-9 or a-f after `0x`"),
                );
                return;
            }
        } else {
            while let Some(b) = self.peek() {
                if b == b'_' {
                    self.pos += 1;
                    continue;
                }
                if !b.is_ascii_digit() {
                    break;
                }
                let d = (b - b'0') as u64;
                digits += 1;
                self.pos += 1;
                if let Some(v) = value.checked_mul(10).and_then(|v| v.checked_add(d)) {
                    value = v;
                } else {
                    overflow = true;
                }
            }
        }

        // Check for invalid trailing identifier characters like `123abc` or `0x1g`.
        if matches!(self.peek(), Some(b'a'..=b'z' | b'A'..=b'Z' | b'_')) {
            let bad_end = self.consume_ident_tail();
            self.diags.push(
                Diagnostic::error(
                    "E0005",
                    format!(
                        "invalid suffix on integer literal `{}`",
                        &self.src[start..bad_end]
                    ),
                    Span::new(start, bad_end),
                )
                .with_hint("Whit v0.1 integer literals do not use type suffixes; use a type annotation instead"),
            );
            return;
        }

        if overflow {
            self.diags.push(
                Diagnostic::error(
                    "E0006",
                    format!(
                        "integer literal `{}` exceeds u64::MAX (2^64 - 1)",
                        &self.src[start..self.pos]
                    ),
                    Span::new(start, self.pos),
                ),
            );
            return;
        }

        let _ = digits;
        self.tokens
            .push(Token::new(TokenKind::IntLit(value), Span::new(start, self.pos)));
    }

    fn consume_ident_tail(&mut self) -> usize {
        while matches!(
            self.peek(),
            Some(b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_')
        ) {
            self.pos += 1;
        }
        self.pos
    }

    fn lex_ident_or_keyword(&mut self) {
        let start = self.pos;
        self.pos += 1;
        while matches!(
            self.peek(),
            Some(b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_')
        ) {
            self.pos += 1;
        }
        let text = &self.src[start..self.pos];
        let kind = match text {
            "fn" => TokenKind::Fn,
            "struct" => TokenKind::Struct,
            "let" => TokenKind::Let,
            "mut" => TokenKind::Mut,
            "move" => TokenKind::Move,
            "if" => TokenKind::If,
            "else" => TokenKind::Else,
            "while" => TokenKind::While,
            "for" => TokenKind::For,
            "in" => TokenKind::In,
            "loop" => TokenKind::Loop,
            "break" => TokenKind::Break,
            "continue" => TokenKind::Continue,
            "return" => TokenKind::Return,
            "true" => TokenKind::True,
            "false" => TokenKind::False,
            "needs" => TokenKind::Needs,
            "test" => TokenKind::Test,
            "assert" => TokenKind::Assert,
            _ => TokenKind::Ident(text.to_string()),
        };
        self.tokens.push(Token::new(kind, Span::new(start, self.pos)));
    }

    fn lex_punct_or_op(&mut self) {
        let start = self.pos;
        let b0 = self.bytes[self.pos];
        let b1 = self.peek_at(1);

        let two = match (b0, b1) {
            (b'-', Some(b'>')) => Some(TokenKind::Arrow),
            (b'.', Some(b'.')) => Some(TokenKind::DotDot),
            (b'+', Some(b'=')) => Some(TokenKind::PlusEq),
            (b'-', Some(b'=')) => Some(TokenKind::MinusEq),
            (b'*', Some(b'=')) => Some(TokenKind::StarEq),
            (b'/', Some(b'=')) => Some(TokenKind::SlashEq),
            (b'%', Some(b'=')) => Some(TokenKind::PercentEq),
            (b'=', Some(b'=')) => Some(TokenKind::EqEq),
            (b'!', Some(b'=')) => Some(TokenKind::BangEq),
            (b'<', Some(b'=')) => Some(TokenKind::LtEq),
            (b'>', Some(b'=')) => Some(TokenKind::GtEq),
            (b'&', Some(b'&')) => Some(TokenKind::AmpAmp),
            (b'|', Some(b'|')) => Some(TokenKind::PipePipe),
            (b'<', Some(b'<')) => Some(TokenKind::Shl),
            (b'>', Some(b'>')) => Some(TokenKind::Shr),
            _ => None,
        };

        if let Some(kind) = two {
            self.pos += 2;
            self.tokens.push(Token::new(kind, Span::new(start, self.pos)));
            return;
        }

        let one = match b0 {
            b'(' => Some(TokenKind::LParen),
            b')' => Some(TokenKind::RParen),
            b'{' => Some(TokenKind::LBrace),
            b'}' => Some(TokenKind::RBrace),
            b',' => Some(TokenKind::Comma),
            b':' => Some(TokenKind::Colon),
            b';' => Some(TokenKind::Semi),
            b'.' => Some(TokenKind::Dot),
            b'@' => Some(TokenKind::At),
            b'+' => Some(TokenKind::Plus),
            b'-' => Some(TokenKind::Minus),
            b'*' => Some(TokenKind::Star),
            b'/' => Some(TokenKind::Slash),
            b'%' => Some(TokenKind::Percent),
            b'=' => Some(TokenKind::Eq),
            b'<' => Some(TokenKind::Lt),
            b'>' => Some(TokenKind::Gt),
            b'!' => Some(TokenKind::Bang),
            b'~' => Some(TokenKind::Tilde),
            b'&' => Some(TokenKind::Amp),
            b'|' => Some(TokenKind::Pipe),
            b'^' => Some(TokenKind::Caret),
            _ => None,
        };

        if let Some(kind) = one {
            self.pos += 1;
            self.tokens.push(Token::new(kind, Span::new(start, self.pos)));
            return;
        }

        let ch = self.src[self.pos..].chars().next().unwrap();
        self.pos += ch.len_utf8();
        self.diags.push(Diagnostic::error(
            "E0007",
            format!("unexpected character `{ch}`"),
            Span::new(start, self.pos),
        ));
    }

    fn next_char_boundary(&self, from: usize) -> usize {
        if from >= self.src.len() {
            return self.src.len();
        }
        let ch = self.src[from..].chars().next().unwrap();
        from + ch.len_utf8()
    }
}
