//! Recursive-descent + Pratt expression parser for Whit M1 (v0.1).
//! Diagnostic range: E0050–E0099.

use crate::ast::*;
use crate::span::{Diagnostic, Span};
use crate::token::{Token, TokenKind};

pub fn parse(tokens: &[Token]) -> Result<Program, Vec<Diagnostic>> {
    let mut p = Parser::new(tokens);
    p.parse_program()
}

const MAX_NEST_DEPTH: usize = 64;

struct Parser<'a> {
    tokens: &'a [Token],
    pos: usize,
    in_parens: bool,
    nest_depth: usize,
    diags: Vec<Diagnostic>,
}

impl<'a> Parser<'a> {
    fn new(tokens: &'a [Token]) -> Self {
        Self {
            tokens,
            pos: 0,
            in_parens: false,
            nest_depth: 0,
            diags: Vec::new(),
        }
    }

    fn enter_nesting(&mut self, span: Span) -> bool {
        if self.nest_depth >= MAX_NEST_DEPTH {
            self.diags.push(
                Diagnostic::error(
                    "E0095",
                    format!("nesting depth limit ({MAX_NEST_DEPTH}) exceeded"),
                    span,
                )
                .with_hint("simplify deeply nested blocks, parentheses, or unary operators"),
            );
            return false;
        }
        self.nest_depth += 1;
        true
    }

    fn leave_nesting(&mut self) {
        self.nest_depth = self.nest_depth.saturating_sub(1);
    }

    fn eof_span(&self) -> Span {
        self.tokens
            .last()
            .map(|t| t.span)
            .unwrap_or_else(Span::dummy)
    }

    fn cur(&self) -> &TokenKind {
        self.tokens
            .get(self.pos)
            .map(|t| &t.kind)
            .unwrap_or(&TokenKind::Eof)
    }

    fn cur_span(&self) -> Span {
        self.tokens
            .get(self.pos)
            .map(|t| t.span)
            .unwrap_or_else(|| self.eof_span())
    }

    /// Peek past any number of `Newline` tokens without advancing.
    fn peek_skip_newlines(&self) -> (&TokenKind, usize) {
        let mut i = self.pos;
        while let Some(t) = self.tokens.get(i) {
            if t.kind == TokenKind::Newline {
                i += 1;
            } else {
                return (&t.kind, i);
            }
        }
        (&TokenKind::Eof, i)
    }

    fn advance(&mut self) -> Token {
        if let Some(tok) = self.tokens.get(self.pos) {
            self.pos += 1;
            tok.clone()
        } else {
            Token::new(TokenKind::Eof, self.eof_span())
        }
    }

    fn skip_newlines(&mut self) {
        while *self.cur() == TokenKind::Newline {
            self.pos += 1;
        }
    }

    fn skip_newlines_and_semis(&mut self) {
        while matches!(self.cur(), TokenKind::Newline | TokenKind::Semi) {
            self.pos += 1;
        }
    }

    fn expect(&mut self, expected: &TokenKind, code: &'static str, msg: &str) -> Option<Span> {
        if self.cur() == expected {
            Some(self.advance().span)
        } else {
            self.diags
                .push(Diagnostic::error(code, msg, self.cur_span()));
            None
        }
    }

    fn expect_ident(&mut self, code: &'static str, msg: &str) -> Option<(String, Span)> {
        match self.cur().clone() {
            TokenKind::Ident(name) => {
                let sp = self.advance().span;
                Some((name, sp))
            }
            _ => {
                self.diags
                    .push(Diagnostic::error(code, msg, self.cur_span()));
                None
            }
        }
    }

    fn parse_program(&mut self) -> Result<Program, Vec<Diagnostic>> {
        let mut items = Vec::new();
        loop {
            self.skip_newlines_and_semis();
            if *self.cur() == TokenKind::Eof {
                break;
            }
            let start_pos = self.pos;
            match self.parse_item() {
                Some(item) => items.push(item),
                None => {
                    // Synchronize to the next likely top-level item.
                    if self.pos == start_pos {
                        self.advance();
                    }
                    self.sync_top_level();
                }
            }
        }
        if self.diags.is_empty() {
            Ok(Program { items })
        } else {
            Err(std::mem::take(&mut self.diags))
        }
    }

    fn sync_top_level(&mut self) {
        while !matches!(
            self.cur(),
            TokenKind::Fn | TokenKind::Struct | TokenKind::Test | TokenKind::At | TokenKind::Eof
        ) {
            self.advance();
        }
    }

    fn parse_item(&mut self) -> Option<Item> {
        match self.cur() {
            TokenKind::At | TokenKind::Struct => self.parse_struct_decl().map(Item::Struct),
            TokenKind::Fn => self.parse_fn_decl().map(Item::Fn),
            TokenKind::Test => self.parse_test_decl().map(Item::Test),
            _ => {
                self.diags.push(
                    Diagnostic::error(
                        "E0050",
                        format!("expected `fn`, `struct`, or `test`, found {:?}", self.cur()),
                        self.cur_span(),
                    )
                    .with_hint("top-level items must start with `fn`, `struct`, `@copy struct`, or `test`"),
                );
                None
            }
        }
    }

    fn parse_struct_decl(&mut self) -> Option<StructDecl> {
        let start = self.cur_span();
        let mut is_copy = false;
        if *self.cur() == TokenKind::At {
            let at_span = self.advance().span;
            let (attr, attr_span) =
                self.expect_ident("E0051", "expected attribute name after `@`")?;
            if attr != "copy" {
                self.diags.push(
                    Diagnostic::error(
                        "E0051",
                        format!("unknown attribute `@{attr}`"),
                        at_span.merge(attr_span),
                    )
                    .with_hint("only `@copy` is supported in Whit v0.1"),
                );
            } else {
                is_copy = true;
            }
            self.skip_newlines();
            if *self.cur() != TokenKind::Struct {
                self.diags.push(
                    Diagnostic::error(
                        "E0052",
                        "`@copy` attribute is only allowed before `struct`",
                        self.cur_span(),
                    ),
                );
                return None;
            }
        }

        self.expect(&TokenKind::Struct, "E0052", "expected `struct`")?;
        let (name, _) = self.expect_ident("E0053", "expected struct name")?;
        self.expect(&TokenKind::LBrace, "E0054", "expected `{` after struct name")?;

        let mut fields = Vec::new();
        self.skip_newlines();
        while !matches!(self.cur(), TokenKind::RBrace | TokenKind::Eof) {
            let (fname, fstart) =
                self.expect_ident("E0055", "expected field name in struct declaration")?;
            self.skip_newlines();
            self.expect(&TokenKind::Colon, "E0056", "expected `:` after field name")?;
            self.skip_newlines();
            let ty = self.parse_type_expr()?;
            let fspan = fstart.merge(ty.span);
            fields.push(FieldDecl {
                name: fname,
                ty,
                span: fspan,
            });
            self.skip_newlines();
            if *self.cur() == TokenKind::Comma {
                self.advance();
                self.skip_newlines();
            } else if *self.cur() != TokenKind::RBrace {
                self.diags.push(Diagnostic::error(
                    "E0057",
                    "expected `,` or `}` after struct field",
                    self.cur_span(),
                ));
                break;
            }
        }
        let end = self.expect(&TokenKind::RBrace, "E0058", "expected `}` to close struct")?;
        Some(StructDecl {
            name,
            is_copy,
            fields,
            span: start.merge(end),
        })
    }

    fn parse_fn_decl(&mut self) -> Option<FnDecl> {
        let start = self.expect(&TokenKind::Fn, "E0059", "expected `fn`")?;
        let (name, _) = self.expect_ident("E0060", "expected function name")?;
        self.expect(&TokenKind::LParen, "E0061", "expected `(` after function name")?;

        let mut params = Vec::new();
        self.skip_newlines();
        while !matches!(self.cur(), TokenKind::RParen | TokenKind::Eof) {
            let pstart = self.cur_span();
            let mode = match self.cur() {
                TokenKind::Mut => {
                    self.advance();
                    self.skip_newlines();
                    ParamMode::Mut
                }
                TokenKind::Move => {
                    self.advance();
                    self.skip_newlines();
                    ParamMode::Move
                }
                _ => ParamMode::Borrow,
            };
            let (pname, _) = self.expect_ident("E0062", "expected parameter name")?;
            self.skip_newlines();
            self.expect(&TokenKind::Colon, "E0063", "expected `:` after parameter name")?;
            self.skip_newlines();
            let ty = self.parse_type_expr()?;
            let pspan = pstart.merge(ty.span);
            params.push(Param {
                name: pname,
                mode,
                ty,
                span: pspan,
            });
            self.skip_newlines();
            if *self.cur() == TokenKind::Comma {
                self.advance();
                self.skip_newlines();
            } else if *self.cur() != TokenKind::RParen {
                self.diags.push(Diagnostic::error(
                    "E0064",
                    "expected `,` or `)` after parameter",
                    self.cur_span(),
                ));
                break;
            }
        }
        self.expect(&TokenKind::RParen, "E0065", "expected `)` after parameters")?;

        let ret_ty = if *self.cur() == TokenKind::Arrow {
            self.advance();
            Some(self.parse_type_expr()?)
        } else {
            None
        };

        let mut needs = Vec::new();
        if *self.cur() == TokenKind::Needs {
            self.advance();
            self.expect(&TokenKind::LBrace, "E0066", "expected `{` after `needs`")?;
            self.skip_newlines();
            while !matches!(self.cur(), TokenKind::RBrace | TokenKind::Eof) {
                let (cap, csp) =
                    self.expect_ident("E0067", "expected capability name in `needs`")?;
                needs.push((cap, csp));
                self.skip_newlines();
                if *self.cur() == TokenKind::Comma {
                    self.advance();
                    self.skip_newlines();
                } else if *self.cur() != TokenKind::RBrace {
                    self.diags.push(Diagnostic::error(
                        "E0068",
                        "expected `,` or `}` in `needs` list",
                        self.cur_span(),
                    ));
                    break;
                }
            }
            let close_span =
                self.expect(&TokenKind::RBrace, "E0069", "expected `}` to close `needs`")?;
            if needs.is_empty() {
                self.diags.push(
                    Diagnostic::error(
                        "E0067",
                        "expected at least one capability name in `needs`",
                        close_span,
                    )
                    .with_hint("remove the empty `needs {}` clause or list `Stdio`"),
                );
            }
        }

        // Block `{` must be on the same line as the function header per SPEC.
        let body = self.parse_block()?;
        let span = start.merge(body.span);
        Some(FnDecl {
            name,
            params,
            ret_ty,
            needs,
            body,
            span,
        })
    }

    fn parse_test_decl(&mut self) -> Option<TestDecl> {
        let start = self.expect(&TokenKind::Test, "E0070", "expected `test`")?;
        let name = match self.cur().clone() {
            TokenKind::StrLit(s) => {
                self.advance();
                s
            }
            _ => {
                self.diags.push(Diagnostic::error(
                    "E0071",
                    "expected string literal test name after `test`",
                    self.cur_span(),
                ));
                return None;
            }
        };
        let body = self.parse_block()?;
        let span = start.merge(body.span);
        Some(TestDecl { name, body, span })
    }

    fn parse_type_expr(&mut self) -> Option<TypeExpr> {
        match self.cur().clone() {
            TokenKind::Ident(name) => {
                let sp = self.advance().span;
                Some(TypeExpr { name, span: sp })
            }
            TokenKind::LParen => {
                let start = self.advance().span;
                self.skip_newlines();
                if *self.cur() == TokenKind::RParen {
                    let end = self.advance().span;
                    Some(TypeExpr {
                        name: "unit".to_string(),
                        span: start.merge(end),
                    })
                } else {
                    self.diags.push(Diagnostic::error(
                        "E0072",
                        "expected `)` for unit type `()`",
                        self.cur_span(),
                    ));
                    None
                }
            }
            _ => {
                self.diags.push(Diagnostic::error(
                    "E0073",
                    format!("expected type name, found {:?}", self.cur()),
                    self.cur_span(),
                ));
                None
            }
        }
    }

    fn parse_block(&mut self) -> Option<Block> {
        let start = self.expect(&TokenKind::LBrace, "E0074", "expected `{` to start block")?;
        if !self.enter_nesting(start) {
            return None;
        }
        let prev_in_parens = self.in_parens;
        self.in_parens = false;
        let mut stmts = Vec::new();
        let mut tail_expr: Option<Box<Expr>> = None;

        loop {
            self.skip_newlines_and_semis();
            if matches!(self.cur(), TokenKind::RBrace | TokenKind::Eof) {
                break;
            }
            let stmt_start_pos = self.pos;
            match self.parse_stmt_or_tail() {
                Some(ParsedItem::Stmt(stmt)) => {
                    stmts.push(*stmt);
                    if !self.consume_stmt_sep() {
                        self.sync_stmt();
                    }
                }
                Some(ParsedItem::Expr(expr)) => {
                    if *self.cur() == TokenKind::Semi {
                        let semi = self.advance().span;
                        let sp = expr.span.merge(semi);
                        stmts.push(Stmt::Expr { expr, span: sp });
                        continue;
                    }
                    // Look past newlines to see if `}` immediately follows.
                    let (next_non_nl, _) = self.peek_skip_newlines();
                    if *next_non_nl == TokenKind::RBrace {
                        tail_expr = Some(Box::new(expr));
                        self.skip_newlines();
                        break;
                    }
                    let sp = expr.span;
                    stmts.push(Stmt::Expr { expr, span: sp });
                    if !self.consume_stmt_sep() {
                        self.sync_stmt();
                    }
                }
                None => {
                    if self.pos == stmt_start_pos {
                        self.advance();
                    }
                    self.sync_stmt();
                }
            }
        }

        self.in_parens = prev_in_parens;
        self.leave_nesting();
        let end = self.expect(&TokenKind::RBrace, "E0075", "expected `}` to close block")?;
        Some(Block {
            stmts,
            tail_expr,
            span: start.merge(end),
        })
    }

    /// Consume statement separator (`Newline`, `;`, or imminent `}`) strictly per SPEC.
    fn consume_stmt_sep(&mut self) -> bool {
        match self.cur() {
            TokenKind::Newline | TokenKind::Semi => {
                self.advance();
                true
            }
            TokenKind::RBrace | TokenKind::Eof => true,
            _ => {
                self.diags.push(Diagnostic::error(
                    "E0076",
                    format!(
                        "expected newline, `;`, or `}}` after statement, found {:?}",
                        self.cur()
                    ),
                    self.cur_span(),
                ));
                false
            }
        }
    }

    fn sync_stmt(&mut self) {
        while !matches!(
            self.cur(),
            TokenKind::Newline | TokenKind::Semi | TokenKind::RBrace | TokenKind::Eof
        ) {
            self.advance();
        }
        if matches!(self.cur(), TokenKind::Newline | TokenKind::Semi) {
            self.advance();
        }
    }

    fn parse_stmt_or_tail(&mut self) -> Option<ParsedItem> {
        match self.cur() {
            TokenKind::Let => self.parse_let_stmt().map(|s| ParsedItem::Stmt(Box::new(s))),
            TokenKind::Return => self.parse_return_stmt().map(|s| ParsedItem::Stmt(Box::new(s))),
            TokenKind::While => self.parse_while_stmt().map(|s| ParsedItem::Stmt(Box::new(s))),
            TokenKind::For => self.parse_for_stmt().map(|s| ParsedItem::Stmt(Box::new(s))),
            TokenKind::Loop => self.parse_loop_stmt().map(|s| ParsedItem::Stmt(Box::new(s))),
            TokenKind::Break => {
                let sp = self.advance().span;
                Some(ParsedItem::Stmt(Box::new(Stmt::Break { span: sp })))
            }
            TokenKind::Continue => {
                let sp = self.advance().span;
                Some(ParsedItem::Stmt(Box::new(Stmt::Continue { span: sp })))
            }
            TokenKind::Assert => self.parse_assert_stmt().map(|s| ParsedItem::Stmt(Box::new(s))),
            _ => {
                let expr = self.parse_expr(true)?;
                // Check for assignment operator on the SAME line.
                if let Some(op) = self.match_assign_op() {
                    self.skip_newlines();
                    let rhs = self.parse_expr(true)?;
                    let span = expr.span.merge(rhs.span);
                    match expr_to_lvalue(&expr) {
                        Some(target) => Some(ParsedItem::Stmt(Box::new(Stmt::Assign {
                            target,
                            op,
                            value: rhs,
                            span,
                        }))),
                        None => {
                            self.diags.push(Diagnostic::error(
                                "E0077",
                                "invalid assignment target; expected variable or field access",
                                expr.span,
                            ));
                            None
                        }
                    }
                } else {
                    Some(ParsedItem::Expr(expr))
                }
            }
        }
    }

    fn match_assign_op(&mut self) -> Option<AssignOp> {
        let op = match self.cur() {
            TokenKind::Eq => AssignOp::Assign,
            TokenKind::PlusEq => AssignOp::AddAssign,
            TokenKind::MinusEq => AssignOp::SubAssign,
            TokenKind::StarEq => AssignOp::MulAssign,
            TokenKind::SlashEq => AssignOp::DivAssign,
            TokenKind::PercentEq => AssignOp::ModAssign,
            _ => return None,
        };
        self.advance();
        Some(op)
    }

    fn parse_let_stmt(&mut self) -> Option<Stmt> {
        let start = self.advance().span; // `let`
        let mutable = if *self.cur() == TokenKind::Mut {
            self.advance();
            true
        } else {
            false
        };
        let (name, _) = self.expect_ident("E0078", "expected variable name after `let`")?;
        let ty = if *self.cur() == TokenKind::Colon {
            self.advance();
            Some(self.parse_type_expr()?)
        } else {
            None
        };
        self.expect(&TokenKind::Eq, "E0079", "expected `=` in `let` binding")?;
        self.skip_newlines();
        let value = self.parse_expr(true)?;
        let span = start.merge(value.span);
        Some(Stmt::Let {
            name,
            mutable,
            ty,
            value,
            span,
        })
    }

    fn parse_return_stmt(&mut self) -> Option<Stmt> {
        let start = self.advance().span; // `return`
        if matches!(
            self.cur(),
            TokenKind::Newline | TokenKind::Semi | TokenKind::RBrace | TokenKind::Eof
        ) {
            Some(Stmt::Return {
                value: None,
                span: start,
            })
        } else {
            let expr = self.parse_expr(true)?;
            let span = start.merge(expr.span);
            Some(Stmt::Return {
                value: Some(expr),
                span,
            })
        }
    }

    fn parse_while_stmt(&mut self) -> Option<Stmt> {
        let start = self.advance().span; // `while`
        let cond = self.parse_expr(false)?;
        let body = self.parse_block()?;
        let span = start.merge(body.span);
        Some(Stmt::While { cond, body, span })
    }

    fn parse_for_stmt(&mut self) -> Option<Stmt> {
        let start = self.advance().span; // `for`
        let (var, _) = self.expect_ident("E0080", "expected loop variable name after `for`")?;
        self.expect(&TokenKind::In, "E0081", "expected `in` after `for` variable")?;
        let range_start = self.parse_expr(false)?;
        self.expect(&TokenKind::DotDot, "E0082", "expected `..` in `for` range")?;
        self.skip_newlines();
        let range_end = self.parse_expr(false)?;
        let body = self.parse_block()?;
        let span = start.merge(body.span);
        Some(Stmt::For {
            var,
            start: range_start,
            end: range_end,
            body,
            span,
        })
    }

    fn parse_loop_stmt(&mut self) -> Option<Stmt> {
        let start = self.advance().span; // `loop`
        let body = self.parse_block()?;
        let span = start.merge(body.span);
        Some(Stmt::Loop { body, span })
    }

    fn parse_assert_stmt(&mut self) -> Option<Stmt> {
        let start = self.advance().span; // `assert`
        let cond = self.parse_expr(true)?;
        let span = start.merge(cond.span);
        Some(Stmt::Assert { cond, span })
    }

    // ---- Expressions (Pratt parser) ----

    fn parse_expr(&mut self, allow_struct_lit: bool) -> Option<Expr> {
        self.parse_bp(1, allow_struct_lit)
    }

    fn parse_bp(&mut self, min_bp: u8, allow_struct_lit: bool) -> Option<Expr> {
        let mut lhs = self.parse_prefix(allow_struct_lit)?;

        loop {
            if self.in_parens {
                self.skip_newlines();
            }
            // Outside parentheses/arg lists/struct literals, do NOT skip newlines before binary ops.
            let Some((op, l_bp, r_bp, is_cmp)) = infix_op(self.cur()) else {
                break;
            };
            if l_bp < min_bp {
                break;
            }
            let op_span = self.advance().span;
            self.skip_newlines(); // Newlines skipped AFTER binary operator per SPEC.
            if !self.enter_nesting(op_span) {
                return None;
            }
            let rhs = self.parse_bp(r_bp, allow_struct_lit);
            self.leave_nesting();
            let rhs = rhs?;
            let span = lhs.span.merge(rhs.span);
            lhs = Expr::new(
                ExprKind::Binary {
                    op,
                    lhs: Box::new(lhs),
                    rhs: Box::new(rhs),
                },
                span,
            );

            // Comparisons are non-associative: reject `a < b < c`, `a == b != c`, etc.
            if is_cmp {
                if self.in_parens {
                    self.skip_newlines();
                }
                if let Some((_, _, _, true)) = infix_op(self.cur()) {
                    let err_span = self.cur_span();
                    self.diags.push(
                        Diagnostic::error(
                            "E0083",
                            "comparison operators cannot be chained",
                            err_span,
                        )
                        .with_hint("use `&&` or parentheses, e.g. `a < b && b < c`"),
                    );
                    // Consume the chained rhs to avoid cascading junk diagnostics.
                    let cmp_span = self.advance().span;
                    self.skip_newlines();
                    if self.enter_nesting(cmp_span) {
                        let _ = self.parse_bp(r_bp, allow_struct_lit);
                        self.leave_nesting();
                    }
                }
            }
        }

        Some(lhs)
    }

    fn parse_prefix(&mut self, allow_struct_lit: bool) -> Option<Expr> {
        let mut ops: Vec<(UnaryOp, Span)> = Vec::new();
        loop {
            let uop = match self.cur() {
                TokenKind::Minus => Some(UnaryOp::Neg),
                TokenKind::Bang => Some(UnaryOp::Not),
                TokenKind::Tilde => Some(UnaryOp::BitNot),
                _ => None,
            };
            let Some(op) = uop else { break };
            let start = self.advance().span;
            if !self.enter_nesting(start) {
                for _ in 0..ops.len() {
                    self.leave_nesting();
                }
                return None;
            }
            if self.in_parens {
                self.skip_newlines();
            }
            ops.push((op, start));
        }
        let primary = self.parse_primary(allow_struct_lit);
        let res = primary.and_then(|p| self.parse_postfix(p));
        for _ in 0..ops.len() {
            self.leave_nesting();
        }
        let mut expr = res?;
        for (op, start) in ops.into_iter().rev() {
            let span = start.merge(expr.span);
            expr = Expr::new(
                ExprKind::Unary {
                    op,
                    expr: Box::new(expr),
                },
                span,
            );
        }
        Some(expr)
    }

    fn parse_primary(&mut self, allow_struct_lit: bool) -> Option<Expr> {
        match self.cur().clone() {
            TokenKind::IntLit(v) => {
                let sp = self.advance().span;
                Some(Expr::new(ExprKind::IntLit(v), sp))
            }
            TokenKind::True => {
                let sp = self.advance().span;
                Some(Expr::new(ExprKind::BoolLit(true), sp))
            }
            TokenKind::False => {
                let sp = self.advance().span;
                Some(Expr::new(ExprKind::BoolLit(false), sp))
            }
            TokenKind::StrLit(s) => {
                let sp = self.advance().span;
                Some(Expr::new(ExprKind::StrLit(s), sp))
            }
            TokenKind::Ident(name) => {
                let sp = self.advance().span;
                if self.in_parens {
                    let (next_tok, next_idx) = self.peek_skip_newlines();
                    if *next_tok == TokenKind::LParen
                        || (allow_struct_lit && *next_tok == TokenKind::LBrace)
                    {
                        self.pos = next_idx;
                    }
                }
                if *self.cur() == TokenKind::LParen {
                    let (args, end) = self.parse_call_args()?;
                    Some(Expr::new(
                        ExprKind::Call { callee: name, args },
                        sp.merge(end),
                    ))
                } else if allow_struct_lit && *self.cur() == TokenKind::LBrace {
                    self.parse_struct_lit(name, sp)
                } else {
                    Some(Expr::new(ExprKind::Ident(name), sp))
                }
            }
            TokenKind::LParen => {
                let start = self.advance().span;
                if !self.enter_nesting(start) {
                    return None;
                }
                let prev = self.in_parens;
                self.in_parens = true;
                self.skip_newlines();
                if *self.cur() == TokenKind::RParen {
                    let end = self.advance().span;
                    self.in_parens = prev;
                    self.leave_nesting();
                    return Some(Expr::new(ExprKind::UnitLit, start.merge(end)));
                }
                // Inside parentheses, struct literals ARE allowed.
                let inner = self.parse_expr(true);
                self.skip_newlines();
                self.in_parens = prev;
                self.leave_nesting();
                let mut inner = inner?;
                let end = self.expect(&TokenKind::RParen, "E0084", "expected `)` after expression")?;
                inner.span = start.merge(end);
                Some(inner)
            }
            TokenKind::If => self.parse_if_expr(),
            TokenKind::LBrace => {
                let block = self.parse_block()?;
                let sp = block.span;
                Some(Expr::new(ExprKind::Block(block), sp))
            }
            _ => {
                self.diags.push(Diagnostic::error(
                    "E0085",
                    format!("expected expression, found {:?}", self.cur()),
                    self.cur_span(),
                ));
                None
            }
        }
    }

    fn parse_struct_lit(&mut self, name: String, name_span: Span) -> Option<Expr> {
        let open_span = self.expect(&TokenKind::LBrace, "E0086", "expected `{` in struct literal")?;
        if !self.enter_nesting(open_span) {
            return None;
        }
        let prev = self.in_parens;
        self.in_parens = true;
        let mut fields = Vec::new();
        self.skip_newlines();
        while !matches!(self.cur(), TokenKind::RBrace | TokenKind::Eof) {
            let Some((fname, fstart)) =
                self.expect_ident("E0087", "expected field name in struct literal") else {
                self.in_parens = prev;
                self.leave_nesting();
                return None;
            };
            self.skip_newlines();
            if self.expect(&TokenKind::Colon, "E0088", "expected `:` after field name").is_none() {
                self.in_parens = prev;
                self.leave_nesting();
                return None;
            }
            self.skip_newlines();
            let Some(val) = self.parse_expr(true) else {
                self.in_parens = prev;
                self.leave_nesting();
                return None;
            };
            let fspan = fstart.merge(val.span);
            fields.push((fname, val, fspan));
            self.skip_newlines();
            if *self.cur() == TokenKind::Comma {
                self.advance();
                self.skip_newlines();
            } else if *self.cur() != TokenKind::RBrace {
                self.diags.push(Diagnostic::error(
                    "E0089",
                    "expected `,` or `}` after struct literal field",
                    self.cur_span(),
                ));
                break;
            }
        }
        self.in_parens = prev;
        self.leave_nesting();
        let end = self.expect(&TokenKind::RBrace, "E0090", "expected `}` to close struct literal")?;
        Some(Expr::new(
            ExprKind::StructLit { name, fields },
            name_span.merge(end),
        ))
    }

    fn parse_if_expr(&mut self) -> Option<Expr> {
        let start = self.advance().span; // `if`
        if !self.enter_nesting(start) {
            return None;
        }
        if self.in_parens {
            self.skip_newlines();
        }
        let cond = match self.parse_expr(false) {
            Some(c) => c,
            None => {
                self.leave_nesting();
                return None;
            }
        };
        if self.in_parens {
            self.skip_newlines();
        }
        let then_branch = match self.parse_block() {
            Some(b) => b,
            None => {
                self.leave_nesting();
                return None;
            }
        };
        let mut end = then_branch.span;

        // `else` may appear on a new line after `}` per SPEC.
        let (next_tok, next_idx) = self.peek_skip_newlines();
        let else_branch = if *next_tok == TokenKind::Else {
            self.pos = next_idx + 1; // consume newlines + `else`
            if self.in_parens {
                self.skip_newlines();
            }
            if *self.cur() == TokenKind::If {
                let Some(elif) = self.parse_if_expr() else {
                    self.leave_nesting();
                    return None;
                };
                end = elif.span;
                Some(ElseBranch::ElseIf(Box::new(elif)))
            } else {
                let Some(eb) = self.parse_block() else {
                    self.leave_nesting();
                    return None;
                };
                end = eb.span;
                Some(ElseBranch::Block(eb))
            }
        } else {
            None
        };

        self.leave_nesting();
        Some(Expr::new(
            ExprKind::If {
                cond: Box::new(cond),
                then_branch,
                else_branch,
            },
            start.merge(end),
        ))
    }

    fn parse_postfix(&mut self, mut expr: Expr) -> Option<Expr> {
        loop {
            if self.in_parens {
                self.skip_newlines();
            }
            if *self.cur() != TokenKind::Dot {
                break;
            }
            self.advance();
            if self.in_parens {
                self.skip_newlines();
            }
            let (member, mspan) =
                self.expect_ident("E0091", "expected field or method name after `.`")?;
            if self.in_parens {
                let (next_tok, next_idx) = self.peek_skip_newlines();
                if *next_tok == TokenKind::LParen {
                    self.pos = next_idx;
                }
            }
            if *self.cur() == TokenKind::LParen {
                let (args, end) = self.parse_call_args()?;
                let span = expr.span.merge(end);
                expr = Expr::new(
                    ExprKind::MethodCall {
                        receiver: Box::new(expr),
                        method: member,
                        args,
                    },
                    span,
                );
            } else {
                let span = expr.span.merge(mspan);
                expr = Expr::new(
                    ExprKind::FieldAccess {
                        base: Box::new(expr),
                        field: member,
                    },
                    span,
                );
            }
        }
        Some(expr)
    }

    fn parse_call_args(&mut self) -> Option<(Vec<CallArg>, Span)> {
        let open_span = self.expect(&TokenKind::LParen, "E0092", "expected `(`")?;
        if !self.enter_nesting(open_span) {
            return None;
        }
        let prev = self.in_parens;
        self.in_parens = true;
        let mut args = Vec::new();
        self.skip_newlines();
        while !matches!(self.cur(), TokenKind::RParen | TokenKind::Eof) {
            let astart = self.cur_span();
            let mode = match self.cur() {
                TokenKind::Mut => {
                    self.advance();
                    self.skip_newlines();
                    ParamMode::Mut
                }
                TokenKind::Move => {
                    self.advance();
                    self.skip_newlines();
                    ParamMode::Move
                }
                _ => ParamMode::Borrow,
            };
            let Some(expr) = self.parse_expr(true) else {
                self.in_parens = prev;
                self.leave_nesting();
                return None;
            };
            let aspan = astart.merge(expr.span);
            args.push(CallArg {
                mode,
                expr,
                span: aspan,
            });
            self.skip_newlines();
            if *self.cur() == TokenKind::Comma {
                self.advance();
                self.skip_newlines();
            } else if *self.cur() != TokenKind::RParen {
                self.diags.push(Diagnostic::error(
                    "E0093",
                    "expected `,` or `)` after call argument",
                    self.cur_span(),
                ));
                break;
            }
        }
        self.in_parens = prev;
        self.leave_nesting();
        let end = self.expect(&TokenKind::RParen, "E0094", "expected `)` after call arguments")?;
        Some((args, end))
    }
}

enum ParsedItem {
    Stmt(Box<Stmt>),
    Expr(Expr),
}

fn expr_to_lvalue(expr: &Expr) -> Option<LValue> {
    let mut fields = Vec::new();
    let mut cur = expr;
    loop {
        match &cur.kind {
            ExprKind::Ident(name) => {
                fields.reverse();
                return Some(LValue {
                    root: name.clone(),
                    fields,
                    span: expr.span,
                });
            }
            ExprKind::FieldAccess { base, field } => {
                fields.push(field.clone());
                cur = base;
            }
            _ => return None,
        }
    }
}

/// Returns `(BinOp, left_bp, right_bp, is_comparison)`.
fn infix_op(tok: &TokenKind) -> Option<(BinOp, u8, u8, bool)> {
    match tok {
        TokenKind::PipePipe => Some((BinOp::Or, 1, 2, false)),
        TokenKind::AmpAmp => Some((BinOp::And, 3, 4, false)),
        TokenKind::EqEq => Some((BinOp::Eq, 5, 6, true)),
        TokenKind::BangEq => Some((BinOp::Ne, 5, 6, true)),
        TokenKind::Lt => Some((BinOp::Lt, 5, 6, true)),
        TokenKind::LtEq => Some((BinOp::Le, 5, 6, true)),
        TokenKind::Gt => Some((BinOp::Gt, 5, 6, true)),
        TokenKind::GtEq => Some((BinOp::Ge, 5, 6, true)),
        TokenKind::Pipe => Some((BinOp::BitOr, 7, 8, false)),
        TokenKind::Caret => Some((BinOp::BitXor, 9, 10, false)),
        TokenKind::Amp => Some((BinOp::BitAnd, 11, 12, false)),
        TokenKind::Shl => Some((BinOp::Shl, 13, 14, false)),
        TokenKind::Shr => Some((BinOp::Shr, 13, 14, false)),
        TokenKind::Plus => Some((BinOp::Add, 15, 16, false)),
        TokenKind::Minus => Some((BinOp::Sub, 15, 16, false)),
        TokenKind::Star => Some((BinOp::Mul, 17, 18, false)),
        TokenKind::Slash => Some((BinOp::Div, 17, 18, false)),
        TokenKind::Percent => Some((BinOp::Mod, 17, 18, false)),
        _ => None,
    }
}
