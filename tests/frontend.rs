//! Frontend (lexer + parser) unit tests for Whit M1 (v0.1).

use whit::ast::*;
use whit::lexer::lex;
use whit::parser::parse;
use whit::token::TokenKind;

fn parse_ok(src: &str) -> Program {
    let toks = lex(src).unwrap_or_else(|e| panic!("lex failed: {e:?}"));
    assert_eq!(toks.last().map(|t| &t.kind), Some(&TokenKind::Eof));
    parse(&toks).unwrap_or_else(|e| panic!("parse failed: {e:?}"))
}

#[test]
fn bom_and_crlf_handled_cleanly() {
    let src = "\u{FEFF}fn main() -> i64 {\r\n    let x = 42\r\n    x\r\n}\r\n";
    let prog = parse_ok(src);
    assert_eq!(prog.items.len(), 1);
    let Item::Fn(f) = &prog.items[0] else { panic!("expected fn") };
    assert_eq!(f.name, "main");
    assert_eq!(f.body.stmts.len(), 1);
    assert!(f.body.tail_expr.is_some());
}

#[test]
fn trailing_semicolon_clears_block_tail_expr() {
    let prog = parse_ok("fn f() {\n    1 + 2;\n}\n");
    let Item::Fn(f) = &prog.items[0] else { panic!() };
    assert!(f.body.tail_expr.is_none());
    assert_eq!(f.body.stmts.len(), 1);
}

#[test]
fn operator_precedence_all_levels() {
    let prog = parse_ok("fn f() -> bool {\n    a || b && c == d | e ^ f & g << h + i * -j\n}\n");
    let Item::Fn(f) = &prog.items[0] else { panic!() };
    let tail = f.body.tail_expr.as_ref().unwrap();
    // Top-level must be Or(a, And(b, Eq(c, BitOr(d, BitXor(e, BitAnd(f, Shl(g, Add(h, Mul(i, Neg(j))))))))))
    let ExprKind::Binary { op: BinOp::Or, rhs, .. } = &tail.kind else { panic!("expected Or") };
    let ExprKind::Binary { op: BinOp::And, rhs, .. } = &rhs.kind else { panic!("expected And") };
    let ExprKind::Binary { op: BinOp::Eq, rhs, .. } = &rhs.kind else { panic!("expected Eq") };
    let ExprKind::Binary { op: BinOp::BitOr, rhs, .. } = &rhs.kind else { panic!("expected BitOr") };
    let ExprKind::Binary { op: BinOp::BitXor, rhs, .. } = &rhs.kind else { panic!("expected BitXor") };
    let ExprKind::Binary { op: BinOp::BitAnd, rhs, .. } = &rhs.kind else { panic!("expected BitAnd") };
    let ExprKind::Binary { op: BinOp::Shl, rhs, .. } = &rhs.kind else { panic!("expected Shl") };
    let ExprKind::Binary { op: BinOp::Add, rhs, .. } = &rhs.kind else { panic!("expected Add") };
    let ExprKind::Binary { op: BinOp::Mul, rhs, .. } = &rhs.kind else { panic!("expected Mul") };
    assert!(matches!(rhs.kind, ExprKind::Unary { op: UnaryOp::Neg, .. }));
}

#[test]
fn chained_comparison_is_rejected() {
    let toks = lex("fn f() -> bool { a < b < c }").unwrap();
    let errs = parse(&toks).unwrap_err();
    assert!(errs.iter().any(|d| d.code == "E0083"));
}

#[test]
fn struct_literal_blocked_in_if_header_allowed_in_parens() {
    let prog = parse_ok(
        r#"
fn f(x: bool) -> i64 {
    if x {
        1
    }
    else if (P { a: 1 }).a == 1 {
        2
    } else {
        3
    }
}
"#,
    );
    let Item::Fn(f) = &prog.items[0] else { panic!() };
    let tail = f.body.tail_expr.as_ref().unwrap();
    let ExprKind::If { cond, else_branch, .. } = &tail.kind else { panic!() };
    assert!(matches!(cond.kind, ExprKind::Ident(ref s) if s == "x"));
    assert!(matches!(else_branch, Some(ElseBranch::ElseIf(_))));
}

#[test]
fn for_range_and_assert_precedence() {
    let prog = parse_ok(
        r#"
fn f() {
    for i in 0..10 {
        assert(i) < 10
    }
}
"#,
    );
    let Item::Fn(f) = &prog.items[0] else { panic!() };
    let Stmt::For { var, start, end, body, .. } = &f.body.stmts[0] else { panic!() };
    assert_eq!(var, "i");
    assert!(matches!(start.kind, ExprKind::IntLit(0)));
    assert!(matches!(end.kind, ExprKind::IntLit(10)));
    let Stmt::Assert { cond, .. } = &body.stmts[0] else { panic!() };
    assert!(matches!(cond.kind, ExprKind::Binary { op: BinOp::Lt, .. }));
}

#[test]
fn unit_type_and_expr_and_struct_copy_and_needs() {
    let prog = parse_ok(
        r#"
@copy
struct Pair {
    a: i64,
    b: u64,
}

fn work(mut p: Pair, move q: Pair) -> () needs { Stdio } {
    p.a += 1
    let u = ()
    let _ = bump(mut p, move q)
}

test "basic" {
    assert 1 + 1 == 2
}
"#,
    );
    assert_eq!(prog.items.len(), 3);
    let Item::Struct(s) = &prog.items[0] else { panic!() };
    assert!(s.is_copy);
    assert_eq!(s.fields.len(), 2);
    let Item::Fn(f) = &prog.items[1] else { panic!() };
    assert_eq!(f.ret_ty.as_ref().unwrap().name, "unit");
    assert_eq!(f.needs.len(), 1);
    assert_eq!(f.needs[0].0, "Stdio");
    let Item::Test(t) = &prog.items[2] else { panic!() };
    assert_eq!(t.name, "basic");
}

#[test]
fn i64_min_and_hex_and_string_escapes() {
    let prog = parse_ok(
        r#"
fn f() -> i64 {
    let a = -9223372036854775808
    let b: u64 = 0xff_ff
    let s = "ğüşİ\n\r\t\\\"\0"
    a
}
"#,
    );
    let Item::Fn(f) = &prog.items[0] else { panic!() };
    let Stmt::Let { value, .. } = &f.body.stmts[0] else { panic!() };
    let ExprKind::Unary { op: UnaryOp::Neg, expr } = &value.kind else { panic!() };
    assert!(matches!(expr.kind, ExprKind::IntLit(9223372036854775808)));
    let Stmt::Let { value: v2, .. } = &f.body.stmts[1] else { panic!() };
    assert!(matches!(v2.kind, ExprKind::IntLit(0xffff)));
    let Stmt::Let { value: v3, .. } = &f.body.stmts[2] else { panic!() };
    assert!(matches!(v3.kind, ExprKind::StrLit(ref s) if s == "ğüşİ\n\r\t\\\"\0"));
}

#[test]
fn line_continuation_rules() {
    // Newline after binary operator continues; newline before binary operator starts new statement.
    let prog = parse_ok(
        r#"
fn f() -> i64 {
    let x = 1 +
        2
    let y = (1
        + 2)
    let z = g(
        1
        + 2,
        {
            let k = 3
            k
        }
    )
    x
    -3
}
"#,
    );
    let Item::Fn(f) = &prog.items[0] else { panic!() };
    assert_eq!(f.body.stmts.len(), 4);
    assert!(matches!(
        f.body.tail_expr.as_ref().unwrap().kind,
        ExprKind::Unary { op: UnaryOp::Neg, .. }
    ));
}

#[test]
fn malformed_inputs_never_panic() {
    let bad = [
        "",
        "fn",
        "fn f(",
        "fn f(a:)",
        "struct { }",
        "@unknown struct A {}",
        "let x = 1",
        "fn f() { \"unterminated",
        "fn f() { /* unterminated",
        "fn f() { 0x }",
        "fn f() { 123abc }",
        "fn f() { 99999999999999999999999999999 }",
        "fn f() { 1 + 2 = 3 }",
        "fn f() { if { } }",
        "fn f() { a. }",
        "fn f() { (1 + 2 }",
        "fn f() { $$$ }",
    ];
    for src in bad {
        if let Ok(toks) = lex(src) {
            let _ = parse(&toks);
        }
    }
}

#[test]
fn spec_m3_grammar_conformance() {
    // 1. Empty `needs {}` must be rejected per SPEC (`Ident` required).
    let toks = lex("fn main() needs {} {}").unwrap();
    let errs = parse(&toks).unwrap_err();
    assert!(errs.iter().any(|d| d.code == "E0067"));

    // 2. Newline after `mut` inside parameter list must be accepted.
    let prog = parse_ok("fn f(mut\n    x: i64) {\n    x = 1\n}\n");
    assert_eq!(prog.items.len(), 1);

    // 3. Newline after unary `!` inside parens must be accepted.
    let prog2 = parse_ok("fn main() -> bool {\n    let x = (!\n        false)\n    x\n}\n");
    assert_eq!(prog2.items.len(), 1);

    // 4. Same-line statement after `}` without `;` or newline must be rejected per SPEC.
    let toks4 = lex("fn main() { if true {} let x = 1 }").unwrap();
    let errs4 = parse(&toks4).unwrap_err();
    assert!(errs4.iter().any(|d| d.code == "E0076"));
}

#[test]
fn deep_5000_binary_chain_parses_and_drops_cleanly() {
    let mut src = String::from("fn main() -> i64 {\n    1");
    for _ in 1..5000 {
        src.push_str(" + 1");
    }
    src.push_str("\n}\n");
    let prog = parse_ok(&src);
    assert_eq!(prog.items.len(), 1);
}

#[test]
fn excessive_paren_nesting_reports_e0095() {
    let mut src = String::from("fn main() -> i64 { ");
    for _ in 0..400 {
        src.push('(');
    }
    src.push('1');
    for _ in 0..400 {
        src.push(')');
    }
    src.push_str(" }");
    let toks = lex(&src).unwrap();
    let errs = parse(&toks).unwrap_err();
    assert!(errs.iter().any(|d| d.code == "E0095"));
}

#[test]
fn spec_m3_r_parens_newline_before_call_method_and_struct_lit() {
    let prog = parse_ok(
        r#"
struct P { a: i64 }
fn f() -> i64 { 1 }
fn main(io: Stdio) {
    let a = (f
        ())
    let b = (P
        { a: 1 })
    (io.println
        ("hi"))
}
"#,
    );
    assert_eq!(prog.items.len(), 3);
}

#[test]
fn h1_r_mixed_unary_and_parens_hits_unified_depth_limit() {
    let mut expr = String::new();
    for _ in 0..24 {
        for _ in 0..64 {
            expr.push('-');
        }
        expr.push('(');
    }
    expr.push('1');
    for _ in 0..24 {
        expr.push(')');
    }
    let src = format!("fn main() -> i64 {{ {expr} }}");
    let toks = lex(&src).unwrap();
    let errs = parse(&toks).unwrap_err();
    assert!(errs.iter().any(|d| d.code == "E0095"));
}

#[test]
fn spec_m3_r2_parens_newline_after_if() {
    let prog = parse_ok(
        r#"
fn main() -> i64 {
    let a = (if
        true
        { 1 }
        else
        { 2 })
    let b = (if
        false { 1 } else
        if
        true
        { 2 }
        else
        { 3 })
    a + b
}
"#,
    );
    assert_eq!(prog.items.len(), 1);

    // Outside parentheses, a block's `{` must stay on the same line as its header.
    let bad = "fn main() -> i64 {\n    if true\n    { 1 } else { 2 }\n}\n";
    let toks = lex(bad).unwrap();
    assert!(parse(&toks).is_err());
}
