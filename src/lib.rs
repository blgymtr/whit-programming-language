pub mod ast;
pub mod cli;
pub mod interp;
pub mod ir;
pub mod lexer;
pub mod lower;
pub mod parser;
pub mod pe;
pub mod sema;
pub mod span;
pub mod token;
pub mod verify;
pub mod x64;

use crate::ir::IrModule;
use crate::span::{Diagnostic, Span};

/// Full frontend + semantic + IR lowering + verification pipeline.
///
/// IR rejected by the verifier is a compiler bug and is reported as `E0900`.
pub fn compile_to_ir(source: &str) -> Result<IrModule, Vec<Diagnostic>> {
    let tokens = lexer::lex(source)?;
    let program = parser::parse(&tokens)?;
    let checked = sema::check(&program)?;
    let ir = lower::lower(&program, &checked);
    verify::verify(&ir).map_err(|msg| {
        vec![Diagnostic::error(
            "E0900",
            format!("internal compiler error: invalid IR: {msg}"),
            Span::dummy(),
        )]
    })?;
    Ok(ir)
}
