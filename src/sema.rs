use crate::ast::Program;
use crate::span::Diagnostic;

/// Output of semantic analysis consumed by `lower::lower`.
#[derive(Debug, Default)]
pub struct CheckedProgram {
    // Populated by semantic analysis implementation.
}

pub fn check(_program: &Program) -> Result<CheckedProgram, Vec<Diagnostic>> {
    unimplemented!("sema::check")
}
