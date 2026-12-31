use crate::ast::Program;
use crate::ir::IrModule;
use crate::sema::CheckedProgram;

/// Lower a checked program to IR that satisfies every invariant listed in `ir`.
pub fn lower(_program: &Program, _checked: &CheckedProgram) -> IrModule {
    unimplemented!("lower::lower")
}
