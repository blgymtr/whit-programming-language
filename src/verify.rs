//! Structural IR verifier: checks the invariants documented in `ir`.

use crate::ir::IrModule;

/// Check the statically decidable invariants of `ir`: indices, single definition, dominance,
/// operand/argument/return types, constant ranges, slot and copy sizes, test and entry signatures.
/// The first violation is returned as a message. Initialization and pointer bounds are left to
/// `interp`, which checks them at run time.
///
/// `compile_to_ir` always runs this after lowering, so `interp` and `x64` may assume verified IR.
/// Tests that build IR by hand must call it themselves.
pub fn verify(_module: &IrModule) -> Result<(), String> {
    unimplemented!("verify::verify")
}
