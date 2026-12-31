//! PE32+ executable writer (Windows x86-64, console subsystem).

use crate::ir::IrModule;
use crate::x64::{self, X64Object};

/// Directly emit a standalone Windows x86-64 PE32+ executable from an IR module.
///
/// Same preconditions as `x64::emit_module`.
pub fn emit_windows_exe(module: &IrModule) -> Result<Vec<u8>, String> {
    emit_pe_from_object(&x64::emit_module(module)?)
}

/// Lay out sections, build the import/unwind/resource/relocation data and apply all fixups.
pub fn emit_pe_from_object(_object: &X64Object) -> Result<Vec<u8>, String> {
    unimplemented!("pe::emit_pe_from_object")
}
