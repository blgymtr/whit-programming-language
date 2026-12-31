//! IR -> x86-64 machine code (Win64 ABI). `pe` turns the result into an executable.

use crate::ir::IrModule;

/// The complete set of `kernel32.dll` functions generated code may import.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Import {
    ExitProcess,
    GetStdHandle,
    WriteFile,
    CreateFileW,
    CloseHandle,
    GetFileAttributesW,
    MultiByteToWideChar,
    GetConsoleOutputCP,
    SetConsoleOutputCP,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FixupTarget {
    /// Byte offset into `X64Object::rdata`.
    Rdata(u32),
    /// The import's 8-byte IAT entry (not the function itself), as in `call [rip + rel32]`.
    Import(Import),
}

/// A 4-byte little-endian `rel32` field in `X64Object::code` that `pe` fills in:
/// `rel32 = target_rva - (code_rva + code_offset + 4)`.
///
/// The field must be the last part of its instruction (no immediate after it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fixup {
    pub code_offset: u32,
    pub target: FixupTarget,
}

/// Unwind data for one function; becomes one `RUNTIME_FUNCTION` in `.pdata`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnwindFn {
    /// Offset of the first code byte.
    pub begin: u32,
    /// Offset just past the last code byte.
    pub end: u32,
    /// Encoded `UNWIND_INFO`; `pe` places it 4-byte aligned.
    pub unwind_info: Vec<u8>,
}

/// Assembled x86-64 machine code + relocation metadata ready for PE32+ emission.
///
/// Calls between functions in `code` are already resolved. `unwind` is sorted by `begin`
/// and its ranges do not overlap.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct X64Object {
    pub code: Vec<u8>,
    pub rdata: Vec<u8>,
    /// Offset in `code` of the process entry stub.
    pub entry_offset: u32,
    pub fixups: Vec<Fixup>,
    pub unwind: Vec<UnwindFn>,
}

/// Emit the entry stub and every function reachable from `module.entry`.
///
/// `module` must have passed `verify::verify`. Returns `Err` if `module.entry` is `None`.
/// Output is deterministic: the same module gives the same bytes.
pub fn emit_module(_module: &IrModule) -> Result<X64Object, String> {
    unimplemented!("x64::emit_module")
}
