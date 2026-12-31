//! Reference IR interpreter: the behavioral oracle native code is compared against.
//!
//! File effects act on the real file system, relative to the process working directory, through
//! the Win32 calls named in SPEC "File System Rule". Console output is captured, not printed.

use crate::ir::{FuncId, IrModule};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunOutcome {
    /// Process exit code, equal to what the native executable would return:
    /// the trap code if trapped, `0` for `Unit`, otherwise the low 32 bits of `raw_return`.
    /// `1` if `internal_error` is set.
    pub exit_code: u32,
    /// Full 64-bit return value; `0` for `Unit`, a trap or an internal error.
    pub raw_return: u64,
    /// Everything written before the program ended, including before a trap.
    pub stdout: String,
    pub stderr: String,
    /// `Some(code)` with a `trap::*` code, including `trap::STACK_OVERFLOW`.
    pub trapped: Option<u32>,
    /// A compiler bug seen at run time (uninitialized slot read, out-of-bounds or dead-frame
    /// access) or an invalid request (no entry, wrong argument count). Never silently ignored.
    pub internal_error: Option<String>,
}

/// Run `module.entry` with no arguments.
pub fn run_entry(_module: &IrModule) -> RunOutcome {
    unimplemented!("interp::run_entry")
}

/// Run one function with raw 64-bit arguments, one per `IrFunc::params` entry.
///
/// `Ptr` arguments can only be `0`: callers have no way to obtain interpreter addresses.
pub fn run_func(_module: &IrModule, _func_id: FuncId, _args: &[u64]) -> RunOutcome {
    unimplemented!("interp::run_func")
}
