//! Shared Typed CFG/SSA Intermediate Representation for Whit M1 (v0.1).
//!
//! Frozen contract across `lower`, `verify`, `interp`, `x64` and `pe`. Language-level semantics
//! (traps, evaluation order, file system rule) are in SPEC.md.
//!
//! # Values
//! 1. Every register `Reg(u32)` holds one 64-bit scalar (`I64`, `U64`, `Bool`, `Ptr`; never `Unit`).
//!    A `Bool` is always exactly 0 or 1.
//! 2. Each register has exactly one defining instruction (or is a parameter), and that definition
//!    dominates every use. There are no phi nodes: values that merge at a join, and values that
//!    change across loop iterations, go through a slot.
//! 3. Locals live in 8-byte-aligned stack slots. Slots start uninitialized; reading a word before
//!    it is written is a compiler bug, which `interp` reports as an internal error.
//!
//! # Memory layout
//! 4. `i64`, `u64`, `bool`, `Stdio`: 8 bytes. `str`, `Fs`, `FsRead`: pointer at offset 0, length at
//!    offset 8. Structs: fields inline, in declaration order, without extra padding.
//! 5. An empty struct occupies 8 bytes (so every slot is non-empty); `lower` stores 0 into that word.
//!
//! # Calling convention (IR level)
//! 6. `i64`, `u64`, `bool` passed by borrow or `move`: by value, as `I64`, `U64`, `Bool`. `Stdio` is
//!    an opaque `U64` with value 0.
//! 7. Every `mut T` parameter, whatever `T` is: `Ptr` to the caller's storage.
//! 8. `str`, `Fs`, `FsRead` and structs passed by borrow or `move`: `Ptr`. The callee must not
//!    write through it.
//! 9. A function returning one of those larger types has `ret_ty = Unit` and takes a hidden result
//!    pointer as `Reg(0)` (`params[0] = Ptr`); source parameters follow from `Reg(1)`. The caller
//!    always passes a fresh temporary slot and then uses `MemCopy`, so `x = f(x)` is safe.
//! 10. There are no `Unit` parameters, and no `Unit` fields.
//!
//! # Structure
//! 11. `FuncId`, `BlockId`, `Slot` and `StrId` are indices: `funcs[i].id == FuncId(i)`,
//!     `blocks[i].id == BlockId(i)`, `slots[i].id == Slot(i)`.
//! 12. Execution starts at `blocks[0]`, so every function has at least one block. Unreachable
//!     blocks are allowed; rule 2's dominance requirement applies to reachable blocks only.
//! 13. `needs { Stdio }` leaves no trace in the IR: it is checked by `sema` and adds no parameter.

use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FuncId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BlockId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Reg(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Slot(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct StrId(pub u32);

/// Scalar IR register types (all occupy 8 bytes in memory/registers except `Unit` = 0 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScalarTy {
    Unit,
    I64,
    U64,
    Bool,
    Ptr,
}

/// Well-known runtime trap codes (shared by `interp` and `x64`/`pe`).
pub mod trap {
    /// Division or remainder by zero, or signed `i64::MIN / -1` / `i64::MIN % -1`.
    pub const DIV_ERROR: u32 = 101;
    /// Runtime `assert` failure.
    pub const ASSERT_FAILED: u32 = 102;
    /// Capability scope escape (`..`, `:`, leading `\` or `/` under a non-empty prefix), or an
    /// empty prefix passed to `read_only`.
    pub const CAP_SCOPE_VIOLATION: u32 = 103;
    /// Call-stack exhaustion (`STATUS_STACK_OVERFLOW`). Raised by the engine or the OS, never by
    /// `IrTerm::Trap`.
    pub const STACK_OVERFLOW: u32 = 0xC000_00FD;
}

/// A stack slot declared in an IR function frame. Its address is only valid during that call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotDecl {
    /// Equal to this slot's index in `IrFunc::slots`.
    pub id: Slot,
    /// Always a non-zero multiple of 8 bytes.
    pub size_bytes: u32,
    pub debug_name: String,
}

/// Both operands have the same type and the result has that type, except that comparisons produce
/// `Bool` and a shift count may be `I64` or `U64` whatever the left operand is.
/// `S*`/`AShr` take `I64`, `U*`/`LShr` take `U64`; `Eq`/`Ne` also accept `Bool`; the rest take
/// `I64` or `U64`. `Ptr` operands are never allowed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IrBinOp {
    // Wrapping 64-bit arithmetic (identical for I64 and U64)
    Add,
    Sub,
    Mul,
    // Trapping division / remainder (trap 101 on div-by-0 or i64::MIN / -1)
    SDiv,
    UDiv,
    SRem,
    URem,
    // Bitwise
    BitAnd,
    BitOr,
    BitXor,
    Shl,
    AShr, // arithmetic shift right (i64), count masked & 63
    LShr, // logical shift right (u64), count masked & 63
    // Comparisons (produce Bool: 0 or 1)
    Eq,
    Ne,
    SLt,
    SLe,
    SGt,
    SGe,
    ULt,
    ULe,
    UGt,
    UGe,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IrUnaryOp {
    Neg,     // I64: wrapping two's-complement negation
    BoolNot, // Bool: 0 -> 1, 1 -> 0
    BitNot,  // I64 or U64: bitwise complement
}

/// Built-in effect / OS runtime operations.
///
/// `*_ptr` operands are `Ptr`, `*_len` operands are `U64` byte counts. With length 0 the pointer is
/// never read and may be 0. Failed console writes are ignored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EffectOp {
    /// Write UTF-8 bytes `(ptr, len)` to stdout (or stderr if `stderr == true`), optionally appending `\n`.
    PrintStr {
        ptr: Reg,
        len: Reg,
        stderr: bool,
        newline: bool,
    },
    /// Format signed `i64` as decimal and write to stdout.
    PrintI64 {
        val: Reg,
        newline: bool,
    },
    /// Format unsigned `u64` as decimal and write to stdout.
    PrintU64 {
        val: Reg,
        newline: bool,
    },
    /// Write `"true"` or `"false"` to stdout.
    PrintBool {
        val: Reg,
        newline: bool,
    },
    /// SPEC "File System Rule", `exists`: does a file or directory exist at `prefix + "\" + path`
    /// (just `path` if `prefix_len == 0`, the root authority)?
    ///
    /// 1. Non-empty prefix and `path` contains `..` or `:`, or starts with `\` or `/`: trap 103.
    /// 2. Full path contains NUL, or exceeds 260 UTF-16 units including the final NUL: `dst = 0`.
    /// 3. Otherwise `dst` (`Bool`) is 1 if `GetFileAttributesW` succeeds, else 0.
    ///
    /// The empty-prefix check of `read_only("")` is not done here: `lower` emits it as a branch to
    /// `IrTerm::Trap { code: 103 }`.
    FsExists {
        prefix_ptr: Reg,
        prefix_len: Reg,
        path_ptr: Reg,
        path_len: Reg,
        dst: Reg,
    },
    /// SPEC "File System Rule", `write_text`: create or truncate the file and write the data.
    ///
    /// Steps 1 and 2 are the same as for `FsExists`. Then `CreateFileW` (`GENERIC_WRITE`,
    /// `FILE_SHARE_READ`, `CREATE_ALWAYS`, `FILE_ATTRIBUTE_NORMAL`) and `WriteFile` until all bytes
    /// are written. `dst` (`Bool`) is 1 on success, 0 on any OS failure.
    FsWriteStr {
        prefix_ptr: Reg,
        prefix_len: Reg,
        path_ptr: Reg,
        path_len: Reg,
        data_ptr: Reg,
        data_len: Reg,
        dst: Reg,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IrInst {
    /// `dst = imm`. `Bool` must be 0 or 1; `Ptr` must be 0 (used for the root `Fs` prefix).
    ConstInt { dst: Reg, ty: ScalarTy, value: u64 },
    /// `dst = address of static string bytes` (`Ptr`). The bytes are not NUL-terminated; the length
    /// is a separate `ConstInt` of type `U64`.
    StrAddr { dst: Reg, str_id: StrId },
    /// `dst = address of stack slot` (`Ptr`).
    SlotAddr { dst: Reg, slot: Slot },
    /// `dst = base_ptr + offset_bytes` (`Ptr`).
    PtrOffset { dst: Reg, base: Reg, offset_bytes: u32 },
    /// `dst = *(u64*)addr`.
    Load64 { dst: Reg, ty: ScalarTy, addr: Reg },
    /// `*(u64*)addr = val`.
    Store64 { addr: Reg, val: Reg },
    /// Copy `size_bytes` (non-zero multiple of 8) from `src_addr` to `dst_addr`. The two ranges are
    /// either identical or disjoint.
    MemCopy { dst_addr: Reg, src_addr: Reg, size_bytes: u32 },
    /// `dst = op(val)`.
    Unary { dst: Reg, op: IrUnaryOp, val: Reg },
    /// `dst = lhs op rhs`.
    Binary { dst: Reg, op: IrBinOp, lhs: Reg, rhs: Reg },
    /// `dst = callee(args...)`. `dst` is `None` exactly when the callee's `ret_ty` is `Unit`;
    /// `args` match the callee's `params` in number and type.
    Call {
        dst: Option<Reg>,
        callee: FuncId,
        args: Vec<Reg>,
    },
    /// Perform a capability-checked effect / runtime call.
    Effect(EffectOp),
}

/// Ends a block. This is the only place control flow happens, apart from traps raised by
/// `SDiv`/`UDiv`/`SRem`/`URem` and by the file system effects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IrTerm {
    /// Unconditional jump to `target`.
    Jump(BlockId),
    /// Branch: if `cond` (`Bool`) is 1 jump to `then_bb`, else `else_bb`.
    Branch {
        cond: Reg,
        then_bb: BlockId,
        else_bb: BlockId,
    },
    /// Return from current function (`None` exactly when `ret_ty` is `Unit`).
    Return(Option<Reg>),
    /// End the whole program with exit code `code` (`trap::*`). Prints nothing.
    Trap { code: u32 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IrBlock {
    /// Equal to this block's index in `IrFunc::blocks`.
    pub id: BlockId,
    pub insts: Vec<IrInst>,
    pub term: IrTerm,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IrFunc {
    /// Equal to this function's index in `IrModule::funcs`.
    pub id: FuncId,
    /// Source name (the string literal for a test block). For display only; need not be unique.
    pub name: String,
    /// Scalar parameters, never `Unit`; incoming args are bound to
    /// `Reg(0)..Reg(params.len() as u32)`. Includes the hidden result pointer, if any (rule 9).
    pub params: Vec<ScalarTy>,
    /// `Unit` for no result and for results returned through the hidden pointer.
    pub ret_ty: ScalarTy,
    pub slots: Vec<SlotDecl>,
    /// Total number of SSA registers in this function (including params); every `Reg` index is
    /// below this.
    pub num_regs: u32,
    /// Never empty; `blocks[0]` is the entry block.
    pub blocks: Vec<IrBlock>,
    /// True if this function is an inline `test "..."` block: no params, `ret_ty = Unit`.
    pub is_test: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IrModule {
    /// Interned static UTF-8 strings (`StrId(index)`).
    pub strings: Vec<String>,
    /// All functions (`FuncId(index)`).
    pub funcs: Vec<IrFunc>,
    /// Process entry point: a function with 0 params returning `I64` or `Unit`. The exit code is
    /// the low 32 bits of an `I64`, or 0 for `Unit`.
    ///
    /// `lower` points it at `main`, or at a synthesized wrapper that passes the root capabilities
    /// (`Stdio` = 0, `Fs` = empty prefix) if `main` has parameters. It is `None` if the source has
    /// no `main`. To run one test natively, set it to that test's `FuncId`.
    pub entry: Option<FuncId>,
}

impl IrModule {
    pub fn new() -> Self {
        Self {
            strings: Vec::new(),
            funcs: Vec::new(),
            entry: None,
        }
    }

    pub fn intern_str(&mut self, s: impl Into<String>) -> StrId {
        let s = s.into();
        if let Some(pos) = self.strings.iter().position(|x| x == &s) {
            return StrId(pos as u32);
        }
        let id = StrId(self.strings.len() as u32);
        self.strings.push(s);
        id
    }
}

impl Default for IrModule {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for IrModule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, s) in self.strings.iter().enumerate() {
            writeln!(f, "str @{i} = {:?} (len {})", s, s.len())?;
        }
        if !self.strings.is_empty() {
            writeln!(f)?;
        }
        for func in &self.funcs {
            let tag = if func.is_test { "test " } else { "" };
            write!(f, "{tag}fn #{} {}(", func.id.0, func.name)?;
            for (i, p) in func.params.iter().enumerate() {
                if i > 0 {
                    write!(f, ", ")?;
                }
                write!(f, "r{i}: {p:?}")?;
            }
            writeln!(f, ") -> {:?} {{", func.ret_ty)?;
            for slot in &func.slots {
                writeln!(
                    f,
                    "  slot s{} [{}B] ; {}",
                    slot.id.0, slot.size_bytes, slot.debug_name
                )?;
            }
            for bb in &func.blocks {
                writeln!(f, "  bb{}:", bb.id.0)?;
                for inst in &bb.insts {
                    writeln!(f, "    {inst:?}")?;
                }
                writeln!(f, "    {:?}", bb.term)?;
            }
            writeln!(f, "}}\n")?;
        }
        if let Some(e) = self.entry {
            writeln!(f, "entry = #{}", e.0)?;
        }
        Ok(())
    }
}
