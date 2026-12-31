//! IR -> x86-64 machine code (Win64 ABI). `pe` turns the result into an executable.

use crate::ir::{self, EffectOp, IrBinOp, IrFunc, IrInst, IrModule, IrTerm, IrUnaryOp, Reg};
use std::collections::BTreeMap;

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
pub fn emit_module(module: &IrModule) -> Result<X64Object, String> {
    let entry = module
        .entry
        .ok_or("cannot emit an executable without an entry point")?;
    let mut code = Encoder::default();
    let runtime = Runtime::new(&mut code);
    let functions: Vec<_> = module.funcs.iter().map(|_| code.label()).collect();
    let mut reachable = vec![None; functions.len()];
    let mut pending = vec![entry];
    while let Some(id) = pending.pop() {
        let slot = &mut reachable[id.0 as usize];
        if slot.is_some() {
            continue;
        }
        let function = &module.funcs[id.0 as usize];
        let blocks = live_blocks(function);
        for (block, live) in function.blocks.iter().zip(&blocks) {
            if *live {
                for instruction in &block.insts {
                    if let IrInst::Call { callee, .. } = instruction {
                        pending.push(*callee);
                    }
                }
            }
        }
        *slot = Some(blocks);
    }

    code.object.entry_offset = code.position();
    let stub = code.begin_frame(48, FrameKind::Entry);
    code.call_import(Import::GetConsoleOutputCP);
    code.mov32(R12, Rax);
    code.imm32(Rcx, 65001);
    code.call_import(Import::SetConsoleOutputCP);
    code.call(functions[entry.0 as usize]);
    match module.funcs[entry.0 as usize].ret_ty {
        ir::ScalarTy::I64 => code.mov32(Rcx, Rax),
        _ => code.imm32(Rcx, 0),
    }
    code.call(runtime.exit);
    code.bytes(&[0x0f, 0x0b]); // ud2 if a noreturn API returns
    code.end_frame(stub);

    let mut strings = vec![None; module.strings.len()];
    let mut bool_strings = None;
    for (index, blocks) in reachable.into_iter().enumerate() {
        if let Some(blocks) = blocks {
            code.bind(functions[index]);
            emit_function(
                &mut code,
                &runtime,
                &functions,
                &module.funcs[index],
                &blocks,
                (&module.strings, &mut strings),
                &mut bool_strings,
            )?;
        }
    }
    runtime.emit(&mut code);
    code.finish()
}

fn live_blocks(function: &IrFunc) -> Vec<bool> {
    let mut live = vec![false; function.blocks.len()];
    let mut pending = vec![ir::BlockId(0)];
    while let Some(id) = pending.pop() {
        let index = id.0 as usize;
        if std::mem::replace(&mut live[index], true) {
            continue;
        }
        match function.blocks[index].term {
            IrTerm::Jump(target) => pending.push(target),
            IrTerm::Branch {
                then_bb, else_bb, ..
            } => pending.extend([then_bb, else_bb]),
            IrTerm::Return(_) | IrTerm::Trap { .. } => {}
        }
    }
    live
}

type Label = usize;

#[derive(Clone, Copy)]
#[repr(u8)]
enum Register {
    Rax = 0,
    Rcx = 1,
    Rdx = 2,
    Rsp = 4,
    Rbp = 5,
    R8 = 8,
    R9 = 9,
    R10 = 10,
    R11 = 11,
    R12 = 12,
}
use Register::*;

const ARG_REGS: [Register; 4] = [Rcx, Rdx, R8, R9];
const SHADOW: u32 = 32;
const FIRST_STACK_ARG: u32 = 8 + SHADOW;
const EQUAL: u8 = 4;
const NOT_EQUAL: u8 = 5;
const BELOW: u8 = 2;
const ABOVE: u8 = 7;
const NOT_SIGN: u8 = 9;

#[derive(Clone, Copy)]
enum FrameKind {
    Fixed,
    Probed,
    Entry,
}

struct Frame {
    begin: u32,
    size: u32,
    kind: FrameKind,
    unwind: Vec<u8>,
}

#[derive(Default)]
struct Encoder {
    object: X64Object,
    labels: Vec<Option<u32>>,
    branches: Vec<(u32, Label)>,
}

impl Encoder {
    fn bytes(&mut self, bytes: &[u8]) {
        self.object.code.extend_from_slice(bytes);
    }

    fn position(&self) -> u32 {
        self.object.code.len() as u32
    }

    fn label(&mut self) -> Label {
        let index = self.labels.len();
        self.labels.push(None);
        index
    }

    fn bind(&mut self, label: Label) {
        debug_assert!(self.labels[label].is_none());
        self.labels[label] = Some(self.position());
    }

    fn branch(&mut self, opcode: &[u8], target: Label) {
        self.bytes(opcode);
        self.branches.push((self.position(), target));
        self.bytes(&[0; 4]);
    }

    fn jump(&mut self, label: Label) {
        self.branch(&[0xe9], label);
    }

    fn jcc(&mut self, condition: u8, label: Label) {
        self.branch(&[0x0f, 0x80 + condition], label);
    }

    fn call(&mut self, label: Label) {
        self.branch(&[0xe8], label);
    }

    fn fixup(&mut self, target: FixupTarget) {
        self.object.fixups.push(Fixup {
            code_offset: self.position(),
            target,
        });
        self.bytes(&[0; 4]);
    }

    fn call_import(&mut self, import: Import) {
        self.bytes(&[0xff, 0x15]); // call qword ptr [rip + rel32]
        self.fixup(FixupTarget::Import(import));
    }

    fn data(&mut self, bytes: &[u8]) -> u32 {
        let offset = self.object.rdata.len() as u32;
        if bytes.is_empty() {
            self.object.rdata.push(0);
        } else {
            self.object.rdata.extend_from_slice(bytes);
        }
        offset
    }

    fn data_addr(&mut self, dst: Register, offset: u32) {
        let dst = dst as u8;
        self.bytes(&[0x48 | ((dst >> 3) << 2), 0x8d, ((dst & 7) << 3) | 5]);
        self.fixup(FixupTarget::Rdata(offset));
    }

    // Register and base+disp32 forms. In register forms r/m holds `dst` for ordinary ALU ops.
    fn rex(&mut self, wide: bool, reg: u8, base: u8, byte: bool) {
        let rex = 0x40 | ((wide as u8) << 3) | ((reg >> 3) << 2) | (base >> 3);
        if rex != 0x40 || byte {
            self.bytes(&[rex]);
        }
    }

    fn reg_op(&mut self, wide: bool, op: &[u8], reg: u8, rm: Register) {
        let rm = rm as u8;
        self.rex(wide, reg, rm, false);
        self.bytes(op);
        self.bytes(&[0xc0 | ((reg & 7) << 3) | (rm & 7)]);
    }

    fn mem_op(
        &mut self,
        wide: bool,
        byte: bool,
        op: u8,
        reg: Register,
        base: Register,
        offset: i32,
    ) {
        let reg = reg as u8;
        let base = base as u8;
        self.rex(wide, reg, base, byte);
        self.bytes(&[op, 0x80 | ((reg & 7) << 3) | (base & 7)]);
        if base & 7 == 4 {
            self.bytes(&[0x24]); // SIB with no index
        }
        self.bytes(&offset.to_le_bytes());
    }

    fn mov(&mut self, dst: Register, src: Register) {
        self.reg_op(true, &[0x89], src as u8, dst);
    }

    fn mov32(&mut self, dst: Register, src: Register) {
        self.reg_op(false, &[0x89], src as u8, dst);
    }

    fn imm(&mut self, dst: Register, value: u64) {
        if let Ok(value) = u32::try_from(value) {
            self.imm32(dst, value);
        } else {
            let dst = dst as u8;
            self.bytes(&[0x48 | (dst >> 3), 0xb8 + (dst & 7)]);
            self.bytes(&value.to_le_bytes());
        }
    }

    fn imm32(&mut self, dst: Register, value: u32) {
        let dst = dst as u8;
        self.rex(false, 0, dst, false);
        self.bytes(&[0xb8 + (dst & 7)]);
        self.bytes(&value.to_le_bytes());
    }

    fn load(&mut self, dst: Register, base: Register, offset: i32) {
        self.mem_op(true, false, 0x8b, dst, base, offset);
    }

    fn load32(&mut self, dst: Register, base: Register, offset: i32) {
        self.mem_op(false, false, 0x8b, dst, base, offset);
    }

    fn load8(&mut self, dst: Register, base: Register, offset: i32) {
        self.mem_op(false, true, 0x8a, dst, base, offset);
    }

    fn store(&mut self, base: Register, offset: i32, src: Register) {
        self.mem_op(true, false, 0x89, src, base, offset);
    }

    fn store8(&mut self, base: Register, offset: i32, src: Register) {
        self.mem_op(false, true, 0x88, src, base, offset);
    }

    fn lea(&mut self, dst: Register, base: Register, offset: i32) {
        self.mem_op(true, false, 0x8d, dst, base, offset);
    }

    fn alu(&mut self, op: u8, dst: Register, src: Register) {
        self.reg_op(true, &[op], src as u8, dst);
    }

    fn cmp_imm(&mut self, dst: Register, value: i32) {
        self.alu_imm(true, 7, dst, value);
    }

    fn alu_imm(&mut self, wide: bool, op: u8, dst: Register, value: i32) {
        if let Ok(value) = i8::try_from(value) {
            self.reg_op(wide, &[0x83], op, dst);
            self.bytes(&[value as u8]);
        } else {
            self.reg_op(wide, &[0x81], op, dst);
            self.bytes(&value.to_le_bytes());
        }
    }

    fn test(&mut self, reg: Register) {
        self.alu(0x85, reg, reg);
    }

    fn test32(&mut self, reg: Register) {
        self.reg_op(false, &[0x85], reg as u8, reg);
    }

    fn set_bool(&mut self, condition: u8) {
        self.bytes(&[0x0f, 0x90 + condition, 0xc0]); // setcc al
        self.bytes(&[0x0f, 0xb6, 0xc0]); // movzx eax, al
    }

    fn begin_frame(&mut self, size: u32, kind: FrameKind) -> Frame {
        let begin = self.position();
        let mut unwind = vec![1, 0, 0, 0];
        match kind {
            FrameKind::Probed => {
                // A frame pointer gives the unwinder a stable base throughout this dynamic
                // allocation, including when the guard page raises inside the probe loop.
                self.bytes(&[0x55, 0x48, 0x89, 0xe5]); // push rbp; mov rbp, rsp
                unwind[1] = 4;
                unwind[3] = Rbp as u8;
                unwind.extend_from_slice(&[4, 3, 1, (Rbp as u8) << 4]);

                self.imm32(R10, size / 4096);
                let page = self.label();
                self.bind(page);
                self.alu_imm(true, 5, Rsp, 4096);
                self.bytes(&[0x85, 0x04, 0x24]); // test [rsp], eax
                self.alu_imm(false, 5, R10, 1);
                self.jcc(NOT_EQUAL, page);
                if !size.is_multiple_of(4096) {
                    self.alu_imm(true, 5, Rsp, (size % 4096) as i32);
                    self.bytes(&[0x85, 0x04, 0x24]);
                }
            }
            FrameKind::Fixed | FrameKind::Entry => {
                if matches!(kind, FrameKind::Entry) {
                    // R12 carries the original console code page through every call.
                    self.bytes(&[0x41, 0x54]); // push r12
                }
                self.alu_imm(true, 5, Rsp, size as i32);
                let prologue = (self.position() - begin) as u8;
                unwind[1] = prologue;
                if size <= 128 {
                    unwind.extend_from_slice(&[prologue, (((size / 8 - 1) as u8) << 4) | 2]);
                } else {
                    unwind.extend_from_slice(&[prologue, 1]); // UWOP_ALLOC_LARGE, short form
                    unwind.extend_from_slice(&((size / 8) as u16).to_le_bytes());
                }
                if matches!(kind, FrameKind::Entry) {
                    unwind.extend_from_slice(&[2, (R12 as u8) << 4]);
                }
            }
        }
        unwind[2] = ((unwind.len() - 4) / 2) as u8;
        if unwind.len() % 4 != 0 {
            unwind.extend_from_slice(&[0; 2]);
        }
        Frame {
            begin,
            size,
            kind,
            unwind,
        }
    }

    fn ret(&mut self, frame: &Frame) {
        match frame.kind {
            FrameKind::Probed => {
                self.lea(Rsp, Rbp, 0);
                self.bytes(&[0x5d]); // pop rbp
            }
            FrameKind::Fixed => self.alu_imm(true, 0, Rsp, frame.size as i32),
            FrameKind::Entry => unreachable!(),
        }
        self.bytes(&[0xc3]);
    }

    fn end_frame(&mut self, frame: Frame) {
        let end = self.position();
        self.object.unwind.push(UnwindFn {
            begin: frame.begin,
            end,
            unwind_info: frame.unwind,
        });
    }

    fn terminate(&mut self, exit: Label, status: u32) {
        self.imm32(Rcx, status);
        self.call(exit);
        self.bytes(&[0x0f, 0x0b]);
    }

    fn finish(mut self) -> Result<X64Object, String> {
        if self.object.code.len() > i32::MAX as usize || self.object.rdata.len() > i32::MAX as usize
        {
            return Err("x64 object exceeds rel32 range".into());
        }
        for (field, label) in self.branches {
            let target = self.labels[label].ok_or("unresolved x64 code label")?;
            let delta = i64::from(target) - i64::from(field) - 4;
            let delta = i32::try_from(delta).map_err(|_| "x64 branch exceeds rel32 range")?;
            self.object.code[field as usize..field as usize + 4]
                .copy_from_slice(&delta.to_le_bytes());
        }
        Ok(self.object)
    }
}

fn emit_function(
    code: &mut Encoder,
    runtime: &Runtime,
    functions: &[Label],
    function: &IrFunc,
    live: &[bool],
    strings: (&[String], &mut [Option<u32>]),
    bool_strings: &mut Option<(u32, u32)>,
) -> Result<(), String> {
    let instructions = function
        .blocks
        .iter()
        .zip(live)
        .filter(|(_, live)| **live)
        .flat_map(|(block, _)| &block.insts);
    let stack_args = instructions
        .clone()
        .map(|inst| match inst {
            IrInst::Call { args, .. } => args.len().saturating_sub(ARG_REGS.len()),
            IrInst::Effect(EffectOp::FsWriteStr { .. }) => 2,
            _ => 0,
        })
        .max()
        .unwrap_or(0);
    let registers_base = u64::from(SHADOW) + 8 * stack_args as u64;
    // The verifier permits sparse register IDs. Only parameters and definitions that reach
    // the output need spill slots, even when num_regs is much larger than the live CFG.
    let registers: BTreeMap<_, _> = (0..function.params.len() as u32)
        .map(Reg)
        .chain(instructions.filter_map(result_register))
        .enumerate()
        .map(|(index, reg)| (reg.0, (registers_base + 8 * index as u64) as i32))
        .collect();
    let mut used = registers_base + 8 * registers.len() as u64;
    let mut slots = Vec::with_capacity(function.slots.len());
    for slot in &function.slots {
        slots.push(used as i32);
        used += u64::from(slot.size_bytes);
    }
    let fixed_size = (used + 7) / 16 * 16 + 8;
    let (size, kind, saved) = if fixed_size > 4096 {
        (used.next_multiple_of(16), FrameKind::Probed, 8)
    } else {
        (fixed_size, FrameKind::Fixed, 0)
    };
    let incoming = size + saved + u64::from(FIRST_STACK_ARG);
    if incoming + 8 * function.params.len() as u64 > i32::MAX as u64 {
        return Err(format!("x64 stack frame too large in {}", function.name));
    }
    let frame = code.begin_frame(size as u32, kind);
    let reg_offset = |reg: Reg| registers[&reg.0];
    for index in 0..function.params.len() {
        let src = if let Some(&register) = ARG_REGS.get(index) {
            register
        } else {
            code.load(
                Rax,
                Rsp,
                (incoming + 8 * (index - ARG_REGS.len()) as u64) as i32,
            );
            Rax
        };
        code.store(Rsp, reg_offset(Reg(index as u32)), src);
    }

    let blocks: Vec<_> = function.blocks.iter().map(|_| code.label()).collect();
    let done = code.label();
    let mut div_trap = None;
    let (static_strings, string_offsets) = strings;
    for (block, live) in function.blocks.iter().zip(live) {
        if !live {
            continue;
        }
        code.bind(blocks[block.id.0 as usize]);
        for inst in &block.insts {
            let dst = match inst {
                &IrInst::ConstInt { dst, value, .. } => {
                    code.imm(Rax, value);
                    dst
                }
                &IrInst::StrAddr { dst, str_id } => {
                    let index = str_id.0 as usize;
                    let offset = *string_offsets[index]
                        .get_or_insert_with(|| code.data(static_strings[index].as_bytes()));
                    code.data_addr(Rax, offset);
                    dst
                }
                &IrInst::SlotAddr { dst, slot } => {
                    code.lea(Rax, Rsp, slots[slot.0 as usize]);
                    dst
                }
                &IrInst::PtrOffset {
                    dst,
                    base,
                    offset_bytes,
                } => {
                    code.load(Rax, Rsp, reg_offset(base));
                    code.imm32(R10, offset_bytes);
                    code.alu(0x01, Rax, R10); // add
                    dst
                }
                &IrInst::Load64 { dst, addr, .. } => {
                    code.load(Rax, Rsp, reg_offset(addr));
                    code.load(Rax, Rax, 0);
                    dst
                }
                &IrInst::Store64 { addr, val } => {
                    code.load(Rax, Rsp, reg_offset(addr));
                    code.load(Rcx, Rsp, reg_offset(val));
                    code.store(Rax, 0, Rcx);
                    continue;
                }
                &IrInst::MemCopy {
                    dst_addr,
                    src_addr,
                    size_bytes,
                } => {
                    code.load(Rax, Rsp, reg_offset(dst_addr));
                    code.load(Rcx, Rsp, reg_offset(src_addr));
                    code.imm32(R10, size_bytes / 8);
                    let next = code.label();
                    code.bind(next);
                    code.load(Rdx, Rcx, 0);
                    code.store(Rax, 0, Rdx);
                    code.alu_imm(true, 0, Rax, 8);
                    code.alu_imm(true, 0, Rcx, 8);
                    code.alu_imm(false, 5, R10, 1);
                    code.jcc(NOT_EQUAL, next);
                    continue;
                }
                &IrInst::Unary { dst, op, val } => {
                    code.load(Rax, Rsp, reg_offset(val));
                    match op {
                        IrUnaryOp::Neg => code.reg_op(true, &[0xf7], 3, Rax),
                        IrUnaryOp::BitNot => code.reg_op(true, &[0xf7], 2, Rax),
                        IrUnaryOp::BoolNot => code.alu_imm(false, 6, Rax, 1),
                    }
                    dst
                }
                &IrInst::Binary { dst, op, lhs, rhs } => {
                    code.load(Rax, Rsp, reg_offset(lhs));
                    code.load(Rcx, Rsp, reg_offset(rhs));
                    emit_binary(code, op, &mut div_trap);
                    dst
                }
                IrInst::Call { dst, callee, args } => {
                    load_args(code, args, reg_offset);
                    code.call(functions[callee.0 as usize]);
                    match dst {
                        Some(dst) => *dst,
                        None => continue,
                    }
                }
                IrInst::Effect(effect) => {
                    match emit_effect(code, runtime, effect, reg_offset, bool_strings) {
                        Some(dst) => dst,
                        None => continue,
                    }
                }
            };
            code.store(Rsp, reg_offset(dst), Rax);
        }
        match block.term {
            IrTerm::Jump(target) => code.jump(blocks[target.0 as usize]),
            IrTerm::Branch {
                cond,
                then_bb,
                else_bb,
            } => {
                code.load(Rax, Rsp, reg_offset(cond));
                code.test(Rax);
                code.jcc(NOT_EQUAL, blocks[then_bb.0 as usize]);
                code.jump(blocks[else_bb.0 as usize]);
            }
            IrTerm::Return(value) => {
                if let Some(value) = value {
                    code.load(Rax, Rsp, reg_offset(value));
                }
                code.jump(done);
            }
            IrTerm::Trap { code: status } => code.terminate(runtime.exit, status),
        }
    }
    if let Some(label) = div_trap {
        code.bind(label);
        code.terminate(runtime.exit, ir::trap::DIV_ERROR);
    }
    code.bind(done);
    code.ret(&frame);
    code.end_frame(frame);
    Ok(())
}

fn result_register(inst: &IrInst) -> Option<Reg> {
    match *inst {
        IrInst::ConstInt { dst, .. }
        | IrInst::StrAddr { dst, .. }
        | IrInst::SlotAddr { dst, .. }
        | IrInst::PtrOffset { dst, .. }
        | IrInst::Load64 { dst, .. }
        | IrInst::Unary { dst, .. }
        | IrInst::Binary { dst, .. }
        | IrInst::Effect(EffectOp::FsExists { dst, .. } | EffectOp::FsWriteStr { dst, .. }) => {
            Some(dst)
        }
        IrInst::Call { dst, .. } => dst,
        IrInst::Store64 { .. } | IrInst::MemCopy { .. } | IrInst::Effect(_) => None,
    }
}

fn load_args(code: &mut Encoder, args: &[Reg], offset: impl Fn(Reg) -> i32) {
    for (index, &arg) in args.iter().enumerate() {
        if let Some(&register) = ARG_REGS.get(index) {
            code.load(register, Rsp, offset(arg));
        } else {
            code.load(Rax, Rsp, offset(arg));
            code.store(
                Rsp,
                (SHADOW + 8 * (index - ARG_REGS.len()) as u32) as i32,
                Rax,
            );
        }
    }
}

fn emit_binary(code: &mut Encoder, op: IrBinOp, div_trap: &mut Option<Label>) {
    use IrBinOp::*;
    let condition = match op {
        Add => return code.alu(0x01, Rax, Rcx),
        Sub => return code.alu(0x29, Rax, Rcx),
        Mul => return code.reg_op(true, &[0x0f, 0xaf], Rax as u8, Rcx),
        BitAnd => return code.alu(0x21, Rax, Rcx),
        BitOr => return code.alu(0x09, Rax, Rcx),
        BitXor => return code.alu(0x31, Rax, Rcx),
        Shl => return code.reg_op(true, &[0xd3], 4, Rax),
        LShr => return code.reg_op(true, &[0xd3], 5, Rax),
        AShr => return code.reg_op(true, &[0xd3], 7, Rax),
        SDiv | SRem | UDiv | URem => {
            let trap = *div_trap.get_or_insert_with(|| code.label());
            code.test(Rcx);
            code.jcc(EQUAL, trap);
            if matches!(op, SDiv | SRem) {
                let divide = code.label();
                code.cmp_imm(Rcx, -1);
                code.jcc(NOT_EQUAL, divide);
                code.imm(Rdx, i64::MIN as u64);
                code.alu(0x39, Rax, Rdx);
                code.jcc(EQUAL, trap);
                code.bind(divide);
                code.bytes(&[0x48, 0x99]); // cqo
                code.reg_op(true, &[0xf7], 7, Rcx); // idiv rcx
            } else {
                code.imm32(Rdx, 0);
                code.reg_op(true, &[0xf7], 6, Rcx); // div rcx
            }
            if matches!(op, SRem | URem) {
                code.mov(Rax, Rdx);
            }
            return;
        }
        Eq => EQUAL,
        Ne => NOT_EQUAL,
        SLt => 12,
        SLe => 14,
        SGt => 15,
        SGe => 13,
        ULt => BELOW,
        ULe => 6,
        UGt => ABOVE,
        UGe => 3,
    };
    code.alu(0x39, Rax, Rcx);
    code.set_bool(condition);
}

fn emit_effect(
    code: &mut Encoder,
    runtime: &Runtime,
    effect: &EffectOp,
    offset: impl Fn(Reg) -> i32,
    bool_strings: &mut Option<(u32, u32)>,
) -> Option<Reg> {
    match *effect {
        EffectOp::PrintStr {
            ptr,
            len,
            stderr,
            newline,
        } => {
            load_args(code, &[ptr, len], offset);
            code.imm32(R8, if stderr { -12i32 as u32 } else { -11i32 as u32 });
            code.imm32(R9, newline as u32);
            code.call(runtime.print);
        }
        EffectOp::PrintI64 { val, newline } | EffectOp::PrintU64 { val, newline } => {
            code.load(Rcx, Rsp, offset(val));
            code.imm32(Rdx, matches!(effect, EffectOp::PrintI64 { .. }) as u32);
            code.imm32(R8, newline as u32);
            code.call(runtime.print_number);
        }
        EffectOp::PrintBool { val, newline } => {
            let (true_offset, false_offset) =
                *bool_strings.get_or_insert_with(|| (code.data(b"true"), code.data(b"false")));
            let is_false = code.label();
            let print = code.label();
            code.load(Rax, Rsp, offset(val));
            code.test(Rax);
            code.jcc(EQUAL, is_false);
            code.data_addr(Rcx, true_offset);
            code.imm32(Rdx, 4);
            code.jump(print);
            code.bind(is_false);
            code.data_addr(Rcx, false_offset);
            code.imm32(Rdx, 5);
            code.bind(print);
            code.imm32(R8, -11i32 as u32);
            code.imm32(R9, newline as u32);
            code.call(runtime.print);
        }
        EffectOp::FsExists {
            prefix_ptr,
            prefix_len,
            path_ptr,
            path_len,
            dst,
        } => {
            load_args(code, &[prefix_ptr, prefix_len, path_ptr, path_len], offset);
            code.call(runtime.fs_exists);
            return Some(dst);
        }
        EffectOp::FsWriteStr {
            prefix_ptr,
            prefix_len,
            path_ptr,
            path_len,
            data_ptr,
            data_len,
            dst,
        } => {
            load_args(
                code,
                &[
                    prefix_ptr, prefix_len, path_ptr, path_len, data_ptr, data_len,
                ],
                offset,
            );
            code.call(runtime.fs_write);
            return Some(dst);
        }
    }
    None
}

struct Runtime {
    exit: Label,
    print: Label,
    print_number: Label,
    write_all: Label,
    wide_path: Label,
    fs_exists: Label,
    fs_write: Label,
}

impl Runtime {
    fn new(code: &mut Encoder) -> Self {
        Self {
            exit: code.label(),
            print: code.label(),
            print_number: code.label(),
            write_all: code.label(),
            wide_path: code.label(),
            fs_exists: code.label(),
            fs_write: code.label(),
        }
    }

    fn emit(&self, code: &mut Encoder) {
        // Emit callers first so a helper is included only when some emitted code calls it.
        for (label, emit) in [
            (self.fs_exists, Self::emit_exists as fn(&Self, &mut Encoder)),
            (self.fs_write, Self::emit_fs_write),
            (self.wide_path, Self::emit_wide_path),
            (self.print_number, Self::emit_number),
            (self.print, Self::emit_print),
            (self.write_all, Self::emit_write_all),
            (self.exit, Self::emit_exit),
        ] {
            if code.branches.iter().any(|&(_, target)| target == label) {
                code.bind(label);
                emit(self, code);
            }
        }
    }

    fn emit_exit(&self, code: &mut Encoder) {
        let frame = code.begin_frame(40, FrameKind::Fixed);
        code.store(Rsp, 32, Rcx);
        code.mov32(Rcx, R12);
        code.call_import(Import::SetConsoleOutputCP);
        code.load32(Rcx, Rsp, 32);
        code.call_import(Import::ExitProcess);
        code.bytes(&[0x0f, 0x0b]);
        code.end_frame(frame);
    }

    // (handle, pointer, length) -> bool
    fn emit_write_all(&self, code: &mut Encoder) {
        const HANDLE: i32 = 40;
        const POINTER: i32 = 48;
        const REMAINING: i32 = 56;
        const WRITTEN: i32 = 64;
        let frame = code.begin_frame(72, FrameKind::Fixed);
        code.store(Rsp, HANDLE, Rcx);
        code.store(Rsp, POINTER, Rdx);
        code.store(Rsp, REMAINING, R8);
        let next = code.label();
        let chunk = code.label();
        let success = code.label();
        let fail = code.label();
        let done = code.label();
        code.bind(next);
        code.load(R8, Rsp, REMAINING);
        code.test(R8);
        code.jcc(EQUAL, success);
        code.imm32(R10, u32::MAX);
        code.alu(0x39, R8, R10);
        code.jcc(BELOW, chunk);
        code.mov32(R8, R10);
        code.bind(chunk);
        code.load(Rcx, Rsp, HANDLE);
        code.load(Rdx, Rsp, POINTER);
        code.lea(R9, Rsp, WRITTEN);
        code.imm32(Rax, 0);
        code.store(Rsp, 32, Rax); // lpOverlapped
        code.call_import(Import::WriteFile);
        code.test32(Rax);
        code.jcc(EQUAL, fail);
        code.load32(Rax, Rsp, WRITTEN);
        code.test32(Rax);
        code.jcc(EQUAL, fail); // A successful zero-byte write cannot make progress.
        code.load(Rdx, Rsp, POINTER);
        code.alu(0x01, Rdx, Rax);
        code.store(Rsp, POINTER, Rdx);
        code.load(Rdx, Rsp, REMAINING);
        code.alu(0x29, Rdx, Rax);
        code.store(Rsp, REMAINING, Rdx);
        code.jump(next);
        code.bind(success);
        code.imm32(Rax, 1);
        code.jump(done);
        code.bind(fail);
        code.imm32(Rax, 0);
        code.bind(done);
        code.ret(&frame);
        code.end_frame(frame);
    }

    // (pointer, length, standard handle selector, newline)
    fn emit_print(&self, code: &mut Encoder) {
        const POINTER: i32 = 32;
        const LENGTH: i32 = 40;
        const NEWLINE: i32 = 48;
        const HANDLE: i32 = 56;
        let frame = code.begin_frame(72, FrameKind::Fixed);
        code.store(Rsp, POINTER, Rcx);
        code.store(Rsp, LENGTH, Rdx);
        code.store(Rsp, NEWLINE, R9);
        let get_handle = code.label();
        let append = code.label();
        let done = code.label();
        code.test(Rdx);
        code.jcc(NOT_EQUAL, get_handle);
        code.test(R9);
        code.jcc(EQUAL, done);
        code.bind(get_handle);
        code.mov32(Rcx, R8);
        code.call_import(Import::GetStdHandle);
        code.store(Rsp, HANDLE, Rax);
        code.mov(Rcx, Rax);
        code.load(R8, Rsp, LENGTH);
        code.test(R8);
        code.jcc(EQUAL, append);
        code.load(Rdx, Rsp, POINTER);
        code.call(self.write_all);
        code.bind(append);
        code.load(Rax, Rsp, NEWLINE);
        code.test(Rax);
        code.jcc(EQUAL, done);
        let newline = code.data(b"\n");
        code.load(Rcx, Rsp, HANDLE);
        code.data_addr(Rdx, newline);
        code.imm32(R8, 1);
        code.call(self.write_all);
        code.bind(done);
        code.ret(&frame);
        code.end_frame(frame);
    }

    // (value, signed, newline). Build the digits right to left in a 21-byte stack buffer.
    fn emit_number(&self, code: &mut Encoder) {
        const BUFFER_END: i32 = 32 + 21;
        let frame = code.begin_frame(56, FrameKind::Fixed);
        let convert = code.label();
        let digit = code.label();
        let print = code.label();
        code.mov(R9, R8);
        code.mov(Rax, Rcx);
        code.imm32(R11, 0);
        code.test32(Rdx);
        code.jcc(EQUAL, convert);
        code.test(Rax);
        code.jcc(NOT_SIGN, convert);
        code.reg_op(true, &[0xf7], 3, Rax); // unsigned magnitude even for i64::MIN
        code.imm32(R11, 1);
        code.bind(convert);
        code.lea(Rcx, Rsp, BUFFER_END);
        code.imm32(R10, 10);
        code.bind(digit);
        code.imm32(Rdx, 0);
        code.reg_op(true, &[0xf7], 6, R10); // RDX:RAX / 10
        code.alu_imm(false, 0, Rdx, i32::from(b'0'));
        code.alu_imm(true, 5, Rcx, 1);
        code.store8(Rcx, 0, Rdx);
        code.test(Rax);
        code.jcc(NOT_EQUAL, digit);
        code.test32(R11);
        code.jcc(EQUAL, print);
        code.alu_imm(true, 5, Rcx, 1);
        code.imm32(Rdx, u32::from(b'-'));
        code.store8(Rcx, 0, Rdx);
        code.bind(print);
        code.lea(Rdx, Rsp, BUFFER_END);
        code.alu(0x29, Rdx, Rcx);
        code.imm32(R8, -11i32 as u32);
        code.call(self.print);
        code.ret(&frame);
        code.end_frame(frame);
    }

    // (prefix pointer, prefix length, path pointer, path length, UTF-16 destination) -> bool
    fn emit_wide_path(&self, code: &mut Encoder) {
        const FRAME_SIZE: u32 = 840;
        const UTF8_BUFFER: i32 = 48;
        const WIDE_POINTER: i32 = (FRAME_SIZE + FIRST_STACK_ARG) as i32;
        // A valid UTF-8 path uses at most three bytes per UTF-16 unit.
        const MAX_BYTES: i32 = 259 * 3;
        let frame = code.begin_frame(FRAME_SIZE, FrameKind::Fixed);
        let bounds = code.label();
        let scan = code.label();
        let advance = code.label();
        let combined = code.label();
        let copy_path = code.label();
        let empty = code.label();
        let terminate = code.label();
        let fail = code.label();
        let done = code.label();
        let scope_error = code.label();

        code.test(Rdx);
        code.jcc(EQUAL, bounds);
        code.test(R9);
        code.jcc(EQUAL, bounds);
        code.load8(Rax, R8, 0);
        for forbidden in *b"\\/" {
            code.bytes(&[0x3c, forbidden]); // cmp al, imm8
            code.jcc(EQUAL, scope_error);
        }
        code.mov(R10, R8);
        code.mov(R11, R9);
        code.bind(scan);
        code.load8(Rax, R10, 0);
        code.bytes(&[0x3c, b':']);
        code.jcc(EQUAL, scope_error);
        code.bytes(&[0x3c, b'.']);
        code.jcc(NOT_EQUAL, advance);
        code.cmp_imm(R11, 1);
        code.jcc(EQUAL, advance);
        code.load8(Rax, R10, 1);
        code.bytes(&[0x3c, b'.']);
        code.jcc(EQUAL, scope_error);
        code.bind(advance);
        code.alu_imm(true, 0, R10, 1);
        code.alu_imm(true, 5, R11, 1);
        code.jcc(NOT_EQUAL, scan);

        code.bind(bounds);
        code.cmp_imm(Rdx, MAX_BYTES);
        code.jcc(ABOVE, fail);
        code.cmp_imm(R9, MAX_BYTES);
        code.jcc(ABOVE, fail);
        code.mov(R11, Rdx);
        code.alu(0x01, R11, R9);
        code.test(Rdx);
        code.jcc(EQUAL, combined);
        code.alu_imm(true, 0, R11, 1);
        code.bind(combined);
        code.cmp_imm(R11, MAX_BYTES);
        code.jcc(ABOVE, fail);

        code.lea(R10, Rsp, UTF8_BUFFER);
        code.test(Rdx);
        code.jcc(EQUAL, copy_path);
        copy_path_bytes(code, Rcx, Rdx, fail);
        code.imm32(Rax, u32::from(b'\\'));
        code.store8(R10, 0, Rax);
        code.alu_imm(true, 0, R10, 1);
        code.bind(copy_path);
        let convert = code.label();
        code.test(R9);
        code.jcc(EQUAL, convert);
        copy_path_bytes(code, R8, R9, fail);
        code.bind(convert);
        code.test(R11);
        code.jcc(EQUAL, empty);
        code.imm32(Rcx, 65001); // CP_UTF8
        code.imm32(Rdx, 8); // MB_ERR_INVALID_CHARS
        code.lea(R8, Rsp, UTF8_BUFFER);
        code.mov32(R9, R11);
        code.load(Rax, Rsp, WIDE_POINTER);
        code.store(Rsp, 32, Rax);
        code.imm32(Rax, 259);
        code.store(Rsp, 40, Rax);
        code.call_import(Import::MultiByteToWideChar);
        code.test32(Rax);
        code.jcc(EQUAL, fail);
        code.jump(terminate);
        code.bind(empty);
        code.imm32(Rax, 0);
        code.bind(terminate);
        code.load(Rdx, Rsp, WIDE_POINTER);
        code.alu(0x01, Rax, Rax); // UTF-16 units to byte offset
        code.alu(0x01, Rdx, Rax);
        code.bytes(&[0x66, 0xc7, 0x02, 0, 0]); // mov word ptr [rdx], 0
        code.imm32(Rax, 1);
        code.jump(done);
        code.bind(fail);
        code.imm32(Rax, 0);
        code.bind(done);
        code.ret(&frame);
        code.bind(scope_error);
        code.terminate(self.exit, ir::trap::CAP_SCOPE_VIOLATION);
        code.end_frame(frame);
    }

    fn emit_exists(&self, code: &mut Encoder) {
        const WIDE_BUFFER: i32 = 40;
        let frame = code.begin_frame(568, FrameKind::Fixed);
        let done = code.label();
        code.lea(Rax, Rsp, WIDE_BUFFER);
        code.store(Rsp, 32, Rax);
        code.call(self.wide_path);
        code.test32(Rax);
        code.jcc(EQUAL, done);
        code.lea(Rcx, Rsp, WIDE_BUFFER);
        code.call_import(Import::GetFileAttributesW);
        code.alu_imm(false, 7, Rax, -1);
        code.set_bool(NOT_EQUAL);
        code.bind(done);
        code.ret(&frame);
        code.end_frame(frame);
    }

    fn emit_fs_write(&self, code: &mut Encoder) {
        const FRAME_SIZE: u32 = 600;
        const HANDLE: i32 = 56;
        const RESULT: i32 = 64;
        const WIDE_BUFFER: i32 = 72;
        const DATA_POINTER: i32 = (FRAME_SIZE + FIRST_STACK_ARG) as i32;
        const DATA_LENGTH: i32 = DATA_POINTER + 8;
        let frame = code.begin_frame(FRAME_SIZE, FrameKind::Fixed);
        let fail = code.label();
        let done = code.label();
        code.lea(Rax, Rsp, WIDE_BUFFER);
        code.store(Rsp, 32, Rax);
        code.call(self.wide_path);
        code.test32(Rax);
        code.jcc(EQUAL, done);
        code.lea(Rcx, Rsp, WIDE_BUFFER);
        code.imm32(Rdx, 0x4000_0000); // GENERIC_WRITE
        code.imm32(R8, 1); // FILE_SHARE_READ
        code.imm32(R9, 0); // lpSecurityAttributes
        code.imm32(Rax, 2); // CREATE_ALWAYS
        code.store(Rsp, 32, Rax);
        code.imm32(Rax, 0x80); // FILE_ATTRIBUTE_NORMAL
        code.store(Rsp, 40, Rax);
        code.imm32(Rax, 0); // hTemplateFile
        code.store(Rsp, 48, Rax);
        code.call_import(Import::CreateFileW);
        code.cmp_imm(Rax, -1);
        code.jcc(EQUAL, fail);
        code.store(Rsp, HANDLE, Rax);
        code.mov(Rcx, Rax);
        code.load(Rdx, Rsp, DATA_POINTER);
        code.load(R8, Rsp, DATA_LENGTH);
        code.call(self.write_all);
        code.store(Rsp, RESULT, Rax);
        code.load(Rcx, Rsp, HANDLE);
        code.call_import(Import::CloseHandle);
        code.test32(Rax);
        code.jcc(EQUAL, fail);
        code.load(Rax, Rsp, RESULT);
        code.jump(done);
        code.bind(fail);
        code.imm32(Rax, 0);
        code.bind(done);
        code.ret(&frame);
        code.end_frame(frame);
    }
}

// Copy one non-empty path component to the byte buffer, rejecting embedded NUL.
fn copy_path_bytes(code: &mut Encoder, source: Register, remaining: Register, fail: Label) {
    let copy = code.label();
    code.bind(copy);
    code.load8(Rax, source, 0);
    code.bytes(&[0x84, 0xc0]); // test al, al
    code.jcc(EQUAL, fail);
    code.store8(R10, 0, Rax);
    code.alu_imm(true, 0, source, 1);
    code.alu_imm(true, 0, R10, 1);
    code.alu_imm(true, 5, remaining, 1);
    code.jcc(NOT_EQUAL, copy);
}
