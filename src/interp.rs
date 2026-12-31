//! Reference IR interpreter: the behavioral oracle native code is compared against.
//!
//! File effects act on the real file system, relative to the process working directory, through
//! the Win32 calls named in SPEC "File System Rule". Console output is captured, not printed.

use crate::ir::{
    trap, BlockId, EffectOp, FuncId, IrBinOp, IrFunc, IrInst, IrModule, IrTerm, IrUnaryOp, Reg,
    ScalarTy,
};

const MAX_CALL_DEPTH: usize = 4096;

// Tagged 64-bit pointer layout:
// - `0`: null pointer
// - bits [63:62] = `1`: StaticStr { [61:32] str_id (30 bits), [31:0] offset (32 bits) }
// - bits [63:62] = `2`: SlotHandle { [61:42] idx (20 bits, 1-based), [41:22] gen (20 bits), [21:0] offset (22 bits) }
// - bits [63:62] = `3` (or `0` with non-zero payload): invalid pointer
const TAG_SHIFT: u32 = 62;
const TAG_STATIC_STR: u64 = 1;
const TAG_SLOT_HANDLE: u64 = 2;
const TAG_INVALID: u64 = 3;
const INVALID_PTR: u64 = TAG_INVALID << TAG_SHIFT;

const STR_ID_MASK: u64 = (1 << 30) - 1;
const HANDLE_IDX_SHIFT: u32 = 42;
const HANDLE_GEN_SHIFT: u32 = 22;
const HANDLE_IDX_MASK: u64 = (1 << 20) - 1;
const HANDLE_GEN_MASK: u64 = (1 << 20) - 1;
const SLOT_OFFSET_MASK: u64 = (1 << 22) - 1;

const MAX_STR_ID: u32 = STR_ID_MASK as u32;
const MAX_LIVE_HANDLES: usize = HANDLE_IDX_MASK as usize;
const MAX_HANDLE_GEN: u32 = HANDLE_GEN_MASK as u32;
const MAX_SLOT_OFFSET: u32 = SLOT_OFFSET_MASK as u32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunOutcome {
    /// Process exit code, equal to what the native executable would return:
    /// the trap code if trapped, `0` for `Unit`, otherwise the low 32 bits of `raw_return`.
    /// `1` if `internal_error` is set.
    pub exit_code: u32,
    /// Full 64-bit return value; `0` for `Unit`, a trap or an internal error.
    pub raw_return: u64,
    /// Lossy UTF-8 views of captured output (for display/JSON).
    pub stdout: String,
    pub stderr: String,
    /// Exact raw bytes written to stdout and stderr before termination (including before a trap).
    pub stdout_bytes: Vec<u8>,
    pub stderr_bytes: Vec<u8>,
    /// Chronological output stream events: `(is_stderr, raw_bytes)` preserving exact interleaving.
    pub output_events: Vec<(bool, Vec<u8>)>,
    /// `Some(code)` with a `trap::*` code, including `trap::STACK_OVERFLOW`.
    pub trapped: Option<u32>,
    /// A compiler bug seen at run time (uninitialized slot read, out-of-bounds or dead-frame
    /// access) or an invalid request (no entry, wrong argument count). Never silently ignored.
    pub internal_error: Option<String>,
}

impl RunOutcome {
    fn internal_error(msg: impl Into<String>) -> Self {
        Self {
            exit_code: 1,
            raw_return: 0,
            stdout: String::new(),
            stderr: String::new(),
            stdout_bytes: Vec::new(),
            stderr_bytes: Vec::new(),
            output_events: Vec::new(),
            trapped: None,
            internal_error: Some(msg.into()),
        }
    }
}

/// Run `module.entry` with no arguments.
pub fn run_entry(module: &IrModule) -> RunOutcome {
    let Some(entry_id) = module.entry else {
        return RunOutcome::internal_error("module has no entry point");
    };
    let Some(entry_fn) = module.funcs.get(entry_id.0 as usize) else {
        return RunOutcome::internal_error(format!("invalid entry function id: #{}", entry_id.0));
    };
    if !entry_fn.params.is_empty() {
        return RunOutcome::internal_error(format!(
            "entry function #{} must take 0 parameters, found {}",
            entry_id.0,
            entry_fn.params.len()
        ));
    }
    if !matches!(entry_fn.ret_ty, ScalarTy::Unit | ScalarTy::I64) {
        return RunOutcome::internal_error(format!(
            "entry function #{} must return Unit or I64, found {:?}",
            entry_id.0, entry_fn.ret_ty
        ));
    }
    run_func(module, entry_id, &[])
}

/// Run one function with raw 64-bit arguments, one per `IrFunc::params` entry.
///
/// `Ptr` arguments can only be `0`: callers have no way to obtain interpreter addresses.
pub fn run_func(module: &IrModule, func_id: FuncId, args: &[u64]) -> RunOutcome {
    let Some(func) = module.funcs.get(func_id.0 as usize) else {
        return RunOutcome::internal_error(format!("invalid function id: #{}", func_id.0));
    };
    if args.len() != func.params.len() {
        return RunOutcome::internal_error(format!(
            "argument count mismatch for function #{}: expected {}, got {}",
            func_id.0,
            func.params.len(),
            args.len()
        ));
    }
    let mut typed_args = Vec::with_capacity(args.len());
    for (i, (&ty, &val)) in func.params.iter().zip(args.iter()).enumerate() {
        match ty {
            ScalarTy::Unit => {
                return RunOutcome::internal_error(format!(
                    "function #{} parameter {i} has Unit type",
                    func_id.0
                ));
            }
            ScalarTy::Ptr if val != 0 => {
                return RunOutcome::internal_error(format!(
                    "Ptr argument {i} to run_func must be 0, got {val:#x}"
                ));
            }
            ScalarTy::Bool if val > 1 => {
                return RunOutcome::internal_error(format!(
                    "Bool argument {i} to run_func must be 0 or 1, got {val}"
                ));
            }
            _ => {}
        }
        typed_args.push((ty, val));
    }

    let mut vm = Vm::new(module);
    vm.run(func_id, &typed_args)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DecodedPtr {
    Null,
    StaticStr {
        str_id: u32,
        offset: u32,
    },
    SlotHandle {
        idx: u32,
        generation: u32,
        offset: u32,
    },
    Invalid,
}

fn encode_static_str(str_id: u32, offset: u32) -> Result<u64, String> {
    if str_id > MAX_STR_ID {
        return Err(format!("string id {str_id} exceeds pointer encoding limit"));
    }
    Ok((TAG_STATIC_STR << TAG_SHIFT) | ((str_id as u64) << 32) | (offset as u64))
}

fn encode_slot_handle(idx: u32, generation: u32, offset: u32) -> Result<u64, String> {
    if idx == 0 || (idx as usize) > MAX_LIVE_HANDLES {
        return Err(format!(
            "slot handle index {idx} exceeds pointer encoding limit"
        ));
    }
    if generation == 0 || generation > MAX_HANDLE_GEN {
        return Err(format!(
            "slot handle generation {generation} exceeds pointer encoding limit"
        ));
    }
    if offset > MAX_SLOT_OFFSET {
        return Err(format!(
            "slot offset {offset} exceeds pointer encoding limit"
        ));
    }
    Ok((TAG_SLOT_HANDLE << TAG_SHIFT)
        | ((idx as u64) << HANDLE_IDX_SHIFT)
        | ((generation as u64) << HANDLE_GEN_SHIFT)
        | (offset as u64))
}

fn decode_ptr(raw: u64) -> DecodedPtr {
    if raw == 0 {
        return DecodedPtr::Null;
    }
    match raw >> TAG_SHIFT {
        TAG_STATIC_STR => DecodedPtr::StaticStr {
            str_id: ((raw >> 32) & STR_ID_MASK) as u32,
            offset: (raw & 0xFFFF_FFFF) as u32,
        },
        TAG_SLOT_HANDLE => DecodedPtr::SlotHandle {
            idx: ((raw >> HANDLE_IDX_SHIFT) & HANDLE_IDX_MASK) as u32,
            generation: ((raw >> HANDLE_GEN_SHIFT) & HANDLE_GEN_MASK) as u32,
            offset: (raw & SLOT_OFFSET_MASK) as u32,
        },
        _ => DecodedPtr::Invalid,
    }
}

struct HandleEntry {
    generation: u32,
    live: Option<(u64, u32)>,
}

struct SlotStorage {
    size_bytes: u32,
    words: Vec<Option<u64>>,
    handle: Option<(u32, u32)>,
}

struct Frame {
    frame_id: u64,
    func_id: FuncId,
    bb_idx: usize,
    ip: usize,
    regs: Vec<Option<(ScalarTy, u64)>>,
    slots: Vec<SlotStorage>,
    /// 1-based handle table indices owned by this frame; reclaimed on frame return with bumped gen.
    owned_handles: Vec<u32>,
    return_dst: Option<Reg>,
}

enum StepError {
    Trap(u32),
    Internal(String),
}

impl From<String> for StepError {
    fn from(s: String) -> Self {
        StepError::Internal(s)
    }
}

struct Vm<'a> {
    module: &'a IrModule,
    frames: Vec<Frame>,
    next_frame_id: u64,
    /// Generational handle table (`idx - 1` -> `HandleEntry`). Reclaimed when frames return
    /// so long-running call loops stay O(live slots) memory while never aliasing dead frames.
    handles: Vec<HandleEntry>,
    free_handles: Vec<u32>,
    stdout_bytes: Vec<u8>,
    stderr_bytes: Vec<u8>,
    output_events: Vec<(bool, Vec<u8>)>,
}

impl<'a> Vm<'a> {
    fn new(module: &'a IrModule) -> Self {
        Self {
            module,
            frames: Vec::new(),
            next_frame_id: 1,
            handles: Vec::new(),
            free_handles: Vec::new(),
            stdout_bytes: Vec::new(),
            stderr_bytes: Vec::new(),
            output_events: Vec::new(),
        }
    }

    fn reclaim_frame_handles(&mut self, owned: &[u32]) {
        for &idx in owned {
            if let Some(entry) = self.handles.get_mut((idx - 1) as usize) {
                entry.live = None;
                if entry.generation < MAX_HANDLE_GEN {
                    entry.generation += 1;
                    self.free_handles.push(idx);
                }
                // If generation reached MAX_HANDLE_GEN, retire the slot permanently so ABA cannot occur.
            }
        }
    }

    fn emit_bytes(&mut self, is_stderr: bool, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        if is_stderr {
            self.stderr_bytes.extend_from_slice(bytes);
        } else {
            self.stdout_bytes.extend_from_slice(bytes);
        }
        if let Some((last_err, last_buf)) = self.output_events.last_mut()
            && *last_err == is_stderr
        {
            last_buf.extend_from_slice(bytes);
        } else {
            self.output_events.push((is_stderr, bytes.to_vec()));
        }
    }

    fn finish_ok(&self, ret_ty: ScalarTy, ret_val: Option<u64>) -> RunOutcome {
        let raw_return = match (ret_ty, ret_val) {
            (ScalarTy::Unit, None) => 0,
            (_, Some(v)) => v,
            _ => 0,
        };
        let exit_code = if ret_ty == ScalarTy::Unit {
            0
        } else {
            raw_return as u32
        };
        RunOutcome {
            exit_code,
            raw_return,
            stdout: String::from_utf8_lossy(&self.stdout_bytes).into_owned(),
            stderr: String::from_utf8_lossy(&self.stderr_bytes).into_owned(),
            stdout_bytes: self.stdout_bytes.clone(),
            stderr_bytes: self.stderr_bytes.clone(),
            output_events: self.output_events.clone(),
            trapped: None,
            internal_error: None,
        }
    }

    fn finish_trap(&self, code: u32) -> RunOutcome {
        RunOutcome {
            exit_code: code,
            raw_return: 0,
            stdout: String::from_utf8_lossy(&self.stdout_bytes).into_owned(),
            stderr: String::from_utf8_lossy(&self.stderr_bytes).into_owned(),
            stdout_bytes: self.stdout_bytes.clone(),
            stderr_bytes: self.stderr_bytes.clone(),
            output_events: self.output_events.clone(),
            trapped: Some(code),
            internal_error: None,
        }
    }

    fn finish_err(&self, msg: String) -> RunOutcome {
        RunOutcome {
            exit_code: 1,
            raw_return: 0,
            stdout: String::from_utf8_lossy(&self.stdout_bytes).into_owned(),
            stderr: String::from_utf8_lossy(&self.stderr_bytes).into_owned(),
            stdout_bytes: self.stdout_bytes.clone(),
            stderr_bytes: self.stderr_bytes.clone(),
            output_events: self.output_events.clone(),
            trapped: None,
            internal_error: Some(msg),
        }
    }

    fn run(&mut self, entry_id: FuncId, args: &[(ScalarTy, u64)]) -> RunOutcome {
        if let Err(err) = self.push_frame(entry_id, args, None) {
            return match err {
                StepError::Trap(code) => self.finish_trap(code),
                StepError::Internal(msg) => self.finish_err(msg),
            };
        }

        loop {
            let (func_id, bb_idx, ip) = {
                let top = self.frames.last().expect("call stack non-empty in run loop");
                (top.func_id, top.bb_idx, top.ip)
            };
            let func = &self.module.funcs[func_id.0 as usize];
            let Some(bb) = func.blocks.get(bb_idx) else {
                return self.finish_err(format!(
                    "invalid block index {bb_idx} in function #{}",
                    func_id.0
                ));
            };

            if ip < bb.insts.len() {
                self.frames.last_mut().unwrap().ip = ip + 1;
                if let Err(err) = self.exec_inst(func, &bb.insts[ip]) {
                    return match err {
                        StepError::Trap(code) => self.finish_trap(code),
                        StepError::Internal(msg) => self.finish_err(msg),
                    };
                }
            } else {
                match self.exec_term(func, &bb.term) {
                    Ok(None) => {}
                    Ok(Some((ret_ty, ret_val))) => return self.finish_ok(ret_ty, ret_val),
                    Err(StepError::Trap(code)) => return self.finish_trap(code),
                    Err(StepError::Internal(msg)) => return self.finish_err(msg),
                }
            }
        }
    }

    fn push_frame(
        &mut self,
        func_id: FuncId,
        args: &[(ScalarTy, u64)],
        return_dst: Option<Reg>,
    ) -> Result<(), StepError> {
        if self.frames.len() >= MAX_CALL_DEPTH {
            return Err(StepError::Trap(trap::STACK_OVERFLOW));
        }
        let func = self
            .module
            .funcs
            .get(func_id.0 as usize)
            .ok_or_else(|| format!("invalid function id: #{}", func_id.0))?;
        if func.blocks.is_empty() {
            return Err(StepError::Internal(format!(
                "function #{} has no basic blocks",
                func_id.0
            )));
        }
        if func.params.len() > func.num_regs as usize {
            return Err(StepError::Internal(format!(
                "function #{} has {} params but num_regs={}",
                func_id.0,
                func.params.len(),
                func.num_regs
            )));
        }
        let frame_id = self.next_frame_id;
        self.next_frame_id = self
            .next_frame_id
            .checked_add(1)
            .ok_or_else(|| "frame id exhausted u64 address space".to_string())?;

        let mut regs = vec![None; func.num_regs as usize];
        for (i, &(ty, val)) in args.iter().enumerate() {
            regs[i] = Some((ty, val));
        }

        let mut slots = Vec::with_capacity(func.slots.len());
        for (idx, decl) in func.slots.iter().enumerate() {
            if decl.size_bytes == 0 || decl.size_bytes % 8 != 0 {
                return Err(StepError::Internal(format!(
                    "function #{} slot {idx} has invalid size {}",
                    func_id.0, decl.size_bytes
                )));
            }
            slots.push(SlotStorage {
                size_bytes: decl.size_bytes,
                words: vec![None; (decl.size_bytes / 8) as usize],
                handle: None,
            });
        }

        self.frames.push(Frame {
            frame_id,
            func_id,
            bb_idx: 0,
            ip: 0,
            regs,
            slots,
            owned_handles: Vec::new(),
            return_dst,
        });
        Ok(())
    }

    fn top_frame(&self) -> &Frame {
        self.frames.last().expect("active frame exists")
    }

    fn top_frame_mut(&mut self) -> &mut Frame {
        self.frames.last_mut().expect("active frame exists")
    }

    fn read_reg(&self, reg: Reg) -> Result<(ScalarTy, u64), String> {
        let frame = self.top_frame();
        let entry = frame
            .regs
            .get(reg.0 as usize)
            .ok_or_else(|| format!("register r{} out of bounds", reg.0))?;
        let (ty, val) = entry.ok_or_else(|| format!("use of uninitialized register r{}", reg.0))?;
        if ty == ScalarTy::Bool && val > 1 {
            return Err(format!("corrupt Bool value {val} in register r{}", reg.0));
        }
        Ok((ty, val))
    }

    fn read_reg_typed(&self, reg: Reg, expected: ScalarTy) -> Result<u64, String> {
        let (ty, val) = self.read_reg(reg)?;
        if ty != expected {
            return Err(format!(
                "register r{} type mismatch: expected {expected:?}, got {ty:?}",
                reg.0
            ));
        }
        Ok(val)
    }

    fn write_reg(&mut self, reg: Reg, ty: ScalarTy, val: u64) -> Result<(), String> {
        if ty == ScalarTy::Unit {
            return Err("cannot write Unit value into register".to_string());
        }
        if ty == ScalarTy::Bool && val > 1 {
            return Err(format!("invalid Bool value {val} for register r{}", reg.0));
        }
        let frame = self.top_frame_mut();
        let slot = frame
            .regs
            .get_mut(reg.0 as usize)
            .ok_or_else(|| format!("destination register r{} out of bounds", reg.0))?;
        *slot = Some((ty, val));
        Ok(())
    }

    fn find_frame(&self, frame_id: u64) -> Option<&Frame> {
        if let Some(last) = self.frames.last()
            && last.frame_id == frame_id
        {
            return Some(last);
        }
        self.frames
            .binary_search_by_key(&frame_id, |f| f.frame_id)
            .ok()
            .map(|idx| &self.frames[idx])
    }

    fn find_frame_mut(&mut self, frame_id: u64) -> Option<&mut Frame> {
        let len = self.frames.len();
        if len > 0 && self.frames[len - 1].frame_id == frame_id {
            return Some(&mut self.frames[len - 1]);
        }
        let idx = self
            .frames
            .binary_search_by_key(&frame_id, |f| f.frame_id)
            .ok()?;
        Some(&mut self.frames[idx])
    }

    fn resolve_handle(&self, idx: u32, generation: u32, op_name: &str) -> Result<(u64, u32), String> {
        if idx == 0 {
            return Err(format!("{op_name}: invalid slot handle 0"));
        }
        let Some(entry) = self.handles.get((idx - 1) as usize) else {
            return Err(format!("{op_name}: unknown slot handle #{idx}"));
        };
        if entry.generation != generation {
            return Err(format!(
                "{op_name}: access to dead frame handle #{idx} (stale generation {generation} != {})",
                entry.generation
            ));
        }
        entry.live.ok_or_else(|| {
            format!("{op_name}: access to dead frame handle #{idx}")
        })
    }

    fn validate_slot_access<'f>(
        frame: &'f Frame,
        slot_id: u32,
        offset: u32,
        access_bytes: u32,
        require_aligned: bool,
        op_name: &str,
    ) -> Result<&'f SlotStorage, String> {
        let slot = frame
            .slots
            .get(slot_id as usize)
            .ok_or_else(|| format!("{op_name}: invalid slot s{slot_id}"))?;
        if require_aligned && !offset.is_multiple_of(8) {
            return Err(format!(
                "{op_name}: unaligned access at slot s{slot_id} offset {offset}"
            ));
        }
        let end = offset
            .checked_add(access_bytes)
            .ok_or_else(|| format!("{op_name}: address overflow at slot s{slot_id}"))?;
        if end > slot.size_bytes {
            return Err(format!(
                "{op_name}: out-of-bounds access [{offset}..{end}) in slot s{slot_id} of size {}",
                slot.size_bytes
            ));
        }
        Ok(slot)
    }

    fn validate_slot_access_mut<'f>(
        frame: &'f mut Frame,
        slot_id: u32,
        offset: u32,
        access_bytes: u32,
        op_name: &str,
    ) -> Result<&'f mut SlotStorage, String> {
        let slot = frame
            .slots
            .get_mut(slot_id as usize)
            .ok_or_else(|| format!("{op_name}: invalid slot s{slot_id}"))?;
        if !offset.is_multiple_of(8) {
            return Err(format!(
                "{op_name}: unaligned access at slot s{slot_id} offset {offset}"
            ));
        }
        let end = offset
            .checked_add(access_bytes)
            .ok_or_else(|| format!("{op_name}: address overflow at slot s{slot_id}"))?;
        if end > slot.size_bytes {
            return Err(format!(
                "{op_name}: out-of-bounds access [{offset}..{end}) in slot s{slot_id} of size {}",
                slot.size_bytes
            ));
        }
        Ok(slot)
    }

    fn decode_live_slot_ptr(
        &self,
        addr: u64,
        op_name: &str,
    ) -> Result<(u64, u32, u32), String> {
        match decode_ptr(addr) {
            DecodedPtr::SlotHandle {
                idx,
                generation,
                offset,
            } => {
                let (frame_id, slot_id) = self.resolve_handle(idx, generation, op_name)?;
                if self.find_frame(frame_id).is_none() {
                    return Err(format!(
                        "{op_name}: access to dead or unknown frame #{frame_id}"
                    ));
                }
                Ok((frame_id, slot_id, offset))
            }
            DecodedPtr::Null => Err(format!("{op_name}: null pointer dereference")),
            DecodedPtr::StaticStr { .. } => {
                Err(format!("{op_name}: cannot access static string as slot"))
            }
            DecodedPtr::Invalid => Err(format!("{op_name}: invalid pointer {addr:#x}")),
        }
    }

    fn load64(&self, addr: u64, ty: ScalarTy) -> Result<u64, String> {
        if ty == ScalarTy::Unit {
            return Err("Load64 cannot have Unit type".to_string());
        }
        let (frame_id, slot_id, offset) = self.decode_live_slot_ptr(addr, "Load64")?;
        let frame = self.find_frame(frame_id).expect("verified live frame");
        let slot = Self::validate_slot_access(frame, slot_id, offset, 8, true, "Load64")?;
        let word_idx = (offset / 8) as usize;
        let val = slot.words[word_idx].ok_or_else(|| {
            format!("Load64: read of uninitialized word at slot s{slot_id} offset {offset}")
        })?;
        if ty == ScalarTy::Bool && val > 1 {
            return Err(format!(
                "Load64: loaded invalid Bool value {val} at slot s{slot_id} offset {offset}"
            ));
        }
        Ok(val)
    }

    fn store64(&mut self, addr: u64, val: u64) -> Result<(), String> {
        let (frame_id, slot_id, offset) = self.decode_live_slot_ptr(addr, "Store64")?;
        let frame = self.find_frame_mut(frame_id).expect("verified live frame");
        let slot = Self::validate_slot_access_mut(frame, slot_id, offset, 8, "Store64")?;
        slot.words[(offset / 8) as usize] = Some(val);
        Ok(())
    }

    fn mem_copy(&mut self, dst_addr: u64, src_addr: u64, size_bytes: u32) -> Result<(), String> {
        if size_bytes == 0 || !size_bytes.is_multiple_of(8) {
            return Err(format!(
                "MemCopy: size_bytes must be a non-zero multiple of 8, got {size_bytes}"
            ));
        }
        let (src_fid, src_sid, src_off) = self.decode_live_slot_ptr(src_addr, "MemCopy(src)")?;
        let (dst_fid, dst_sid, dst_off) = self.decode_live_slot_ptr(dst_addr, "MemCopy(dst)")?;

        let src_frame = self.find_frame(src_fid).expect("verified live src frame");
        let src_slot =
            Self::validate_slot_access(src_frame, src_sid, src_off, size_bytes, true, "MemCopy(src)")?;
        let dst_frame = self.find_frame(dst_fid).expect("verified live dst frame");
        Self::validate_slot_access(dst_frame, dst_sid, dst_off, size_bytes, true, "MemCopy(dst)")?;

        if (src_fid, src_sid) == (dst_fid, dst_sid) {
            let src_end = src_off + size_bytes;
            let dst_end = dst_off + size_bytes;
            let identical = src_off == dst_off;
            let disjoint = src_end <= dst_off || dst_end <= src_off;
            if !identical && !disjoint {
                return Err(format!(
                    "MemCopy: partially overlapping ranges [{src_off}..{src_end}) and [{dst_off}..{dst_end}) in slot s{src_sid}"
                ));
            }
        }

        let word_count = (size_bytes / 8) as usize;
        let src_word_start = (src_off / 8) as usize;
        let mut words = Vec::with_capacity(word_count);
        for i in 0..word_count {
            let w = src_slot.words[src_word_start + i].ok_or_else(|| {
                format!(
                    "MemCopy: read of uninitialized word at slot s{src_sid} offset {}",
                    src_off + (i as u32) * 8
                )
            })?;
            words.push(w);
        }

        if (src_fid, src_sid, src_off) != (dst_fid, dst_sid, dst_off) {
            let dst_frame = self
                .find_frame_mut(dst_fid)
                .expect("verified live dst frame");
            let dst_slot = &mut dst_frame.slots[dst_sid as usize];
            let dst_word_start = (dst_off / 8) as usize;
            for (i, w) in words.into_iter().enumerate() {
                dst_slot.words[dst_word_start + i] = Some(w);
            }
        }
        Ok(())
    }

    fn read_bytes(&self, ptr: u64, len: u64) -> Result<Vec<u8>, String> {
        if len == 0 {
            return Ok(Vec::new());
        }
        let len_usize = usize::try_from(len)
            .map_err(|_| format!("byte length {len} exceeds address space"))?;
        match decode_ptr(ptr) {
            DecodedPtr::StaticStr { str_id, offset } => {
                let s = self
                    .module
                    .strings
                    .get(str_id as usize)
                    .ok_or_else(|| format!("invalid static string id @{str_id}"))?;
                let bytes = s.as_bytes();
                let start = offset as usize;
                let end = start
                    .checked_add(len_usize)
                    .ok_or_else(|| "static string read offset overflow".to_string())?;
                if end > bytes.len() {
                    return Err(format!(
                        "out-of-bounds static string read [{start}..{end}) on string @{str_id} of len {}",
                        bytes.len()
                    ));
                }
                Ok(bytes[start..end].to_vec())
            }
            DecodedPtr::SlotHandle {
                idx,
                generation,
                offset,
            } => {
                let (frame_id, slot_id) = self.resolve_handle(idx, generation, "byte read")?;
                let frame = self.find_frame(frame_id).ok_or_else(|| {
                    format!("byte read from dead or unknown frame #{frame_id}")
                })?;
                let len_u32 = u32::try_from(len_usize)
                    .map_err(|_| format!("slot byte read length {len} exceeds u32"))?;
                let slot = Self::validate_slot_access(
                    frame,
                    slot_id,
                    offset,
                    len_u32,
                    false,
                    "byte read",
                )?;
                let start = offset as usize;
                let end = start + len_usize;
                let mut out = Vec::with_capacity(len_usize);
                for byte_pos in start..end {
                    let word_idx = byte_pos / 8;
                    let shift = (byte_pos % 8) * 8;
                    let word = slot.words[word_idx].ok_or_else(|| {
                        format!(
                            "byte read of uninitialized word at slot s{slot_id} byte {byte_pos}"
                        )
                    })?;
                    out.push(((word >> shift) & 0xFF) as u8);
                }
                Ok(out)
            }
            DecodedPtr::Null => Err("null pointer byte read with non-zero length".to_string()),
            DecodedPtr::Invalid => Err(format!("invalid pointer byte read: {ptr:#x}")),
        }
    }

    fn exec_inst(&mut self, func: &IrFunc, inst: &IrInst) -> Result<(), StepError> {
        match inst {
            IrInst::ConstInt { dst, ty, value } => {
                match ty {
                    ScalarTy::Unit => {
                        return Err(StepError::Internal(
                            "ConstInt cannot have Unit type".to_string(),
                        ));
                    }
                    ScalarTy::Bool if *value > 1 => {
                        return Err(StepError::Internal(format!(
                            "ConstInt Bool must be 0 or 1, got {value}"
                        )));
                    }
                    ScalarTy::Ptr if *value != 0 => {
                        return Err(StepError::Internal(format!(
                            "ConstInt Ptr must be 0, got {value}"
                        )));
                    }
                    _ => {}
                }
                self.write_reg(*dst, *ty, *value)?;
            }
            IrInst::StrAddr { dst, str_id } => {
                if (str_id.0 as usize) >= self.module.strings.len() {
                    return Err(StepError::Internal(format!(
                        "invalid StrId @{}",
                        str_id.0
                    )));
                }
                let ptr = encode_static_str(str_id.0, 0)?;
                self.write_reg(*dst, ScalarTy::Ptr, ptr)?;
            }
            IrInst::SlotAddr { dst, slot } => {
                let frame_idx = self.frames.len() - 1;
                if (slot.0 as usize) >= self.frames[frame_idx].slots.len() {
                    return Err(StepError::Internal(format!(
                        "invalid Slot s{} in function #{}",
                        slot.0, func.id.0
                    )));
                }
                let frame_id = self.frames[frame_idx].frame_id;
                let (idx, generation) =
                    if let Some(pair) = self.frames[frame_idx].slots[slot.0 as usize].handle {
                        pair
                    } else {
                        let (idx, generation) = if let Some(recycled_idx) = self.free_handles.pop() {
                            let entry = &mut self.handles[(recycled_idx - 1) as usize];
                            entry.live = Some((frame_id, slot.0));
                            (recycled_idx, entry.generation)
                        } else {
                            if self.handles.len() >= MAX_LIVE_HANDLES {
                                return Err(StepError::Internal(
                                    "slot handle table exhausted live interpreter capacity"
                                        .to_string(),
                                ));
                            }
                            self.handles.push(HandleEntry {
                                generation: 1,
                                live: Some((frame_id, slot.0)),
                            });
                            (self.handles.len() as u32, 1)
                        };
                        self.frames[frame_idx].slots[slot.0 as usize].handle =
                            Some((idx, generation));
                        self.frames[frame_idx].owned_handles.push(idx);
                        (idx, generation)
                    };
                let ptr = encode_slot_handle(idx, generation, 0)?;
                self.write_reg(*dst, ScalarTy::Ptr, ptr)?;
            }
            IrInst::PtrOffset {
                dst,
                base,
                offset_bytes,
            } => {
                let base_val = self.read_reg_typed(*base, ScalarTy::Ptr)?;
                let new_ptr = match decode_ptr(base_val) {
                    DecodedPtr::Null => {
                        if *offset_bytes == 0 {
                            0
                        } else {
                            INVALID_PTR
                        }
                    }
                    DecodedPtr::StaticStr { str_id, offset } => {
                        match offset.checked_add(*offset_bytes) {
                            Some(new_off) => encode_static_str(str_id, new_off)?,
                            None => INVALID_PTR,
                        }
                    }
                    DecodedPtr::SlotHandle {
                        idx,
                        generation,
                        offset,
                    } => match offset.checked_add(*offset_bytes) {
                        Some(new_off) if new_off <= MAX_SLOT_OFFSET => {
                            encode_slot_handle(idx, generation, new_off)?
                        }
                        _ => INVALID_PTR,
                    },
                    DecodedPtr::Invalid => INVALID_PTR,
                };
                self.write_reg(*dst, ScalarTy::Ptr, new_ptr)?;
            }
            IrInst::Load64 { dst, ty, addr } => {
                let ptr = self.read_reg_typed(*addr, ScalarTy::Ptr)?;
                let val = self.load64(ptr, *ty)?;
                self.write_reg(*dst, *ty, val)?;
            }
            IrInst::Store64 { addr, val } => {
                let ptr = self.read_reg_typed(*addr, ScalarTy::Ptr)?;
                let (_, raw_val) = self.read_reg(*val)?;
                self.store64(ptr, raw_val)?;
            }
            IrInst::MemCopy {
                dst_addr,
                src_addr,
                size_bytes,
            } => {
                let dst = self.read_reg_typed(*dst_addr, ScalarTy::Ptr)?;
                let src = self.read_reg_typed(*src_addr, ScalarTy::Ptr)?;
                self.mem_copy(dst, src, *size_bytes)?;
            }
            IrInst::Unary { dst, op, val } => {
                let (ty, raw) = self.read_reg(*val)?;
                let (res_ty, res_val) = eval_unary(*op, ty, raw)?;
                self.write_reg(*dst, res_ty, res_val)?;
            }
            IrInst::Binary { dst, op, lhs, rhs } => {
                let (lhs_ty, lhs_val) = self.read_reg(*lhs)?;
                let (rhs_ty, rhs_val) = self.read_reg(*rhs)?;
                let (res_ty, res_val) = eval_binary(*op, lhs_ty, lhs_val, rhs_ty, rhs_val)?;
                self.write_reg(*dst, res_ty, res_val)?;
            }
            IrInst::Call { dst, callee, args } => {
                let callee_fn = self
                    .module
                    .funcs
                    .get(callee.0 as usize)
                    .ok_or_else(|| format!("invalid callee FuncId #{}", callee.0))?;
                if args.len() != callee_fn.params.len() {
                    return Err(StepError::Internal(format!(
                        "call to #{} expected {} args, got {}",
                        callee.0,
                        callee_fn.params.len(),
                        args.len()
                    )));
                }
                let expected_has_dst = callee_fn.ret_ty != ScalarTy::Unit;
                if dst.is_some() != expected_has_dst {
                    return Err(StepError::Internal(format!(
                        "call to #{} dst presence ({}) mismatches return type {:?}",
                        callee.0,
                        dst.is_some(),
                        callee_fn.ret_ty
                    )));
                }
                let mut arg_vals = Vec::with_capacity(args.len());
                for (i, (&arg_reg, &param_ty)) in
                    args.iter().zip(callee_fn.params.iter()).enumerate()
                {
                    let val = self.read_reg_typed(arg_reg, param_ty).map_err(|e| {
                        format!("call to #{} arg {i}: {e}", callee.0)
                    })?;
                    arg_vals.push((param_ty, val));
                }
                self.push_frame(*callee, &arg_vals, *dst)?;
            }
            IrInst::Effect(effect) => {
                self.exec_effect(effect)?;
            }
        }
        Ok(())
    }

    fn exec_effect(&mut self, effect: &EffectOp) -> Result<(), StepError> {
        match effect {
            EffectOp::PrintStr {
                ptr,
                len,
                stderr,
                newline,
            } => {
                let ptr_val = self.read_reg_typed(*ptr, ScalarTy::Ptr)?;
                let len_val = self.read_reg_typed(*len, ScalarTy::U64)?;
                let bytes = self.read_bytes(ptr_val, len_val)?;
                self.emit_bytes(*stderr, &bytes);
                if *newline {
                    self.emit_bytes(*stderr, b"\n");
                }
            }
            EffectOp::PrintI64 { val, newline } => {
                let raw = self.read_reg_typed(*val, ScalarTy::I64)?;
                let mut s = (raw as i64).to_string();
                if *newline {
                    s.push('\n');
                }
                self.emit_bytes(false, s.as_bytes());
            }
            EffectOp::PrintU64 { val, newline } => {
                let raw = self.read_reg_typed(*val, ScalarTy::U64)?;
                let mut s = raw.to_string();
                if *newline {
                    s.push('\n');
                }
                self.emit_bytes(false, s.as_bytes());
            }
            EffectOp::PrintBool { val, newline } => {
                let raw = self.read_reg_typed(*val, ScalarTy::Bool)?;
                let mut bytes: Vec<u8> = if raw != 0 { b"true".to_vec() } else { b"false".to_vec() };
                if *newline {
                    bytes.push(b'\n');
                }
                self.emit_bytes(false, &bytes);
            }
            EffectOp::FsExists {
                prefix_ptr,
                prefix_len,
                path_ptr,
                path_len,
                dst,
            } => {
                let prefix_p = self.read_reg_typed(*prefix_ptr, ScalarTy::Ptr)?;
                let prefix_l = self.read_reg_typed(*prefix_len, ScalarTy::U64)?;
                let path_p = self.read_reg_typed(*path_ptr, ScalarTy::Ptr)?;
                let path_l = self.read_reg_typed(*path_len, ScalarTy::U64)?;
                let prefix = self.read_bytes(prefix_p, prefix_l)?;
                let path = self.read_bytes(path_p, path_l)?;

                let exists = match check_scope_and_build_wide_path(&prefix, &path)? {
                    Some(wide) => fs_exists_os(&wide),
                    None => false,
                };
                self.write_reg(*dst, ScalarTy::Bool, u64::from(exists))?;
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
                let prefix_p = self.read_reg_typed(*prefix_ptr, ScalarTy::Ptr)?;
                let prefix_l = self.read_reg_typed(*prefix_len, ScalarTy::U64)?;
                let path_p = self.read_reg_typed(*path_ptr, ScalarTy::Ptr)?;
                let path_l = self.read_reg_typed(*path_len, ScalarTy::U64)?;
                let data_p = self.read_reg_typed(*data_ptr, ScalarTy::Ptr)?;
                let data_l = self.read_reg_typed(*data_len, ScalarTy::U64)?;

                let prefix = self.read_bytes(prefix_p, prefix_l)?;
                let path = self.read_bytes(path_p, path_l)?;
                let wide_opt = check_scope_and_build_wide_path(&prefix, &path)?;
                let data = self.read_bytes(data_p, data_l)?;

                let written = match wide_opt {
                    Some(wide) => fs_write_os(&wide, &data),
                    None => false,
                };
                self.write_reg(*dst, ScalarTy::Bool, u64::from(written))?;
            }
        }
        Ok(())
    }

    fn exec_term(
        &mut self,
        func: &IrFunc,
        term: &IrTerm,
    ) -> Result<Option<(ScalarTy, Option<u64>)>, StepError> {
        match term {
            IrTerm::Jump(target) => {
                self.jump_to(func, *target)?;
                Ok(None)
            }
            IrTerm::Branch {
                cond,
                then_bb,
                else_bb,
            } => {
                let cond_val = self.read_reg_typed(*cond, ScalarTy::Bool)?;
                let target = if cond_val != 0 { *then_bb } else { *else_bb };
                self.jump_to(func, target)?;
                Ok(None)
            }
            IrTerm::Return(ret_reg) => {
                let ret_val = match (func.ret_ty, ret_reg) {
                    (ScalarTy::Unit, None) => None,
                    (ty, Some(r)) if ty != ScalarTy::Unit => {
                        Some(self.read_reg_typed(*r, ty)?)
                    }
                    _ => {
                        return Err(StepError::Internal(format!(
                            "Return {:?} mismatches function #{} return type {:?}",
                            ret_reg, func.id.0, func.ret_ty
                        )));
                    }
                };
                let popped = self.frames.pop().expect("active frame popped on return");
                self.reclaim_frame_handles(&popped.owned_handles);
                if self.frames.is_empty() {
                    return Ok(Some((func.ret_ty, ret_val)));
                }
                if let (Some(dst_reg), Some(val)) = (popped.return_dst, ret_val) {
                    self.write_reg(dst_reg, func.ret_ty, val)?;
                }
                Ok(None)
            }
            IrTerm::Trap { code } => Err(StepError::Trap(*code)),
        }
    }

    fn jump_to(&mut self, func: &IrFunc, target: BlockId) -> Result<(), String> {
        let idx = target.0 as usize;
        if idx >= func.blocks.len() {
            return Err(format!(
                "invalid branch target bb{} in function #{}",
                target.0, func.id.0
            ));
        }
        let frame = self.top_frame_mut();
        frame.bb_idx = idx;
        frame.ip = 0;
        Ok(())
    }
}

fn eval_unary(op: IrUnaryOp, ty: ScalarTy, val: u64) -> Result<(ScalarTy, u64), String> {
    match op {
        IrUnaryOp::Neg => {
            if ty != ScalarTy::I64 {
                return Err(format!("Neg requires I64 operand, got {ty:?}"));
            }
            Ok((ScalarTy::I64, (val as i64).wrapping_neg() as u64))
        }
        IrUnaryOp::BoolNot => {
            if ty != ScalarTy::Bool {
                return Err(format!("BoolNot requires Bool operand, got {ty:?}"));
            }
            Ok((ScalarTy::Bool, val ^ 1))
        }
        IrUnaryOp::BitNot => {
            if !matches!(ty, ScalarTy::I64 | ScalarTy::U64) {
                return Err(format!("BitNot requires I64 or U64 operand, got {ty:?}"));
            }
            Ok((ty, !val))
        }
    }
}

fn eval_binary(
    op: IrBinOp,
    lhs_ty: ScalarTy,
    lhs: u64,
    rhs_ty: ScalarTy,
    rhs: u64,
) -> Result<(ScalarTy, u64), StepError> {
    let is_int = |t| matches!(t, ScalarTy::I64 | ScalarTy::U64);
    match op {
        IrBinOp::Add | IrBinOp::Sub | IrBinOp::Mul | IrBinOp::BitAnd | IrBinOp::BitOr | IrBinOp::BitXor => {
            if !is_int(lhs_ty) || lhs_ty != rhs_ty {
                return Err(StepError::Internal(format!(
                    "{op:?} requires matching I64 or U64 operands, got {lhs_ty:?} and {rhs_ty:?}"
                )));
            }
            let res = match op {
                IrBinOp::Add => lhs.wrapping_add(rhs),
                IrBinOp::Sub => lhs.wrapping_sub(rhs),
                IrBinOp::Mul => lhs.wrapping_mul(rhs),
                IrBinOp::BitAnd => lhs & rhs,
                IrBinOp::BitOr => lhs | rhs,
                IrBinOp::BitXor => lhs ^ rhs,
                _ => unreachable!(),
            };
            Ok((lhs_ty, res))
        }
        IrBinOp::SDiv | IrBinOp::SRem => {
            if lhs_ty != ScalarTy::I64 || rhs_ty != ScalarTy::I64 {
                return Err(StepError::Internal(format!(
                    "{op:?} requires I64 operands, got {lhs_ty:?} and {rhs_ty:?}"
                )));
            }
            let a = lhs as i64;
            let b = rhs as i64;
            if b == 0 || (a == i64::MIN && b == -1) {
                return Err(StepError::Trap(trap::DIV_ERROR));
            }
            let res = match op {
                IrBinOp::SDiv => a.wrapping_div(b) as u64,
                IrBinOp::SRem => a.wrapping_rem(b) as u64,
                _ => unreachable!(),
            };
            Ok((ScalarTy::I64, res))
        }
        IrBinOp::UDiv | IrBinOp::URem => {
            if lhs_ty != ScalarTy::U64 || rhs_ty != ScalarTy::U64 {
                return Err(StepError::Internal(format!(
                    "{op:?} requires U64 operands, got {lhs_ty:?} and {rhs_ty:?}"
                )));
            }
            if rhs == 0 {
                return Err(StepError::Trap(trap::DIV_ERROR));
            }
            let res = match op {
                IrBinOp::UDiv => lhs / rhs,
                IrBinOp::URem => lhs % rhs,
                _ => unreachable!(),
            };
            Ok((ScalarTy::U64, res))
        }
        IrBinOp::Shl => {
            if !is_int(lhs_ty) || !is_int(rhs_ty) {
                return Err(StepError::Internal(format!(
                    "Shl requires integer operands, got {lhs_ty:?} and {rhs_ty:?}"
                )));
            }
            let shift = (rhs & 63) as u32;
            Ok((lhs_ty, lhs.wrapping_shl(shift)))
        }
        IrBinOp::AShr => {
            if lhs_ty != ScalarTy::I64 || !is_int(rhs_ty) {
                return Err(StepError::Internal(format!(
                    "AShr requires (I64, int) operands, got {lhs_ty:?} and {rhs_ty:?}"
                )));
            }
            let shift = (rhs & 63) as u32;
            Ok((ScalarTy::I64, (lhs as i64).wrapping_shr(shift) as u64))
        }
        IrBinOp::LShr => {
            if lhs_ty != ScalarTy::U64 || !is_int(rhs_ty) {
                return Err(StepError::Internal(format!(
                    "LShr requires (U64, int) operands, got {lhs_ty:?} and {rhs_ty:?}"
                )));
            }
            let shift = (rhs & 63) as u32;
            Ok((ScalarTy::U64, lhs.wrapping_shr(shift)))
        }
        IrBinOp::Eq | IrBinOp::Ne => {
            if !matches!(lhs_ty, ScalarTy::I64 | ScalarTy::U64 | ScalarTy::Bool)
                || lhs_ty != rhs_ty
            {
                return Err(StepError::Internal(format!(
                    "{op:?} requires matching I64, U64, or Bool operands, got {lhs_ty:?} and {rhs_ty:?}"
                )));
            }
            let cond = match op {
                IrBinOp::Eq => lhs == rhs,
                IrBinOp::Ne => lhs != rhs,
                _ => unreachable!(),
            };
            Ok((ScalarTy::Bool, u64::from(cond)))
        }
        IrBinOp::SLt | IrBinOp::SLe | IrBinOp::SGt | IrBinOp::SGe => {
            if lhs_ty != ScalarTy::I64 || rhs_ty != ScalarTy::I64 {
                return Err(StepError::Internal(format!(
                    "{op:?} requires I64 operands, got {lhs_ty:?} and {rhs_ty:?}"
                )));
            }
            let a = lhs as i64;
            let b = rhs as i64;
            let cond = match op {
                IrBinOp::SLt => a < b,
                IrBinOp::SLe => a <= b,
                IrBinOp::SGt => a > b,
                IrBinOp::SGe => a >= b,
                _ => unreachable!(),
            };
            Ok((ScalarTy::Bool, u64::from(cond)))
        }
        IrBinOp::ULt | IrBinOp::ULe | IrBinOp::UGt | IrBinOp::UGe => {
            if lhs_ty != ScalarTy::U64 || rhs_ty != ScalarTy::U64 {
                return Err(StepError::Internal(format!(
                    "{op:?} requires U64 operands, got {lhs_ty:?} and {rhs_ty:?}"
                )));
            }
            let cond = match op {
                IrBinOp::ULt => lhs < rhs,
                IrBinOp::ULe => lhs <= rhs,
                IrBinOp::UGt => lhs > rhs,
                IrBinOp::UGe => lhs >= rhs,
                _ => unreachable!(),
            };
            Ok((ScalarTy::Bool, u64::from(cond)))
        }
    }
}

/// Apply SPEC "File System Rule" steps 1-3 on UTF-8 bytes and encode to NUL-terminated UTF-16.
fn check_scope_and_build_wide_path(prefix: &[u8], path: &[u8]) -> Result<Option<Vec<u16>>, StepError> {
    if !prefix.is_empty()
        && (path.starts_with(b"\\")
            || path.starts_with(b"/")
            || path.contains(&b':')
            || path.windows(2).any(|w| w == b".."))
    {
        return Err(StepError::Trap(trap::CAP_SCOPE_VIOLATION));
    }

    let mut full = Vec::with_capacity(if prefix.is_empty() {
        path.len()
    } else {
        prefix.len() + 1 + path.len()
    });
    if !prefix.is_empty() {
        full.extend_from_slice(prefix);
        full.push(b'\\');
    }
    full.extend_from_slice(path);

    if full.contains(&0) {
        return Ok(None);
    }
    let Ok(full_str) = std::str::from_utf8(&full) else {
        return Ok(None);
    };
    let mut wide: Vec<u16> = full_str.encode_utf16().collect();
    wide.push(0);
    if wide.len() > 260 {
        return Ok(None);
    }
    Ok(Some(wide))
}

#[cfg(windows)]
mod win32 {
    pub type Handle = *mut core::ffi::c_void;
    pub const INVALID_HANDLE_VALUE: Handle = (-1isize) as Handle;
    pub const INVALID_FILE_ATTRIBUTES: u32 = 0xFFFF_FFFF;
    pub const GENERIC_WRITE: u32 = 0x4000_0000;
    pub const FILE_SHARE_READ: u32 = 0x0000_0001;
    pub const CREATE_ALWAYS: u32 = 2;
    pub const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        pub fn GetFileAttributesW(lpFileName: *const u16) -> u32;
        pub fn CreateFileW(
            lpFileName: *const u16,
            dwDesiredAccess: u32,
            dwShareMode: u32,
            lpSecurityAttributes: *const core::ffi::c_void,
            dwCreationDisposition: u32,
            dwFlagsAndAttributes: u32,
            hTemplateFile: Handle,
        ) -> Handle;
        pub fn WriteFile(
            hFile: Handle,
            lpBuffer: *const u8,
            nNumberOfBytesToWrite: u32,
            lpNumberOfBytesWritten: *mut u32,
            lpOverlapped: *mut core::ffi::c_void,
        ) -> i32;
        pub fn CloseHandle(hObject: Handle) -> i32;
    }
}

#[cfg(windows)]
fn fs_exists_os(wide_path: &[u16]) -> bool {
    // SAFETY: `wide_path` is NUL-terminated.
    let attrs = unsafe { win32::GetFileAttributesW(wide_path.as_ptr()) };
    attrs != win32::INVALID_FILE_ATTRIBUTES
}

#[cfg(windows)]
fn fs_write_os(wide_path: &[u16], data: &[u8]) -> bool {
    // SAFETY: `wide_path` is NUL-terminated and all flags match SPEC "File System Rule".
    let handle = unsafe {
        win32::CreateFileW(
            wide_path.as_ptr(),
            win32::GENERIC_WRITE,
            win32::FILE_SHARE_READ,
            core::ptr::null(),
            win32::CREATE_ALWAYS,
            win32::FILE_ATTRIBUTE_NORMAL,
            core::ptr::null_mut(),
        )
    };
    if handle == win32::INVALID_HANDLE_VALUE || handle.is_null() {
        return false;
    }

    let mut written_total = 0usize;
    let mut ok = true;
    while written_total < data.len() {
        let remaining = data.len() - written_total;
        let chunk_len = remaining.min(u32::MAX as usize) as u32;
        let mut written_now: u32 = 0;
        // SAFETY: `handle` is open and `data[written_total..]` has at least `chunk_len` valid bytes.
        let res = unsafe {
            win32::WriteFile(
                handle,
                data[written_total..].as_ptr(),
                chunk_len,
                &mut written_now,
                core::ptr::null_mut(),
            )
        };
        if res == 0 || written_now == 0 {
            ok = false;
            break;
        }
        written_total += written_now as usize;
    }

    // SAFETY: `handle` was opened by `CreateFileW` above and is closed once here.
    let closed = unsafe { win32::CloseHandle(handle) };
    ok && closed != 0
}

#[cfg(not(windows))]
fn fs_exists_os(wide_path: &[u16]) -> bool {
    let without_nul = wide_path.split(|&c| c == 0).next().unwrap_or(&[]);
    let Ok(path) = String::from_utf16(without_nul) else {
        return false;
    };
    std::path::Path::new(&path).exists()
}

#[cfg(not(windows))]
fn fs_write_os(wide_path: &[u16], data: &[u8]) -> bool {
    let without_nul = wide_path.split(|&c| c == 0).next().unwrap_or(&[]);
    let Ok(path) = String::from_utf16(without_nul) else {
        return false;
    };
    std::fs::write(path, data).is_ok()
}
