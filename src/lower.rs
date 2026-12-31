//! Lowering of the checked program to IR. The rule numbers below refer to the contract in `ir`.

use crate::ast::{BinOp, ParamMode, Program, UnaryOp};
use crate::ir::*;
use crate::sema::{
    CheckedFn, CheckedProgram, LocalId, LocalKind, PrintOp, TArg, TBlock, TExpr, TExprKind, TStmt,
    Ty,
};

/// Lower a checked program to IR that satisfies every invariant listed in `ir`.
pub fn lower(_program: &Program, checked: &CheckedProgram) -> IrModule {
    let mut module = IrModule::new();
    for (i, f) in checked.funcs.iter().enumerate() {
        let func = FnLower::new(checked, &mut module, f.ret).run(FuncId(i as u32), f);
        module.funcs.push(func);
    }
    module.entry = checked.main.map(|main| {
        if checked.funcs[main].num_params == 0 {
            return FuncId(main as u32);
        }
        let id = FuncId(module.funcs.len() as u32);
        let f = &checked.funcs[main];
        let func = FnLower::new(checked, &mut module, f.ret).entry_wrapper(id, main);
        module.funcs.push(func);
        id
    });
    module
}

/// IR type of a value held in one register; `None` for `Unit` and for types held in memory.
fn scalar_ty(ty: Ty) -> Option<ScalarTy> {
    match ty {
        Ty::I64 => Some(ScalarTy::I64),
        Ty::U64 | Ty::Stdio => Some(ScalarTy::U64),
        Ty::Bool => Some(ScalarTy::Bool),
        _ => None,
    }
}

/// `str`, `Fs`, `FsRead` and structs: passed by address and returned through a hidden pointer.
fn in_memory(ty: Ty) -> bool {
    matches!(ty, Ty::Str | Ty::Fs | Ty::FsRead | Ty::Struct(_))
}

/// Result of evaluating an expression.
#[derive(Clone, Copy)]
enum Val {
    Unit,
    Scalar(Reg),
    /// Address of a value that must be used before any later code can assign to it.
    Mem(Reg),
}

/// Where a local lives.
#[derive(Clone, Copy)]
enum Storage {
    /// Not declared yet, or a `Unit` local.
    None,
    Slot(Slot),
    /// Address received from the caller.
    Ptr(Reg),
    /// Scalar parameter that is never assigned.
    Value(Reg),
}

struct Pending {
    insts: Vec<IrInst>,
    term: Option<IrTerm>,
}

struct FnLower<'a> {
    checked: &'a CheckedProgram,
    module: &'a mut IrModule,
    ret: Ty,
    /// Hidden result pointer (rule 9).
    sret: Option<Reg>,
    slots: Vec<SlotDecl>,
    num_regs: u32,
    blocks: Vec<Pending>,
    cur: BlockId,
    locals: Vec<Storage>,
    /// `(continue target, break target)` of each enclosing loop.
    loops: Vec<(BlockId, BlockId)>,
}

impl<'a> FnLower<'a> {
    fn new(checked: &'a CheckedProgram, module: &'a mut IrModule, ret: Ty) -> Self {
        FnLower {
            checked,
            module,
            ret,
            sret: None,
            slots: Vec::new(),
            num_regs: 0,
            blocks: vec![Pending {
                insts: Vec::new(),
                term: None,
            }],
            cur: BlockId(0),
            locals: Vec::new(),
            loops: Vec::new(),
        }
    }

    fn run(mut self, id: FuncId, f: &CheckedFn) -> IrFunc {
        let mut params = Vec::new();
        if in_memory(f.ret) {
            self.sret = Some(self.reg());
            params.push(ScalarTy::Ptr);
        }
        self.locals = vec![Storage::None; f.locals.len()];
        for (i, p) in f.locals[..f.num_params].iter().enumerate() {
            let reg = self.reg();
            let by_mut = p.kind == LocalKind::Param(ParamMode::Mut);
            match scalar_ty(p.ty) {
                Some(ty) if !by_mut => {
                    params.push(ty);
                    self.locals[i] = Storage::Value(reg);
                }
                _ => {
                    params.push(ScalarTy::Ptr);
                    self.locals[i] = Storage::Ptr(reg);
                }
            }
        }
        for (i, l) in f.locals.iter().enumerate().skip(f.num_params) {
            if self.checked.size_of(l.ty) > 0 {
                self.locals[i] = Storage::Slot(self.slot(l.ty, &l.name));
            }
        }
        self.ret_value(&f.body);
        self.finish(id, &f.name, params, f.is_test)
    }

    /// Entry point that passes the root capabilities to a `main` with parameters.
    fn entry_wrapper(mut self, id: FuncId, main: usize) -> IrFunc {
        let checked = self.checked;
        let f = &checked.funcs[main];
        let mut args = Vec::new();
        for p in &f.locals[..f.num_params] {
            let by_mut = p.kind == LocalKind::Param(ParamMode::Mut);
            if p.ty == Ty::Stdio && !by_mut {
                args.push(self.konst(ScalarTy::U64, 0));
                continue;
            }
            let addr = self.temp(p.ty, &p.name);
            if p.ty == Ty::Fs {
                let ptr = self.konst(ScalarTy::Ptr, 0);
                let len = self.konst(ScalarTy::U64, 0);
                self.store_pair(addr, ptr, len);
            } else {
                let zero = self.konst(ScalarTy::U64, 0);
                self.store(addr, zero);
            }
            args.push(addr);
        }
        let dst = scalar_ty(f.ret).map(|_| self.reg());
        self.emit(IrInst::Call {
            dst,
            callee: FuncId(main as u32),
            args,
        });
        self.terminate(IrTerm::Return(dst));
        self.finish(id, "<entry>", Vec::new(), false)
    }

    fn finish(self, id: FuncId, name: &str, params: Vec<ScalarTy>, is_test: bool) -> IrFunc {
        let ret_ty = scalar_ty(self.ret).unwrap_or(ScalarTy::Unit);
        let blocks = self
            .blocks
            .into_iter()
            .enumerate()
            .map(|(i, b)| IrBlock {
                id: BlockId(i as u32),
                insts: b.insts,
                term: b.term.expect("every block is terminated"),
            })
            .collect();
        IrFunc {
            id,
            name: name.to_string(),
            params,
            ret_ty,
            slots: self.slots,
            num_regs: self.num_regs,
            blocks,
            is_test,
        }
    }

    // ---- Building blocks ----

    fn reg(&mut self) -> Reg {
        let r = Reg(self.num_regs);
        self.num_regs += 1;
        r
    }

    fn emit(&mut self, inst: IrInst) {
        self.blocks[self.cur.0 as usize].insts.push(inst);
    }

    fn new_block(&mut self) -> BlockId {
        self.blocks.push(Pending {
            insts: Vec::new(),
            term: None,
        });
        BlockId(self.blocks.len() as u32 - 1)
    }

    fn terminate(&mut self, term: IrTerm) {
        let block = &mut self.blocks[self.cur.0 as usize];
        debug_assert!(block.term.is_none());
        block.term = Some(term);
    }

    /// End the current block and continue in a new one that nothing jumps to.
    fn terminate_dead(&mut self, term: IrTerm) {
        self.terminate(term);
        self.cur = self.new_block();
    }

    fn jump_to(&mut self, target: BlockId) {
        self.terminate(IrTerm::Jump(target));
        self.cur = target;
    }

    fn slot(&mut self, ty: Ty, name: &str) -> Slot {
        let id = Slot(self.slots.len() as u32);
        self.slots.push(SlotDecl {
            id,
            size_bytes: self.checked.size_of(ty),
            debug_name: name.to_string(),
        });
        id
    }

    fn slot_addr(&mut self, slot: Slot) -> Reg {
        let dst = self.reg();
        self.emit(IrInst::SlotAddr { dst, slot });
        dst
    }

    /// Address of a new slot.
    fn temp(&mut self, ty: Ty, name: &str) -> Reg {
        let slot = self.slot(ty, name);
        self.slot_addr(slot)
    }

    fn konst(&mut self, ty: ScalarTy, value: u64) -> Reg {
        let dst = self.reg();
        self.emit(IrInst::ConstInt { dst, ty, value });
        dst
    }

    fn offset(&mut self, base: Reg, offset_bytes: u32) -> Reg {
        if offset_bytes == 0 {
            return base;
        }
        let dst = self.reg();
        self.emit(IrInst::PtrOffset {
            dst,
            base,
            offset_bytes,
        });
        dst
    }

    fn load(&mut self, ty: ScalarTy, addr: Reg) -> Reg {
        let dst = self.reg();
        self.emit(IrInst::Load64 { dst, ty, addr });
        dst
    }

    fn store(&mut self, addr: Reg, val: Reg) {
        self.emit(IrInst::Store64 { addr, val });
    }

    fn binary(&mut self, op: IrBinOp, lhs: Reg, rhs: Reg) -> Reg {
        let dst = self.reg();
        self.emit(IrInst::Binary { dst, op, lhs, rhs });
        dst
    }

    /// Load a `str`, `Fs` or `FsRead` into `(ptr, len)`.
    fn load_pair(&mut self, addr: Reg) -> (Reg, Reg) {
        let ptr = self.load(ScalarTy::Ptr, addr);
        let len_addr = self.offset(addr, 8);
        let len = self.load(ScalarTy::U64, len_addr);
        (ptr, len)
    }

    fn store_pair(&mut self, addr: Reg, ptr: Reg, len: Reg) {
        self.store(addr, ptr);
        let len_addr = self.offset(addr, 8);
        self.store(len_addr, len);
    }

    fn store_val(&mut self, addr: Reg, val: Val, ty: Ty) {
        match val {
            Val::Unit => {}
            Val::Scalar(r) => self.store(addr, r),
            Val::Mem(src_addr) => {
                let size_bytes = self.checked.size_of(ty);
                self.emit(IrInst::MemCopy {
                    dst_addr: addr,
                    src_addr,
                    size_bytes,
                });
            }
        }
    }

    /// The value of type `ty` stored at `addr`.
    fn read(&mut self, addr: Reg, ty: Ty) -> Val {
        match scalar_ty(ty) {
            Some(s) => Val::Scalar(self.load(s, addr)),
            None => Val::Mem(addr),
        }
    }

    // ---- Statements ----

    /// Evaluate `e` and return it from the function.
    fn ret_value(&mut self, e: &TExpr) {
        let term = match self.sret {
            Some(dst) => {
                // The caller passes a fresh slot, so writing it early cannot be observed.
                self.expr_into(e, dst);
                IrTerm::Return(None)
            }
            None => match self.expr(e) {
                Val::Scalar(r) => IrTerm::Return(Some(r)),
                _ => IrTerm::Return(None),
            },
        };
        self.terminate(term);
    }

    fn block(&mut self, b: &TBlock) -> Val {
        for s in &b.stmts {
            self.stmt(s);
        }
        match &b.tail {
            Some(e) => self.expr(e),
            None => Val::Unit,
        }
    }

    fn stmt(&mut self, s: &TStmt) {
        match s {
            TStmt::Let { local, value } => match self.locals[*local] {
                Storage::Slot(slot) => {
                    let addr = self.slot_addr(slot);
                    self.expr_into(value, addr);
                }
                _ => {
                    self.expr(value);
                }
            },
            TStmt::Assign { target, op, value } => self.assign(target, *op, value),
            TStmt::Return(value) => {
                match value {
                    Some(e) => self.ret_value(e),
                    None => self.terminate(IrTerm::Return(None)),
                }
                self.cur = self.new_block();
            }
            TStmt::While { cond, body } => {
                let head = self.new_block();
                let body_bb = self.new_block();
                let exit = self.new_block();
                self.jump_to(head);
                self.loops.push((head, exit));
                let cond = self.scalar(cond);
                self.terminate(IrTerm::Branch {
                    cond,
                    then_bb: body_bb,
                    else_bb: exit,
                });
                self.cur = body_bb;
                self.expr(body);
                self.loops.pop();
                self.terminate(IrTerm::Jump(head));
                self.cur = exit;
            }
            TStmt::For {
                var,
                start,
                end,
                body,
            } => {
                let first = self.scalar(start);
                let last = self.scalar(end);
                let Storage::Slot(slot) = self.locals[*var] else {
                    unreachable!("a loop variable is an integer in a slot")
                };
                let (ty, less) = match start.ty {
                    Ty::U64 => (ScalarTy::U64, IrBinOp::ULt),
                    _ => (ScalarTy::I64, IrBinOp::SLt),
                };
                let head = self.new_block();
                let body_bb = self.new_block();
                let step = self.new_block();
                let exit = self.new_block();
                let addr = self.slot_addr(slot);
                self.store(addr, first);
                self.jump_to(head);
                let i = self.load(ty, addr);
                let cond = self.binary(less, i, last);
                self.terminate(IrTerm::Branch {
                    cond,
                    then_bb: body_bb,
                    else_bb: exit,
                });
                self.cur = body_bb;
                self.loops.push((step, exit));
                self.expr(body);
                self.loops.pop();
                self.jump_to(step);
                // `i < last` held in this iteration, so the increment cannot overflow.
                let one = self.konst(ty, 1);
                let next = self.binary(IrBinOp::Add, i, one);
                self.store(addr, next);
                self.terminate(IrTerm::Jump(head));
                self.cur = exit;
            }
            TStmt::Loop { body } => {
                let head = self.new_block();
                let exit = self.new_block();
                self.jump_to(head);
                self.loops.push((head, exit));
                self.expr(body);
                self.loops.pop();
                self.terminate(IrTerm::Jump(head));
                self.cur = exit;
            }
            TStmt::Break => {
                let (_, exit) = *self.loops.last().expect("checked by sema");
                self.terminate_dead(IrTerm::Jump(exit));
            }
            TStmt::Continue => {
                let (next, _) = *self.loops.last().expect("checked by sema");
                self.terminate_dead(IrTerm::Jump(next));
            }
            TStmt::Assert(cond) => {
                let cond = self.scalar(cond);
                self.trap_unless(cond, trap::ASSERT_FAILED);
            }
            TStmt::Expr(e) => {
                self.expr(e);
            }
        }
    }

    /// Continue only if `cond` is true.
    fn trap_unless(&mut self, cond: Reg, code: u32) {
        let ok = self.new_block();
        let fail = self.new_block();
        self.terminate(IrTerm::Branch {
            cond,
            then_bb: ok,
            else_bb: fail,
        });
        self.cur = fail;
        self.terminate(IrTerm::Trap { code });
        self.cur = ok;
    }

    fn assign(&mut self, target: &TExpr, op: Option<BinOp>, value: &TExpr) {
        if self.checked.size_of(target.ty) == 0 {
            self.expr(value);
            return;
        }
        let Some(op) = op else {
            // The value may refer to the target, so it is complete before the store.
            let val = self.expr(value);
            let addr = self.place(target);
            self.store_val(addr, val, target.ty);
            return;
        };
        let addr = self.place(target);
        let ty = scalar_ty(target.ty).expect("compound assignment is on integers");
        let old = self.load(ty, addr);
        let rhs = self.scalar(value);
        let new = self.binary(ir_op(op, target.ty), old, rhs);
        self.store(addr, new);
    }

    // ---- Expressions ----

    /// Address of a mutable variable or a field of one. Iterative.
    fn place(&mut self, mut e: &TExpr) -> Reg {
        let mut offsets = Vec::new();
        loop {
            match &e.kind {
                TExprKind::Local(id) => {
                    let mut addr = self.local_addr(*id);
                    for off in offsets.into_iter().rev() {
                        addr = self.offset(addr, off);
                    }
                    return addr;
                }
                TExprKind::Field { base, offset } => {
                    offsets.push(*offset);
                    e = base;
                }
                _ => unreachable!("sema only builds places from locals and fields"),
            }
        }
    }

    fn local_addr(&mut self, id: LocalId) -> Reg {
        match self.locals[id] {
            Storage::Slot(slot) => self.slot_addr(slot),
            Storage::Ptr(reg) => reg,
            Storage::Value(_) | Storage::None => unreachable!("local has no address"),
        }
    }

    fn scalar(&mut self, e: &TExpr) -> Reg {
        match self.expr(e) {
            Val::Scalar(r) => r,
            _ => unreachable!("expected a scalar, found `{:?}`", e.ty),
        }
    }

    /// Evaluate a `str`, `Fs` or `FsRead` to `(ptr, len)`.
    fn pair(&mut self, e: &TExpr) -> (Reg, Reg) {
        if let TExprKind::Str(s) = &e.kind {
            return self.str_lit(s);
        }
        match self.expr(e) {
            Val::Mem(addr) => self.load_pair(addr),
            _ => unreachable!("expected a pointer and length, found `{:?}`", e.ty),
        }
    }

    fn str_lit(&mut self, s: &str) -> (Reg, Reg) {
        let str_id = self.module.intern_str(s);
        let ptr = self.reg();
        self.emit(IrInst::StrAddr { dst: ptr, str_id });
        let len = self.konst(ScalarTy::U64, s.len() as u64);
        (ptr, len)
    }

    /// Evaluate `e` and store it at `dst`, which `e` itself has no way to refer to.
    fn expr_into(&mut self, e: &TExpr, dst: Reg) {
        match &e.kind {
            TExprKind::Str(s) => {
                let (ptr, len) = self.str_lit(s);
                self.store_pair(dst, ptr, len);
            }
            TExprKind::StructLit(fields) => {
                if fields.is_empty() {
                    let zero = self.konst(ScalarTy::U64, 0);
                    self.store(dst, zero);
                }
                for (offset, value) in fields {
                    let addr = self.offset(dst, *offset);
                    self.expr_into(value, addr);
                }
            }
            _ => {
                let val = self.expr(e);
                self.store_val(dst, val, e.ty);
            }
        }
    }

    fn expr(&mut self, e: &TExpr) -> Val {
        match &e.kind {
            TExprKind::Int(v) => {
                let ty = scalar_ty(e.ty).expect("integer literal has an integer type");
                Val::Scalar(self.konst(ty, *v))
            }
            TExprKind::Bool(b) => Val::Scalar(self.konst(ScalarTy::Bool, u64::from(*b))),
            TExprKind::Unit => Val::Unit,
            TExprKind::Str(_) | TExprKind::StructLit(_) => {
                let addr = self.temp(e.ty, "tmp");
                self.expr_into(e, addr);
                Val::Mem(addr)
            }
            TExprKind::Local(id) => match self.locals[*id] {
                Storage::None => Val::Unit,
                Storage::Value(reg) => Val::Scalar(reg),
                Storage::Slot(_) | Storage::Ptr(_) => {
                    let addr = self.local_addr(*id);
                    self.read(addr, e.ty)
                }
            },
            TExprKind::Field { .. } => {
                // Iteratively unwind nested field projections so 5,000-deep struct chains use O(1) stack.
                let mut offsets = Vec::new();
                let mut cur = e;
                while let TExprKind::Field { base, offset } = &cur.kind {
                    offsets.push(*offset);
                    cur = base;
                }
                let Val::Mem(mut addr) = self.expr(cur) else {
                    unreachable!("field access on a non-struct")
                };
                for off in offsets.into_iter().rev() {
                    addr = self.offset(addr, off);
                }
                self.read(addr, e.ty)
            }
            TExprKind::Unary { .. } => {
                let mut ops = Vec::new();
                let mut cur = e;
                while let TExprKind::Unary { op, expr } = &cur.kind {
                    ops.push(*op);
                    cur = expr;
                }
                let mut val = self.scalar(cur);
                for op in ops.into_iter().rev() {
                    let ir_uop = match op {
                        UnaryOp::Neg => IrUnaryOp::Neg,
                        UnaryOp::Not => IrUnaryOp::BoolNot,
                        UnaryOp::BitNot => IrUnaryOp::BitNot,
                    };
                    let dst = self.reg();
                    self.emit(IrInst::Unary {
                        dst,
                        op: ir_uop,
                        val,
                    });
                    val = dst;
                }
                Val::Scalar(val)
            }
            TExprKind::Binary { .. } => {
                // Unwind left-leaning binary chains iteratively so 5,000+ chained ops never
                // overflow the Rust stack during lowering.
                let mut links: Vec<(BinOp, Ty, &TExpr)> = Vec::new();
                let mut cur = e;
                while let TExprKind::Binary { op, lhs, rhs } = &cur.kind {
                    links.push((*op, lhs.ty, rhs.as_ref()));
                    cur = lhs;
                }
                links.reverse();
                let mut acc = self.scalar(cur);
                for (op, lhs_ty, rhs) in links {
                    if matches!(op, BinOp::And | BinOp::Or) {
                        acc = self.short_circuit_from_lhs(op == BinOp::And, acc, rhs);
                    } else {
                        let r = self.scalar(rhs);
                        acc = self.binary(ir_op(op, lhs_ty), acc, r);
                    }
                }
                Val::Scalar(acc)
            }
            TExprKind::Call { func, args } => self.call(*func, args, e.ty),
            TExprKind::Print { receiver, op, arg } => {
                if let Some(io) = receiver {
                    self.expr(io);
                }
                self.print(*op, arg);
                Val::Unit
            }
            TExprKind::FsReadOnly { fs, prefix } => {
                self.expr(fs); // The root authority has an empty prefix: nothing to combine.
                let (ptr, len) = self.pair(prefix);
                let zero = self.konst(ScalarTy::U64, 0);
                let non_empty = self.binary(IrBinOp::Ne, len, zero);
                self.trap_unless(non_empty, trap::CAP_SCOPE_VIOLATION);
                let addr = self.temp(Ty::FsRead, "read_only");
                self.store_pair(addr, ptr, len);
                Val::Mem(addr)
            }
            TExprKind::FsExists { fs, path } => {
                let (prefix_ptr, prefix_len) = self.pair(fs);
                let (path_ptr, path_len) = self.pair(path);
                let dst = self.reg();
                self.emit(IrInst::Effect(EffectOp::FsExists {
                    prefix_ptr,
                    prefix_len,
                    path_ptr,
                    path_len,
                    dst,
                }));
                Val::Scalar(dst)
            }
            TExprKind::FsWriteText { fs, path, data } => {
                let (prefix_ptr, prefix_len) = self.pair(fs);
                let (path_ptr, path_len) = self.pair(path);
                let (data_ptr, data_len) = self.pair(data);
                let dst = self.reg();
                self.emit(IrInst::Effect(EffectOp::FsWriteStr {
                    prefix_ptr,
                    prefix_len,
                    path_ptr,
                    path_len,
                    data_ptr,
                    data_len,
                    dst,
                }));
                Val::Scalar(dst)
            }
            TExprKind::If {
                cond,
                then_branch,
                else_branch,
            } => self.if_expr(cond, then_branch, else_branch.as_deref(), e.ty),
            TExprKind::Block(b) => self.block(b),
            TExprKind::NeverTo(inner) => {
                self.expr(inner);
                // Unreachable from here on; the value only has to be well-formed.
                match scalar_ty(e.ty) {
                    Some(ty) => Val::Scalar(self.konst(ty, 0)),
                    None if in_memory(e.ty) => Val::Mem(self.temp(e.ty, "unreachable")),
                    None => Val::Unit,
                }
            }
            TExprKind::Error => unreachable!("sema reported an error for this program"),
        }
    }

    fn short_circuit_from_lhs(&mut self, is_and: bool, l: Reg, rhs: &TExpr) -> Reg {
        let slot = self.slot(Ty::Bool, if is_and { "and" } else { "or" });
        let addr = self.slot_addr(slot);
        self.store(addr, l);
        let rhs_bb = self.new_block();
        let join = self.new_block();
        let (then_bb, else_bb) = if is_and { (rhs_bb, join) } else { (join, rhs_bb) };
        self.terminate(IrTerm::Branch {
            cond: l,
            then_bb,
            else_bb,
        });
        self.cur = rhs_bb;
        let r = self.scalar(rhs);
        self.store(addr, r);
        self.jump_to(join);
        self.load(ScalarTy::Bool, addr)
    }

    fn if_expr(&mut self, cond: &TExpr, then_e: &TExpr, else_e: Option<&TExpr>, ty: Ty) -> Val {
        let cond = self.scalar(cond);
        let result = (self.checked.size_of(ty) > 0).then(|| self.temp(ty, "if"));
        let then_bb = self.new_block();
        let join = self.new_block();
        let else_bb = if else_e.is_some() { self.new_block() } else { join };
        self.terminate(IrTerm::Branch {
            cond,
            then_bb,
            else_bb,
        });
        for (bb, branch) in [(then_bb, Some(then_e)), (else_bb, else_e)] {
            let Some(branch) = branch else { continue };
            self.cur = bb;
            match result {
                Some(addr) => self.expr_into(branch, addr),
                None => {
                    self.expr(branch);
                }
            }
            self.terminate(IrTerm::Jump(join));
        }
        self.cur = join;
        match result {
            Some(addr) => self.read(addr, ty),
            None => Val::Unit,
        }
    }

    fn call(&mut self, func: usize, args: &[TArg], ret: Ty) -> Val {
        let mut regs = Vec::new();
        for a in args {
            let reg = if a.by_mut {
                self.place(&a.expr)
            } else {
                match self.expr(&a.expr) {
                    Val::Scalar(r) => r,
                    Val::Mem(addr) if a.snapshot => {
                        let copy = self.temp(a.expr.ty, "arg");
                        self.store_val(copy, Val::Mem(addr), a.expr.ty);
                        copy
                    }
                    Val::Mem(addr) => addr,
                    Val::Unit => unreachable!("there are no `unit` parameters"),
                }
            };
            regs.push(reg);
        }
        let result = in_memory(ret).then(|| self.temp(ret, "ret"));
        if let Some(addr) = result {
            regs.insert(0, addr);
        }
        let dst = scalar_ty(ret).map(|_| self.reg());
        self.emit(IrInst::Call {
            dst,
            callee: FuncId(func as u32),
            args: regs,
        });
        match (result, dst) {
            (Some(addr), _) => Val::Mem(addr),
            (None, Some(r)) => Val::Scalar(r),
            (None, None) => Val::Unit,
        }
    }

    fn print(&mut self, op: PrintOp, arg: &TExpr) {
        let effect = match op {
            PrintOp::Str { stderr, newline } => {
                let (ptr, len) = self.pair(arg);
                EffectOp::PrintStr {
                    ptr,
                    len,
                    stderr,
                    newline,
                }
            }
            PrintOp::I64 { newline } => EffectOp::PrintI64 {
                val: self.scalar(arg),
                newline,
            },
            PrintOp::U64 { newline } => EffectOp::PrintU64 {
                val: self.scalar(arg),
                newline,
            },
            PrintOp::Bool { newline } => EffectOp::PrintBool {
                val: self.scalar(arg),
                newline,
            },
        };
        self.emit(IrInst::Effect(effect));
    }
}

/// IR operator for operands of type `ty`.
fn ir_op(op: BinOp, ty: Ty) -> IrBinOp {
    let pick = |signed, unsigned| if ty == Ty::U64 { unsigned } else { signed };
    match op {
        BinOp::Add => IrBinOp::Add,
        BinOp::Sub => IrBinOp::Sub,
        BinOp::Mul => IrBinOp::Mul,
        BinOp::Div => pick(IrBinOp::SDiv, IrBinOp::UDiv),
        BinOp::Mod => pick(IrBinOp::SRem, IrBinOp::URem),
        BinOp::BitAnd => IrBinOp::BitAnd,
        BinOp::BitOr => IrBinOp::BitOr,
        BinOp::BitXor => IrBinOp::BitXor,
        BinOp::Shl => IrBinOp::Shl,
        BinOp::Shr => pick(IrBinOp::AShr, IrBinOp::LShr),
        BinOp::Eq => IrBinOp::Eq,
        BinOp::Ne => IrBinOp::Ne,
        BinOp::Lt => pick(IrBinOp::SLt, IrBinOp::ULt),
        BinOp::Le => pick(IrBinOp::SLe, IrBinOp::ULe),
        BinOp::Gt => pick(IrBinOp::SGt, IrBinOp::UGt),
        BinOp::Ge => pick(IrBinOp::SGe, IrBinOp::UGe),
        BinOp::And | BinOp::Or => unreachable!("lowered to branches"),
    }
}
