//! Structural IR verifier: checks the invariants documented in `ir`.

use std::collections::HashMap;

use crate::ir::{
    trap, EffectOp, IrBinOp, IrFunc, IrInst, IrModule, IrTerm, IrUnaryOp, Reg, ScalarTy,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DefLoc {
    Param,
    Inst { block: usize, inst: usize },
}

/// Check the statically decidable invariants of `ir`: indices, single definition, dominance,
/// operand/argument/return types, constant ranges, slot and copy sizes, test and entry signatures.
/// The first violation is returned as a message. Initialization and pointer bounds are left to
/// `interp`, which checks them at run time.
///
/// `compile_to_ir` always runs this after lowering, so `interp` and `x64` may assume verified IR.
/// Tests that build IR by hand must call it themselves.
pub fn verify(module: &IrModule) -> Result<(), String> {
    if module.funcs.len() > u32::MAX as usize {
        return Err("too many functions in module".to_string());
    }
    if module.strings.len() > u32::MAX as usize {
        return Err("too many strings in module".to_string());
    }

    for (fi, func) in module.funcs.iter().enumerate() {
        if func.id.0 as usize != fi {
            return Err(format!(
                "function index mismatch: funcs[{fi}].id is FuncId({})",
                func.id.0
            ));
        }
    }

    if let Some(entry_id) = module.entry {
        let entry_idx = entry_id.0 as usize;
        let entry_fn = module.funcs.get(entry_idx).ok_or_else(|| {
            format!(
                "entry FuncId({}) is out of bounds ({} functions)",
                entry_id.0,
                module.funcs.len()
            )
        })?;
        if !entry_fn.params.is_empty() {
            return Err(format!(
                "entry function '{}' (#{}) must have 0 params, found {}",
                entry_fn.name,
                entry_id.0,
                entry_fn.params.len()
            ));
        }
        if !matches!(entry_fn.ret_ty, ScalarTy::I64 | ScalarTy::Unit) {
            return Err(format!(
                "entry function '{}' (#{}) must return I64 or Unit, found {:?}",
                entry_fn.name, entry_id.0, entry_fn.ret_ty
            ));
        }
    }

    for func in &module.funcs {
        verify_func(module, func)?;
    }

    Ok(())
}

fn verify_func(module: &IrModule, func: &IrFunc) -> Result<(), String> {
    let fname = format!("fn #{} '{}'", func.id.0, func.name);

    if func.is_test {
        if !func.params.is_empty() {
            return Err(format!(
                "{fname}: test function must have 0 params, found {}",
                func.params.len()
            ));
        }
        if func.ret_ty != ScalarTy::Unit {
            return Err(format!(
                "{fname}: test function must return Unit, found {:?}",
                func.ret_ty
            ));
        }
    }

    if func.blocks.is_empty() {
        return Err(format!("{fname}: function must have at least one block"));
    }

    if func.params.len() as u64 > func.num_regs as u64 {
        return Err(format!(
            "{fname}: params.len() ({}) exceeds num_regs ({})",
            func.params.len(),
            func.num_regs
        ));
    }

    for (pi, &ty) in func.params.iter().enumerate() {
        if ty == ScalarTy::Unit {
            return Err(format!("{fname}: param r{pi} must not have type Unit"));
        }
    }

    for (si, slot) in func.slots.iter().enumerate() {
        if slot.id.0 as usize != si {
            return Err(format!(
                "{fname}: slot index mismatch: slots[{si}].id is Slot({})",
                slot.id.0
            ));
        }
        if slot.size_bytes == 0 || slot.size_bytes % 8 != 0 {
            return Err(format!(
                "{fname}: slot s{} has invalid size_bytes {} (must be non-zero multiple of 8)",
                slot.id.0, slot.size_bytes
            ));
        }
    }

    for (bi, block) in func.blocks.iter().enumerate() {
        if block.id.0 as usize != bi {
            return Err(format!(
                "{fname}: block index mismatch: blocks[{bi}].id is BlockId({})",
                block.id.0
            ));
        }
    }

    // Pass 1: validate all static indices, constants, sizes, call/return signatures,
    // register bounds, and single-definition across all blocks (reachable and unreachable).
    let mut def_loc: HashMap<u32, DefLoc> = HashMap::new();
    let mut reg_ty: HashMap<u32, ScalarTy> = HashMap::new();

    for (pi, &ty) in func.params.iter().enumerate() {
        let r = pi as u32;
        def_loc.insert(r, DefLoc::Param);
        reg_ty.insert(r, ty);
    }

    let check_reg_bound = |r: Reg, ctx: &str| -> Result<(), String> {
        if r.0 >= func.num_regs {
            Err(format!(
                "{fname} {ctx}: register r{} out of bounds (num_regs = {})",
                r.0, func.num_regs
            ))
        } else {
            Ok(())
        }
    };

    let record_def = |def_loc: &mut HashMap<u32, DefLoc>,
                      reg_ty: &mut HashMap<u32, ScalarTy>,
                      dst: Reg,
                      loc: DefLoc,
                      known_ty: Option<ScalarTy>,
                      ctx: &str|
     -> Result<(), String> {
        if dst.0 >= func.num_regs {
            return Err(format!(
                "{fname} {ctx}: defined register r{} out of bounds (num_regs = {})",
                dst.0, func.num_regs
            ));
        }
        if let Some(prev) = def_loc.insert(dst.0, loc) {
            return Err(format!(
                "{fname} {ctx}: register r{} defined more than once (previous definition: {prev:?})",
                dst.0
            ));
        }
        if let Some(ty) = known_ty {
            reg_ty.insert(dst.0, ty);
        }
        Ok(())
    };

    for (bi, block) in func.blocks.iter().enumerate() {
        for (ii, inst) in block.insts.iter().enumerate() {
            let ctx = format!("bb{bi}[{ii}]");
            let loc = DefLoc::Inst { block: bi, inst: ii };
            match inst {
                IrInst::ConstInt { dst, ty, value } => {
                    if *ty == ScalarTy::Unit {
                        return Err(format!("{fname} {ctx}: ConstInt cannot have type Unit"));
                    }
                    if *ty == ScalarTy::Bool && *value > 1 {
                        return Err(format!(
                            "{fname} {ctx}: Bool ConstInt value {value} must be 0 or 1"
                        ));
                    }
                    if *ty == ScalarTy::Ptr && *value != 0 {
                        return Err(format!(
                            "{fname} {ctx}: Ptr ConstInt value {value} must be 0"
                        ));
                    }
                    record_def(&mut def_loc, &mut reg_ty, *dst, loc, Some(*ty), &ctx)?;
                }
                IrInst::StrAddr { dst, str_id } => {
                    if str_id.0 as usize >= module.strings.len() {
                        return Err(format!(
                            "{fname} {ctx}: StrId({}) out of bounds ({} strings)",
                            str_id.0,
                            module.strings.len()
                        ));
                    }
                    record_def(
                        &mut def_loc,
                        &mut reg_ty,
                        *dst,
                        loc,
                        Some(ScalarTy::Ptr),
                        &ctx,
                    )?;
                }
                IrInst::SlotAddr { dst, slot } => {
                    if slot.0 as usize >= func.slots.len() {
                        return Err(format!(
                            "{fname} {ctx}: Slot({}) out of bounds ({} slots)",
                            slot.0,
                            func.slots.len()
                        ));
                    }
                    record_def(
                        &mut def_loc,
                        &mut reg_ty,
                        *dst,
                        loc,
                        Some(ScalarTy::Ptr),
                        &ctx,
                    )?;
                }
                IrInst::PtrOffset { dst, base, .. } => {
                    check_reg_bound(*base, &ctx)?;
                    record_def(
                        &mut def_loc,
                        &mut reg_ty,
                        *dst,
                        loc,
                        Some(ScalarTy::Ptr),
                        &ctx,
                    )?;
                }
                IrInst::Load64 { dst, ty, addr } => {
                    if *ty == ScalarTy::Unit {
                        return Err(format!("{fname} {ctx}: Load64 cannot have type Unit"));
                    }
                    check_reg_bound(*addr, &ctx)?;
                    record_def(&mut def_loc, &mut reg_ty, *dst, loc, Some(*ty), &ctx)?;
                }
                IrInst::Store64 { addr, val } => {
                    check_reg_bound(*addr, &ctx)?;
                    check_reg_bound(*val, &ctx)?;
                }
                IrInst::MemCopy {
                    dst_addr,
                    src_addr,
                    size_bytes,
                } => {
                    if *size_bytes == 0 || *size_bytes % 8 != 0 {
                        return Err(format!(
                            "{fname} {ctx}: MemCopy size_bytes {size_bytes} must be non-zero multiple of 8"
                        ));
                    }
                    check_reg_bound(*dst_addr, &ctx)?;
                    check_reg_bound(*src_addr, &ctx)?;
                }
                IrInst::Unary { dst, op, val } => {
                    check_reg_bound(*val, &ctx)?;
                    let known_ty = match op {
                        IrUnaryOp::Neg => Some(ScalarTy::I64),
                        IrUnaryOp::BoolNot => Some(ScalarTy::Bool),
                        IrUnaryOp::BitNot => None,
                    };
                    record_def(&mut def_loc, &mut reg_ty, *dst, loc, known_ty, &ctx)?;
                }
                IrInst::Binary { dst, op, lhs, rhs } => {
                    check_reg_bound(*lhs, &ctx)?;
                    check_reg_bound(*rhs, &ctx)?;
                    let known_ty = binary_fixed_result_ty(*op);
                    record_def(&mut def_loc, &mut reg_ty, *dst, loc, known_ty, &ctx)?;
                }
                IrInst::Call { dst, callee, args } => {
                    let callee_fn = module.funcs.get(callee.0 as usize).ok_or_else(|| {
                        format!(
                            "{fname} {ctx}: callee FuncId({}) out of bounds ({} functions)",
                            callee.0,
                            module.funcs.len()
                        )
                    })?;
                    if args.len() != callee_fn.params.len() {
                        return Err(format!(
                            "{fname} {ctx}: call to '{}' (#{}) expects {} args, got {}",
                            callee_fn.name,
                            callee.0,
                            callee_fn.params.len(),
                            args.len()
                        ));
                    }
                    for &arg in args {
                        check_reg_bound(arg, &ctx)?;
                    }
                    match (dst, callee_fn.ret_ty) {
                        (None, ScalarTy::Unit) => {}
                        (Some(_), ScalarTy::Unit) => {
                            return Err(format!(
                                "{fname} {ctx}: call to '{}' (#{}) returns Unit, dst must be None",
                                callee_fn.name, callee.0
                            ));
                        }
                        (None, ret_ty) => {
                            return Err(format!(
                                "{fname} {ctx}: call to '{}' (#{}) returns {ret_ty:?}, must assign to dst",
                                callee_fn.name, callee.0
                            ));
                        }
                        (Some(d), ret_ty) => {
                            record_def(&mut def_loc, &mut reg_ty, *d, loc, Some(ret_ty), &ctx)?;
                        }
                    }
                }
                IrInst::Effect(eff) => match eff {
                    EffectOp::PrintStr { ptr, len, .. } => {
                        check_reg_bound(*ptr, &ctx)?;
                        check_reg_bound(*len, &ctx)?;
                    }
                    EffectOp::PrintI64 { val, .. }
                    | EffectOp::PrintU64 { val, .. }
                    | EffectOp::PrintBool { val, .. } => {
                        check_reg_bound(*val, &ctx)?;
                    }
                    EffectOp::FsExists {
                        prefix_ptr,
                        prefix_len,
                        path_ptr,
                        path_len,
                        dst,
                    } => {
                        check_reg_bound(*prefix_ptr, &ctx)?;
                        check_reg_bound(*prefix_len, &ctx)?;
                        check_reg_bound(*path_ptr, &ctx)?;
                        check_reg_bound(*path_len, &ctx)?;
                        record_def(
                            &mut def_loc,
                            &mut reg_ty,
                            *dst,
                            loc,
                            Some(ScalarTy::Bool),
                            &ctx,
                        )?;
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
                        check_reg_bound(*prefix_ptr, &ctx)?;
                        check_reg_bound(*prefix_len, &ctx)?;
                        check_reg_bound(*path_ptr, &ctx)?;
                        check_reg_bound(*path_len, &ctx)?;
                        check_reg_bound(*data_ptr, &ctx)?;
                        check_reg_bound(*data_len, &ctx)?;
                        record_def(
                            &mut def_loc,
                            &mut reg_ty,
                            *dst,
                            loc,
                            Some(ScalarTy::Bool),
                            &ctx,
                        )?;
                    }
                },
            }
        }

        let tctx = format!("bb{bi}.term");
        match &block.term {
            IrTerm::Jump(target) => {
                if target.0 as usize >= func.blocks.len() {
                    return Err(format!(
                        "{fname} {tctx}: jump target BlockId({}) out of bounds ({} blocks)",
                        target.0,
                        func.blocks.len()
                    ));
                }
            }
            IrTerm::Branch {
                cond,
                then_bb,
                else_bb,
            } => {
                check_reg_bound(*cond, &tctx)?;
                if then_bb.0 as usize >= func.blocks.len() {
                    return Err(format!(
                        "{fname} {tctx}: branch then BlockId({}) out of bounds ({} blocks)",
                        then_bb.0,
                        func.blocks.len()
                    ));
                }
                if else_bb.0 as usize >= func.blocks.len() {
                    return Err(format!(
                        "{fname} {tctx}: branch else BlockId({}) out of bounds ({} blocks)",
                        else_bb.0,
                        func.blocks.len()
                    ));
                }
            }
            IrTerm::Return(None) => {
                if func.ret_ty != ScalarTy::Unit {
                    return Err(format!(
                        "{fname} {tctx}: bare Return(None) requires ret_ty Unit, found {:?}",
                        func.ret_ty
                    ));
                }
            }
            IrTerm::Return(Some(r)) => {
                check_reg_bound(*r, &tctx)?;
                if func.ret_ty == ScalarTy::Unit {
                    return Err(format!(
                        "{fname} {tctx}: Return(Some(r{})) invalid for Unit function",
                        r.0
                    ));
                }
            }
            IrTerm::Trap { code } => {
                if *code == trap::STACK_OVERFLOW {
                    return Err(format!(
                        "{fname} {tctx}: IrTerm::Trap cannot use STACK_OVERFLOW (0x{:08X})",
                        trap::STACK_OVERFLOW
                    ));
                }
            }
        }
    }

    // Pass 2: compute reachability and dominator tree from blocks[0] using
    // Cooper-Harvey-Kennedy (iterative, stack-safe).
    let dom = DomInfo::compute(&func.blocks);

    // Pass 3: check dominance and types on reachable blocks in RPO order.
    // Because every strict dominator precedes its dominated blocks in RPO,
    // every dominated register definition is already resolved before its use.
    for &bi in &dom.rpo {
        let block = &func.blocks[bi];
        for (ii, inst) in block.insts.iter().enumerate() {
            let ctx = format!("bb{bi}[{ii}]");
            let check_use = |r: Reg,
                             def_loc: &HashMap<u32, DefLoc>,
                             reg_ty: &HashMap<u32, ScalarTy>|
             -> Result<ScalarTy, String> {
                let loc = def_loc.get(&r.0).ok_or_else(|| {
                    format!("{fname} {ctx}: use of undefined register r{}", r.0)
                })?;
                if !dom_check(*loc, bi, ii, &dom) {
                    return Err(format!(
                        "{fname} {ctx}: register r{} is not dominated by its definition ({loc:?})",
                        r.0
                    ));
                }
                reg_ty.get(&r.0).copied().ok_or_else(|| {
                    format!("{fname} {ctx}: register r{} has unresolved type", r.0)
                })
            };

            match inst {
                IrInst::ConstInt { .. } | IrInst::StrAddr { .. } | IrInst::SlotAddr { .. } => {}
                IrInst::PtrOffset { base, .. } => {
                    let bty = check_use(*base, &def_loc, &reg_ty)?;
                    expect_ty(&fname, &ctx, "PtrOffset.base", *base, bty, ScalarTy::Ptr)?;
                }
                IrInst::Load64 { addr, .. } => {
                    let aty = check_use(*addr, &def_loc, &reg_ty)?;
                    expect_ty(&fname, &ctx, "Load64.addr", *addr, aty, ScalarTy::Ptr)?;
                }
                IrInst::Store64 { addr, val } => {
                    let aty = check_use(*addr, &def_loc, &reg_ty)?;
                    let vty = check_use(*val, &def_loc, &reg_ty)?;
                    expect_ty(&fname, &ctx, "Store64.addr", *addr, aty, ScalarTy::Ptr)?;
                    if vty == ScalarTy::Unit {
                        return Err(format!(
                            "{fname} {ctx}: Store64.val r{} cannot have type Unit",
                            val.0
                        ));
                    }
                }
                IrInst::MemCopy {
                    dst_addr, src_addr, ..
                } => {
                    let dty = check_use(*dst_addr, &def_loc, &reg_ty)?;
                    let sty = check_use(*src_addr, &def_loc, &reg_ty)?;
                    expect_ty(&fname, &ctx, "MemCopy.dst_addr", *dst_addr, dty, ScalarTy::Ptr)?;
                    expect_ty(&fname, &ctx, "MemCopy.src_addr", *src_addr, sty, ScalarTy::Ptr)?;
                }
                IrInst::Unary { dst, op, val } => {
                    let vty = check_use(*val, &def_loc, &reg_ty)?;
                    let rty = check_unary(&fname, &ctx, *op, *val, vty)?;
                    reg_ty.entry(dst.0).or_insert(rty);
                }
                IrInst::Binary { dst, op, lhs, rhs } => {
                    let lty = check_use(*lhs, &def_loc, &reg_ty)?;
                    let rty = check_use(*rhs, &def_loc, &reg_ty)?;
                    let res_ty = check_binary(&fname, &ctx, *op, *lhs, lty, *rhs, rty)?;
                    reg_ty.entry(dst.0).or_insert(res_ty);
                }
                IrInst::Call { callee, args, .. } => {
                    let callee_fn = &module.funcs[callee.0 as usize];
                    for (ai, (&arg, &expected)) in
                        args.iter().zip(callee_fn.params.iter()).enumerate()
                    {
                        let aty = check_use(arg, &def_loc, &reg_ty)?;
                        if aty != expected {
                            return Err(format!(
                                "{fname} {ctx}: call arg {ai} (r{}) has type {aty:?}, expected {expected:?}",
                                arg.0
                            ));
                        }
                    }
                }
                IrInst::Effect(eff) => {
                    check_effect_uses(&fname, &ctx, eff, &mut |r| {
                        check_use(r, &def_loc, &reg_ty)
                    })?;
                }
            }
        }

        let tctx = format!("bb{bi}.term");
        let term_ii = block.insts.len();
        let check_term_use = |r: Reg| -> Result<ScalarTy, String> {
            let loc = def_loc.get(&r.0).ok_or_else(|| {
                format!("{fname} {tctx}: use of undefined register r{}", r.0)
            })?;
            if !dom_check(*loc, bi, term_ii, &dom) {
                return Err(format!(
                    "{fname} {tctx}: register r{} is not dominated by its definition ({loc:?})",
                    r.0
                ));
            }
            reg_ty.get(&r.0).copied().ok_or_else(|| {
                format!("{fname} {tctx}: register r{} has unresolved type", r.0)
            })
        };

        match &block.term {
            IrTerm::Jump(_) | IrTerm::Trap { .. } | IrTerm::Return(None) => {}
            IrTerm::Branch { cond, .. } => {
                let cty = check_term_use(*cond)?;
                expect_ty(&fname, &tctx, "Branch.cond", *cond, cty, ScalarTy::Bool)?;
            }
            IrTerm::Return(Some(r)) => {
                let rty = check_term_use(*r)?;
                if rty != func.ret_ty {
                    return Err(format!(
                        "{fname} {tctx}: Return register r{} has type {rty:?}, expected {:?}",
                        r.0, func.ret_ty
                    ));
                }
            }
        }
    }

    Ok(())
}

fn binary_fixed_result_ty(op: IrBinOp) -> Option<ScalarTy> {
    match op {
        IrBinOp::SDiv | IrBinOp::SRem | IrBinOp::AShr => Some(ScalarTy::I64),
        IrBinOp::UDiv | IrBinOp::URem | IrBinOp::LShr => Some(ScalarTy::U64),
        IrBinOp::Eq
        | IrBinOp::Ne
        | IrBinOp::SLt
        | IrBinOp::SLe
        | IrBinOp::SGt
        | IrBinOp::SGe
        | IrBinOp::ULt
        | IrBinOp::ULe
        | IrBinOp::UGt
        | IrBinOp::UGe => Some(ScalarTy::Bool),
        IrBinOp::Add
        | IrBinOp::Sub
        | IrBinOp::Mul
        | IrBinOp::BitAnd
        | IrBinOp::BitOr
        | IrBinOp::BitXor
        | IrBinOp::Shl => None,
    }
}

fn expect_ty(
    fname: &str,
    ctx: &str,
    role: &str,
    reg: Reg,
    actual: ScalarTy,
    expected: ScalarTy,
) -> Result<(), String> {
    if actual != expected {
        Err(format!(
            "{fname} {ctx}: {role} (r{}) has type {actual:?}, expected {expected:?}",
            reg.0
        ))
    } else {
        Ok(())
    }
}

fn check_unary(
    fname: &str,
    ctx: &str,
    op: IrUnaryOp,
    val: Reg,
    vty: ScalarTy,
) -> Result<ScalarTy, String> {
    match op {
        IrUnaryOp::Neg => {
            expect_ty(fname, ctx, "Unary::Neg", val, vty, ScalarTy::I64)?;
            Ok(ScalarTy::I64)
        }
        IrUnaryOp::BoolNot => {
            expect_ty(fname, ctx, "Unary::BoolNot", val, vty, ScalarTy::Bool)?;
            Ok(ScalarTy::Bool)
        }
        IrUnaryOp::BitNot => match vty {
            ScalarTy::I64 | ScalarTy::U64 => Ok(vty),
            _ => Err(format!(
                "{fname} {ctx}: Unary::BitNot (r{}) requires I64 or U64, found {vty:?}",
                val.0
            )),
        },
    }
}

fn check_binary(
    fname: &str,
    ctx: &str,
    op: IrBinOp,
    lhs: Reg,
    lty: ScalarTy,
    rhs: Reg,
    rty: ScalarTy,
) -> Result<ScalarTy, String> {
    if lty == ScalarTy::Ptr || lty == ScalarTy::Unit {
        return Err(format!(
            "{fname} {ctx}: Binary::{op:?} lhs (r{}) cannot have type {lty:?}",
            lhs.0
        ));
    }
    if rty == ScalarTy::Ptr || rty == ScalarTy::Unit {
        return Err(format!(
            "{fname} {ctx}: Binary::{op:?} rhs (r{}) cannot have type {rty:?}",
            rhs.0
        ));
    }

    let is_int = |t: ScalarTy| matches!(t, ScalarTy::I64 | ScalarTy::U64);

    match op {
        IrBinOp::Add
        | IrBinOp::Sub
        | IrBinOp::Mul
        | IrBinOp::BitAnd
        | IrBinOp::BitOr
        | IrBinOp::BitXor => {
            if !is_int(lty) {
                return Err(format!(
                    "{fname} {ctx}: Binary::{op:?} requires I64 or U64 operands, found lhs {lty:?}"
                ));
            }
            if lty != rty {
                return Err(format!(
                    "{fname} {ctx}: Binary::{op:?} operand type mismatch: {lty:?} vs {rty:?}"
                ));
            }
            Ok(lty)
        }
        IrBinOp::SDiv | IrBinOp::SRem => {
            expect_ty(fname, ctx, "Binary lhs", lhs, lty, ScalarTy::I64)?;
            expect_ty(fname, ctx, "Binary rhs", rhs, rty, ScalarTy::I64)?;
            Ok(ScalarTy::I64)
        }
        IrBinOp::UDiv | IrBinOp::URem => {
            expect_ty(fname, ctx, "Binary lhs", lhs, lty, ScalarTy::U64)?;
            expect_ty(fname, ctx, "Binary rhs", rhs, rty, ScalarTy::U64)?;
            Ok(ScalarTy::U64)
        }
        IrBinOp::Shl => {
            if !is_int(lty) || !is_int(rty) {
                return Err(format!(
                    "{fname} {ctx}: Binary::Shl requires I64/U64 operands, found {lty:?} and {rty:?}"
                ));
            }
            Ok(lty)
        }
        IrBinOp::AShr => {
            expect_ty(fname, ctx, "Binary::AShr lhs", lhs, lty, ScalarTy::I64)?;
            if !is_int(rty) {
                return Err(format!(
                    "{fname} {ctx}: Binary::AShr shift count must be I64 or U64, found {rty:?}"
                ));
            }
            Ok(ScalarTy::I64)
        }
        IrBinOp::LShr => {
            expect_ty(fname, ctx, "Binary::LShr lhs", lhs, lty, ScalarTy::U64)?;
            if !is_int(rty) {
                return Err(format!(
                    "{fname} {ctx}: Binary::LShr shift count must be I64 or U64, found {rty:?}"
                ));
            }
            Ok(ScalarTy::U64)
        }
        IrBinOp::Eq | IrBinOp::Ne => {
            if !matches!(lty, ScalarTy::I64 | ScalarTy::U64 | ScalarTy::Bool) {
                return Err(format!(
                    "{fname} {ctx}: Binary::{op:?} requires I64, U64, or Bool operands, found {lty:?}"
                ));
            }
            if lty != rty {
                return Err(format!(
                    "{fname} {ctx}: Binary::{op:?} operand type mismatch: {lty:?} vs {rty:?}"
                ));
            }
            Ok(ScalarTy::Bool)
        }
        IrBinOp::SLt | IrBinOp::SLe | IrBinOp::SGt | IrBinOp::SGe => {
            expect_ty(fname, ctx, "Binary lhs", lhs, lty, ScalarTy::I64)?;
            expect_ty(fname, ctx, "Binary rhs", rhs, rty, ScalarTy::I64)?;
            Ok(ScalarTy::Bool)
        }
        IrBinOp::ULt | IrBinOp::ULe | IrBinOp::UGt | IrBinOp::UGe => {
            expect_ty(fname, ctx, "Binary lhs", lhs, lty, ScalarTy::U64)?;
            expect_ty(fname, ctx, "Binary rhs", rhs, rty, ScalarTy::U64)?;
            Ok(ScalarTy::Bool)
        }
    }
}

fn check_effect_uses(
    fname: &str,
    ctx: &str,
    eff: &EffectOp,
    check_use: &mut impl FnMut(Reg) -> Result<ScalarTy, String>,
) -> Result<(), String> {
    match eff {
        EffectOp::PrintStr { ptr, len, .. } => {
            let pty = check_use(*ptr)?;
            let lty = check_use(*len)?;
            expect_ty(fname, ctx, "PrintStr.ptr", *ptr, pty, ScalarTy::Ptr)?;
            expect_ty(fname, ctx, "PrintStr.len", *len, lty, ScalarTy::U64)?;
        }
        EffectOp::PrintI64 { val, .. } => {
            let vty = check_use(*val)?;
            expect_ty(fname, ctx, "PrintI64.val", *val, vty, ScalarTy::I64)?;
        }
        EffectOp::PrintU64 { val, .. } => {
            let vty = check_use(*val)?;
            expect_ty(fname, ctx, "PrintU64.val", *val, vty, ScalarTy::U64)?;
        }
        EffectOp::PrintBool { val, .. } => {
            let vty = check_use(*val)?;
            expect_ty(fname, ctx, "PrintBool.val", *val, vty, ScalarTy::Bool)?;
        }
        EffectOp::FsExists {
            prefix_ptr,
            prefix_len,
            path_ptr,
            path_len,
            ..
        } => {
            let pp = check_use(*prefix_ptr)?;
            let pl = check_use(*prefix_len)?;
            let fp = check_use(*path_ptr)?;
            let fl = check_use(*path_len)?;
            expect_ty(fname, ctx, "FsExists.prefix_ptr", *prefix_ptr, pp, ScalarTy::Ptr)?;
            expect_ty(fname, ctx, "FsExists.prefix_len", *prefix_len, pl, ScalarTy::U64)?;
            expect_ty(fname, ctx, "FsExists.path_ptr", *path_ptr, fp, ScalarTy::Ptr)?;
            expect_ty(fname, ctx, "FsExists.path_len", *path_len, fl, ScalarTy::U64)?;
        }
        EffectOp::FsWriteStr {
            prefix_ptr,
            prefix_len,
            path_ptr,
            path_len,
            data_ptr,
            data_len,
            ..
        } => {
            let pp = check_use(*prefix_ptr)?;
            let pl = check_use(*prefix_len)?;
            let fp = check_use(*path_ptr)?;
            let fl = check_use(*path_len)?;
            let dp = check_use(*data_ptr)?;
            let dl = check_use(*data_len)?;
            expect_ty(fname, ctx, "FsWriteStr.prefix_ptr", *prefix_ptr, pp, ScalarTy::Ptr)?;
            expect_ty(fname, ctx, "FsWriteStr.prefix_len", *prefix_len, pl, ScalarTy::U64)?;
            expect_ty(fname, ctx, "FsWriteStr.path_ptr", *path_ptr, fp, ScalarTy::Ptr)?;
            expect_ty(fname, ctx, "FsWriteStr.path_len", *path_len, fl, ScalarTy::U64)?;
            expect_ty(fname, ctx, "FsWriteStr.data_ptr", *data_ptr, dp, ScalarTy::Ptr)?;
            expect_ty(fname, ctx, "FsWriteStr.data_len", *data_len, dl, ScalarTy::U64)?;
        }
    }
    Ok(())
}

struct DomInfo {
    /// Reachable block IDs in reverse postorder (rpo[0] == 0).
    rpo: Vec<usize>,
    /// Block ID -> index in `rpo` (`None` if unreachable).
    rpo_idx: Vec<Option<usize>>,
    /// Dominator tree DFS entry/exit times indexed by RPO index.
    tin: Vec<usize>,
    tout: Vec<usize>,
}

impl DomInfo {
    fn compute(blocks: &[crate::ir::IrBlock]) -> Self {
        let num_blocks = blocks.len();

        // Iterative DFS to compute postorder from block 0.
        let mut visited = vec![false; num_blocks];
        let mut postorder = Vec::with_capacity(num_blocks);
        let mut stack: Vec<(usize, usize)> = vec![(0, 0)];
        visited[0] = true;

        while let Some((b, step)) = stack.pop() {
            let mut next_target = None;
            match &blocks[b].term {
                IrTerm::Jump(t) => {
                    if step == 0 {
                        stack.push((b, 1));
                        next_target = Some(t.0 as usize);
                    }
                }
                IrTerm::Branch {
                    then_bb, else_bb, ..
                } => {
                    if step == 0 {
                        stack.push((b, 1));
                        next_target = Some(then_bb.0 as usize);
                    } else if step == 1 {
                        stack.push((b, 2));
                        next_target = Some(else_bb.0 as usize);
                    }
                }
                IrTerm::Return(_) | IrTerm::Trap { .. } => {}
            }

            if let Some(t) = next_target {
                if !visited[t] {
                    visited[t] = true;
                    stack.push((t, 0));
                }
            } else {
                postorder.push(b);
            }
        }

        let rpo: Vec<usize> = postorder.into_iter().rev().collect();
        let n = rpo.len();
        let mut rpo_idx = vec![None; num_blocks];
        for (ri, &bi) in rpo.iter().enumerate() {
            rpo_idx[bi] = Some(ri);
        }

        // Build reachable predecessor lists in RPO numbering.
        let mut preds_rpo: Vec<Vec<usize>> = vec![Vec::new(); n];
        for (ri, &bi) in rpo.iter().enumerate() {
            match &blocks[bi].term {
                IrTerm::Jump(t) => {
                    if let Some(ti) = rpo_idx[t.0 as usize] {
                        preds_rpo[ti].push(ri);
                    }
                }
                IrTerm::Branch {
                    then_bb, else_bb, ..
                } => {
                    if let Some(ti) = rpo_idx[then_bb.0 as usize] {
                        preds_rpo[ti].push(ri);
                    }
                    if let Some(ei) = rpo_idx[else_bb.0 as usize] {
                        preds_rpo[ei].push(ri);
                    }
                }
                IrTerm::Return(_) | IrTerm::Trap { .. } => {}
            }
        }

        // Cooper-Harvey-Kennedy iterative dominator algorithm.
        const UNDEF: usize = usize::MAX;
        let mut idom = vec![UNDEF; n];
        idom[0] = 0;

        let intersect = |mut b1: usize, mut b2: usize, idom: &[usize]| -> usize {
            while b1 != b2 {
                while b1 > b2 {
                    b1 = idom[b1];
                }
                while b2 > b1 {
                    b2 = idom[b2];
                }
            }
            b1
        };

        let mut changed = true;
        while changed {
            changed = false;
            for b in 1..n {
                let mut new_idom = UNDEF;
                for &p in &preds_rpo[b] {
                    if idom[p] == UNDEF {
                        continue;
                    }
                    if new_idom == UNDEF {
                        new_idom = p;
                    } else {
                        new_idom = intersect(p, new_idom, &idom);
                    }
                }
                if new_idom != UNDEF && idom[b] != new_idom {
                    idom[b] = new_idom;
                    changed = true;
                }
            }
        }

        // Build dominator tree children and compute DFS entry/exit timestamps for O(1) queries.
        let mut children: Vec<Vec<usize>> = vec![Vec::new(); n];
        for b in 1..n {
            if idom[b] != UNDEF {
                children[idom[b]].push(b);
            }
        }

        let mut tin = vec![0usize; n];
        let mut tout = vec![0usize; n];
        let mut timer = 0usize;
        let mut dom_stack: Vec<(usize, usize)> = vec![(0, 0)];
        tin[0] = timer;
        timer += 1;

        while let Some((u, ci)) = dom_stack.pop() {
            if ci < children[u].len() {
                dom_stack.push((u, ci + 1));
                let v = children[u][ci];
                tin[v] = timer;
                timer += 1;
                dom_stack.push((v, 0));
            } else {
                tout[u] = timer;
            }
        }

        Self {
            rpo,
            rpo_idx,
            tin,
            tout,
        }
    }

    fn strictly_dominates(&self, def_block: usize, use_block: usize) -> bool {
        let (Some(d), Some(u)) = (self.rpo_idx[def_block], self.rpo_idx[use_block]) else {
            return false;
        };
        d != u && self.tin[d] <= self.tin[u] && self.tout[u] <= self.tout[d]
    }
}

fn dom_check(loc: DefLoc, use_block: usize, use_inst: usize, dom: &DomInfo) -> bool {
    match loc {
        DefLoc::Param => true,
        DefLoc::Inst { block, inst } => {
            if block == use_block {
                inst < use_inst
            } else {
                dom.strictly_dominates(block, use_block)
            }
        }
    }
}
