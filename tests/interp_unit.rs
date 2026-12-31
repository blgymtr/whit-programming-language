//! Comprehensive unit tests for the Whit reference IR interpreter (`src/interp.rs`).

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use whit::interp::{run_entry, run_func, RunOutcome};
use whit::ir::{
    trap, BlockId, EffectOp, FuncId, IrBinOp, IrBlock, IrFunc, IrInst, IrModule, IrTerm,
    IrUnaryOp, Reg, ScalarTy, Slot, SlotDecl,
};

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("whit_interp_unit_{label}_{pid}_{id}"));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[allow(clippy::too_many_arguments)]
fn single_block_func(
    id: u32,
    name: &str,
    params: Vec<ScalarTy>,
    ret_ty: ScalarTy,
    slots: Vec<SlotDecl>,
    num_regs: u32,
    insts: Vec<IrInst>,
    term: IrTerm,
) -> IrFunc {
    IrFunc {
        id: FuncId(id),
        name: name.to_string(),
        params,
        ret_ty,
        slots,
        num_regs,
        blocks: vec![IrBlock {
            id: BlockId(0),
            insts,
            term,
        }],
        is_test: false,
    }
}

fn run_binop(op: IrBinOp, lhs_ty: ScalarTy, lhs: u64, rhs_ty: ScalarTy, rhs: u64) -> RunOutcome {
    let ret_ty = match op {
        IrBinOp::Eq
        | IrBinOp::Ne
        | IrBinOp::SLt
        | IrBinOp::SLe
        | IrBinOp::SGt
        | IrBinOp::SGe
        | IrBinOp::ULt
        | IrBinOp::ULe
        | IrBinOp::UGt
        | IrBinOp::UGe => ScalarTy::Bool,
        _ => lhs_ty,
    };
    let mut m = IrModule::new();
    m.funcs.push(single_block_func(
        0,
        "binop",
        vec![lhs_ty, rhs_ty],
        ret_ty,
        vec![],
        3,
        vec![IrInst::Binary {
            dst: Reg(2),
            op,
            lhs: Reg(0),
            rhs: Reg(1),
        }],
        IrTerm::Return(Some(Reg(2))),
    ));
    run_func(&m, FuncId(0), &[lhs, rhs])
}

fn run_unop(op: IrUnaryOp, ty: ScalarTy, val: u64) -> RunOutcome {
    let mut m = IrModule::new();
    m.funcs.push(single_block_func(
        0,
        "unop",
        vec![ty],
        ty,
        vec![],
        2,
        vec![IrInst::Unary {
            dst: Reg(1),
            op,
            val: Reg(0),
        }],
        IrTerm::Return(Some(Reg(1))),
    ));
    run_func(&m, FuncId(0), &[val])
}

fn assert_ok_val(out: &RunOutcome, expected_raw: u64) {
    assert_eq!(out.internal_error, None, "unexpected internal error");
    assert_eq!(out.trapped, None, "unexpected trap");
    assert_eq!(out.raw_return, expected_raw);
    assert_eq!(out.exit_code, expected_raw as u32);
}

#[test]
fn binop_wrapping_arithmetic_and_bitwise_boundaries() {
    let vals: [u64; 6] = [
        0,
        1,
        (-1i64) as u64,
        i64::MIN as u64,
        i64::MAX as u64,
        u64::MAX,
    ];

    for &ty in &[ScalarTy::I64, ScalarTy::U64] {
        for &a in &vals {
            for &b in &vals {
                assert_ok_val(&run_binop(IrBinOp::Add, ty, a, ty, b), a.wrapping_add(b));
                assert_ok_val(&run_binop(IrBinOp::Sub, ty, a, ty, b), a.wrapping_sub(b));
                assert_ok_val(&run_binop(IrBinOp::Mul, ty, a, ty, b), a.wrapping_mul(b));
                assert_ok_val(&run_binop(IrBinOp::BitAnd, ty, a, ty, b), a & b);
                assert_ok_val(&run_binop(IrBinOp::BitOr, ty, a, ty, b), a | b);
                assert_ok_val(&run_binop(IrBinOp::BitXor, ty, a, ty, b), a ^ b);
            }
        }
    }

    // Explicit wraparound identities
    assert_ok_val(
        &run_binop(IrBinOp::Add, ScalarTy::I64, i64::MAX as u64, ScalarTy::I64, 1),
        i64::MIN as u64,
    );
    assert_ok_val(
        &run_binop(IrBinOp::Sub, ScalarTy::I64, i64::MIN as u64, ScalarTy::I64, 1),
        i64::MAX as u64,
    );
    assert_ok_val(
        &run_binop(
            IrBinOp::Mul,
            ScalarTy::I64,
            i64::MIN as u64,
            ScalarTy::I64,
            (-1i64) as u64,
        ),
        i64::MIN as u64,
    );
    assert_ok_val(
        &run_binop(IrBinOp::Add, ScalarTy::U64, u64::MAX, ScalarTy::U64, 1),
        0,
    );
    assert_ok_val(
        &run_binop(IrBinOp::Sub, ScalarTy::U64, 0, ScalarTy::U64, 1),
        u64::MAX,
    );
}

#[test]
fn binop_shifts_boundaries_and_mixed_shift_count_types() {
    let vals: [u64; 6] = [
        0,
        1,
        (-1i64) as u64,
        i64::MIN as u64,
        i64::MAX as u64,
        u64::MAX,
    ];
    let counts: [u64; 7] = [0, 1, 63, 64, 65, (-1i64) as u64, u64::MAX];

    for &lhs_ty in &[ScalarTy::I64, ScalarTy::U64] {
        for &rhs_ty in &[ScalarTy::I64, ScalarTy::U64] {
            for &a in &vals {
                for &c in &counts {
                    let s = (c & 63) as u32;
                    assert_ok_val(
                        &run_binop(IrBinOp::Shl, lhs_ty, a, rhs_ty, c),
                        a.wrapping_shl(s),
                    );
                }
            }
        }
    }

    for &rhs_ty in &[ScalarTy::I64, ScalarTy::U64] {
        for &a in &vals {
            for &c in &counts {
                let s = (c & 63) as u32;
                assert_ok_val(
                    &run_binop(IrBinOp::AShr, ScalarTy::I64, a, rhs_ty, c),
                    ((a as i64).wrapping_shr(s)) as u64,
                );
                assert_ok_val(
                    &run_binop(IrBinOp::LShr, ScalarTy::U64, a, rhs_ty, c),
                    a.wrapping_shr(s),
                );
            }
        }
    }

    // Key sign-extension vs zero-extension checks
    assert_ok_val(
        &run_binop(IrBinOp::AShr, ScalarTy::I64, i64::MIN as u64, ScalarTy::I64, 63),
        (-1i64) as u64,
    );
    assert_ok_val(
        &run_binop(IrBinOp::AShr, ScalarTy::I64, i64::MIN as u64, ScalarTy::U64, 64),
        i64::MIN as u64,
    );
    assert_ok_val(
        &run_binop(IrBinOp::AShr, ScalarTy::I64, i64::MIN as u64, ScalarTy::I64, 65),
        (i64::MIN >> 1) as u64,
    );
    assert_ok_val(
        &run_binop(IrBinOp::LShr, ScalarTy::U64, u64::MAX, ScalarTy::U64, 63),
        1,
    );
    assert_ok_val(
        &run_binop(IrBinOp::LShr, ScalarTy::U64, u64::MAX, ScalarTy::I64, 64),
        u64::MAX,
    );
    assert_ok_val(
        &run_binop(IrBinOp::LShr, ScalarTy::U64, u64::MAX, ScalarTy::U64, 65),
        u64::MAX >> 1,
    );
}

#[test]
fn binop_div_rem_valid_and_trap_101() {
    let vals: [u64; 6] = [
        0,
        1,
        (-1i64) as u64,
        i64::MIN as u64,
        i64::MAX as u64,
        u64::MAX,
    ];

    for &a in &vals {
        for &b in &vals {
            let sa = a as i64;
            let sb = b as i64;

            let sdiv = run_binop(IrBinOp::SDiv, ScalarTy::I64, a, ScalarTy::I64, b);
            let srem = run_binop(IrBinOp::SRem, ScalarTy::I64, a, ScalarTy::I64, b);
            if sb == 0 || (sa == i64::MIN && sb == -1) {
                assert_eq!(sdiv.trapped, Some(trap::DIV_ERROR));
                assert_eq!(sdiv.exit_code, trap::DIV_ERROR);
                assert_eq!(sdiv.raw_return, 0);
                assert_eq!(sdiv.internal_error, None);

                assert_eq!(srem.trapped, Some(trap::DIV_ERROR));
                assert_eq!(srem.exit_code, trap::DIV_ERROR);
                assert_eq!(srem.raw_return, 0);
                assert_eq!(srem.internal_error, None);
            } else {
                assert_ok_val(&sdiv, sa.wrapping_div(sb) as u64);
                assert_ok_val(&srem, sa.wrapping_rem(sb) as u64);
            }

            let udiv = run_binop(IrBinOp::UDiv, ScalarTy::U64, a, ScalarTy::U64, b);
            let urem = run_binop(IrBinOp::URem, ScalarTy::U64, a, ScalarTy::U64, b);
            match (a.checked_div(b), a.checked_rem(b)) {
                (Some(q), Some(r)) => {
                    assert_ok_val(&udiv, q);
                    assert_ok_val(&urem, r);
                }
                _ => {
                    assert_eq!(udiv.trapped, Some(trap::DIV_ERROR));
                    assert_eq!(udiv.exit_code, trap::DIV_ERROR);
                    assert_eq!(urem.trapped, Some(trap::DIV_ERROR));
                    assert_eq!(urem.exit_code, trap::DIV_ERROR);
                }
            }
        }
    }
}

#[test]
fn binop_comparisons_and_unary_ops() {
    let vals: [u64; 6] = [
        0,
        1,
        (-1i64) as u64,
        i64::MIN as u64,
        i64::MAX as u64,
        u64::MAX,
    ];

    for &a in &vals {
        for &b in &vals {
            let sa = a as i64;
            let sb = b as i64;

            for &ty in &[ScalarTy::I64, ScalarTy::U64] {
                assert_ok_val(&run_binop(IrBinOp::Eq, ty, a, ty, b), u64::from(a == b));
                assert_ok_val(&run_binop(IrBinOp::Ne, ty, a, ty, b), u64::from(a != b));
            }
            assert_ok_val(
                &run_binop(IrBinOp::SLt, ScalarTy::I64, a, ScalarTy::I64, b),
                u64::from(sa < sb),
            );
            assert_ok_val(
                &run_binop(IrBinOp::SLe, ScalarTy::I64, a, ScalarTy::I64, b),
                u64::from(sa <= sb),
            );
            assert_ok_val(
                &run_binop(IrBinOp::SGt, ScalarTy::I64, a, ScalarTy::I64, b),
                u64::from(sa > sb),
            );
            assert_ok_val(
                &run_binop(IrBinOp::SGe, ScalarTy::I64, a, ScalarTy::I64, b),
                u64::from(sa >= sb),
            );
            assert_ok_val(
                &run_binop(IrBinOp::ULt, ScalarTy::U64, a, ScalarTy::U64, b),
                u64::from(a < b),
            );
            assert_ok_val(
                &run_binop(IrBinOp::ULe, ScalarTy::U64, a, ScalarTy::U64, b),
                u64::from(a <= b),
            );
            assert_ok_val(
                &run_binop(IrBinOp::UGt, ScalarTy::U64, a, ScalarTy::U64, b),
                u64::from(a > b),
            );
            assert_ok_val(
                &run_binop(IrBinOp::UGe, ScalarTy::U64, a, ScalarTy::U64, b),
                u64::from(a >= b),
            );
        }

        // Unary Neg and BitNot
        assert_ok_val(
            &run_unop(IrUnaryOp::Neg, ScalarTy::I64, a),
            (a as i64).wrapping_neg() as u64,
        );
        assert_ok_val(&run_unop(IrUnaryOp::BitNot, ScalarTy::I64, a), !a);
        assert_ok_val(&run_unop(IrUnaryOp::BitNot, ScalarTy::U64, a), !a);
    }

    // Bool Eq/Ne and BoolNot
    for &a in &[0u64, 1u64] {
        assert_ok_val(&run_unop(IrUnaryOp::BoolNot, ScalarTy::Bool, a), a ^ 1);
        for &b in &[0u64, 1u64] {
            assert_ok_val(
                &run_binop(IrBinOp::Eq, ScalarTy::Bool, a, ScalarTy::Bool, b),
                u64::from(a == b),
            );
            assert_ok_val(
                &run_binop(IrBinOp::Ne, ScalarTy::Bool, a, ScalarTy::Bool, b),
                u64::from(a != b),
            );
        }
    }
}

#[test]
fn traps_preserve_stdout_stderr_and_stack_overflow() {
    // 1. Explicit traps (102, 103) and div trap (101) keep stdout/stderr printed before trap.
    for code in [
        trap::DIV_ERROR,
        trap::ASSERT_FAILED,
        trap::CAP_SCOPE_VIOLATION,
    ] {
        let mut m = IrModule::new();
        let s_out = m.intern_str("before-trap-out");
        let s_err = m.intern_str("before-trap-err");
        m.funcs.push(single_block_func(
            0,
            "main",
            vec![],
            ScalarTy::I64,
            vec![],
            4,
            vec![
                IrInst::StrAddr {
                    dst: Reg(0),
                    str_id: s_out,
                },
                IrInst::ConstInt {
                    dst: Reg(1),
                    ty: ScalarTy::U64,
                    value: "before-trap-out".len() as u64,
                },
                IrInst::Effect(EffectOp::PrintStr {
                    ptr: Reg(0),
                    len: Reg(1),
                    stderr: false,
                    newline: true,
                }),
                IrInst::StrAddr {
                    dst: Reg(2),
                    str_id: s_err,
                },
                IrInst::ConstInt {
                    dst: Reg(3),
                    ty: ScalarTy::U64,
                    value: "before-trap-err".len() as u64,
                },
                IrInst::Effect(EffectOp::PrintStr {
                    ptr: Reg(2),
                    len: Reg(3),
                    stderr: true,
                    newline: false,
                }),
            ],
            IrTerm::Trap { code },
        ));
        m.entry = Some(FuncId(0));

        let out = run_entry(&m);
        assert_eq!(out.trapped, Some(code));
        assert_eq!(out.exit_code, code);
        assert_eq!(out.raw_return, 0);
        assert_eq!(out.internal_error, None);
        assert_eq!(out.stdout, "before-trap-out\n");
        assert_eq!(out.stderr, "before-trap-err");
    }

    // 2. Infinite recursion hits trap::STACK_OVERFLOW (0xC000_00FD) iteratively without overflowing Rust stack.
    let mut m = IrModule::new();
    let s_tick = m.intern_str(".");
    m.funcs.push(single_block_func(
        0,
        "recurse",
        vec![ScalarTy::I64],
        ScalarTy::I64,
        vec![],
        5,
        vec![
            IrInst::ConstInt {
                dst: Reg(1),
                ty: ScalarTy::I64,
                value: 2,
            },
            IrInst::Binary {
                dst: Reg(2),
                op: IrBinOp::SLt,
                lhs: Reg(0),
                rhs: Reg(1),
            },
        ],
        IrTerm::Branch {
            cond: Reg(2),
            then_bb: BlockId(1),
            else_bb: BlockId(2),
        },
    ));
    m.funcs[0].blocks.push(IrBlock {
        id: BlockId(1),
        insts: vec![
            IrInst::StrAddr {
                dst: Reg(3),
                str_id: s_tick,
            },
            IrInst::ConstInt {
                dst: Reg(4),
                ty: ScalarTy::U64,
                value: 1,
            },
            IrInst::Effect(EffectOp::PrintStr {
                ptr: Reg(3),
                len: Reg(4),
                stderr: false,
                newline: false,
            }),
        ],
        term: IrTerm::Jump(BlockId(2)),
    });
    m.funcs[0].blocks.push(IrBlock {
        id: BlockId(2),
        insts: vec![
            IrInst::ConstInt {
                dst: Reg(1),
                ty: ScalarTy::I64,
                value: 1,
            },
            IrInst::Binary {
                dst: Reg(2),
                op: IrBinOp::Add,
                lhs: Reg(0),
                rhs: Reg(1),
            },
            IrInst::Call {
                dst: Some(Reg(3)),
                callee: FuncId(0),
                args: vec![Reg(2)],
            },
        ],
        term: IrTerm::Return(Some(Reg(3))),
    });
    let out = run_func(&m, FuncId(0), &[0]);
    assert_eq!(out.trapped, Some(trap::STACK_OVERFLOW));
    assert_eq!(out.exit_code, trap::STACK_OVERFLOW);
    assert_eq!(out.raw_return, 0);
    assert_eq!(out.internal_error, None);
    assert_eq!(out.stdout, "..");
}

#[test]
fn entry_exit_codes_and_run_func_validation() {
    // Missing entry
    let empty_mod = IrModule::new();
    let out = run_entry(&empty_mod);
    assert!(out.internal_error.is_some());
    assert_eq!(out.exit_code, 1);

    // Entry returning Unit -> exit_code 0, raw_return 0
    let mut m = IrModule::new();
    m.funcs.push(single_block_func(
        0,
        "main_unit",
        vec![],
        ScalarTy::Unit,
        vec![],
        0,
        vec![],
        IrTerm::Return(None),
    ));
    m.entry = Some(FuncId(0));
    let out = run_entry(&m);
    assert_eq!(out.internal_error, None);
    assert_eq!(out.trapped, None);
    assert_eq!(out.raw_return, 0);
    assert_eq!(out.exit_code, 0);

    // Entry returning I64 with upper 32 bits set -> exit_code is low 32 bits, raw_return is full 64 bits
    let mut m2 = IrModule::new();
    let big = 0x1234_5678_9ABC_DEF0u64;
    m2.funcs.push(single_block_func(
        0,
        "main_i64",
        vec![],
        ScalarTy::I64,
        vec![],
        1,
        vec![IrInst::ConstInt {
            dst: Reg(0),
            ty: ScalarTy::I64,
            value: big,
        }],
        IrTerm::Return(Some(Reg(0))),
    ));
    m2.entry = Some(FuncId(0));
    let out2 = run_entry(&m2);
    assert_eq!(out2.internal_error, None);
    assert_eq!(out2.raw_return, big);
    assert_eq!(out2.exit_code, 0x9ABC_DEF0u32);

    // Invalid FuncId, arity mismatch, non-zero Ptr arg
    let mut m3 = IrModule::new();
    m3.funcs.push(single_block_func(
        0,
        "takes_ptr",
        vec![ScalarTy::Ptr],
        ScalarTy::Unit,
        vec![],
        1,
        vec![],
        IrTerm::Return(None),
    ));
    assert!(run_func(&m3, FuncId(99), &[]).internal_error.is_some());
    assert!(run_func(&m3, FuncId(0), &[]).internal_error.is_some());
    assert!(run_func(&m3, FuncId(0), &[0, 0]).internal_error.is_some());
    assert!(run_func(&m3, FuncId(0), &[1]).internal_error.is_some());
    let ok = run_func(&m3, FuncId(0), &[0]);
    assert_eq!(ok.internal_error, None);
    assert_eq!(ok.exit_code, 0);
}

#[test]
fn memory_safety_uninitialized_oob_unaligned_and_dead_frame() {
    // 1. Uninitialized Load64
    let mut m = IrModule::new();
    m.funcs.push(single_block_func(
        0,
        "uninit_load",
        vec![],
        ScalarTy::I64,
        vec![SlotDecl {
            id: Slot(0),
            size_bytes: 8,
            debug_name: "x".into(),
        }],
        2,
        vec![
            IrInst::SlotAddr {
                dst: Reg(0),
                slot: Slot(0),
            },
            IrInst::Load64 {
                dst: Reg(1),
                ty: ScalarTy::I64,
                addr: Reg(0),
            },
        ],
        IrTerm::Return(Some(Reg(1))),
    ));
    let out = run_func(&m, FuncId(0), &[]);
    assert!(out.internal_error.is_some(), "expected internal_error: {out:?}");
    assert_eq!(out.exit_code, 1);

    // 2. Uninitialized MemCopy (distinct slots)
    let mut m = IrModule::new();
    m.funcs.push(single_block_func(
        0,
        "uninit_memcopy",
        vec![],
        ScalarTy::Unit,
        vec![
            SlotDecl {
                id: Slot(0),
                size_bytes: 16,
                debug_name: "src".into(),
            },
            SlotDecl {
                id: Slot(1),
                size_bytes: 16,
                debug_name: "dst".into(),
            },
        ],
        4,
        vec![
            IrInst::SlotAddr {
                dst: Reg(0),
                slot: Slot(0),
            },
            IrInst::SlotAddr {
                dst: Reg(1),
                slot: Slot(1),
            },
            IrInst::ConstInt {
                dst: Reg(2),
                ty: ScalarTy::I64,
                value: 42,
            },
            IrInst::Store64 {
                addr: Reg(0),
                val: Reg(2),
            },
            // Word 1 at offset 8 of Slot(0) is still uninitialized!
            IrInst::MemCopy {
                dst_addr: Reg(1),
                src_addr: Reg(0),
                size_bytes: 16,
            },
        ],
        IrTerm::Return(None),
    ));
    assert!(run_func(&m, FuncId(0), &[]).internal_error.is_some());

    // 3. Uninitialized self MemCopy (identical src/dst) must still fail
    let mut m = IrModule::new();
    m.funcs.push(single_block_func(
        0,
        "uninit_self_copy",
        vec![],
        ScalarTy::Unit,
        vec![SlotDecl {
            id: Slot(0),
            size_bytes: 8,
            debug_name: "s".into(),
        }],
        1,
        vec![
            IrInst::SlotAddr {
                dst: Reg(0),
                slot: Slot(0),
            },
            IrInst::MemCopy {
                dst_addr: Reg(0),
                src_addr: Reg(0),
                size_bytes: 8,
            },
        ],
        IrTerm::Return(None),
    ));
    assert!(run_func(&m, FuncId(0), &[]).internal_error.is_some());

    // 4. Out-of-bounds Load64 and Store64
    let mut m = IrModule::new();
    m.funcs.push(single_block_func(
        0,
        "oob_load",
        vec![],
        ScalarTy::I64,
        vec![SlotDecl {
            id: Slot(0),
            size_bytes: 8,
            debug_name: "s".into(),
        }],
        3,
        vec![
            IrInst::SlotAddr {
                dst: Reg(0),
                slot: Slot(0),
            },
            IrInst::PtrOffset {
                dst: Reg(1),
                base: Reg(0),
                offset_bytes: 8,
            },
            IrInst::Load64 {
                dst: Reg(2),
                ty: ScalarTy::I64,
                addr: Reg(1),
            },
        ],
        IrTerm::Return(Some(Reg(2))),
    ));
    assert!(run_func(&m, FuncId(0), &[]).internal_error.is_some());

    // 5. Unaligned Load64
    let mut m = IrModule::new();
    m.funcs.push(single_block_func(
        0,
        "unaligned_load",
        vec![],
        ScalarTy::I64,
        vec![SlotDecl {
            id: Slot(0),
            size_bytes: 16,
            debug_name: "s".into(),
        }],
        4,
        vec![
            IrInst::SlotAddr {
                dst: Reg(0),
                slot: Slot(0),
            },
            IrInst::ConstInt {
                dst: Reg(1),
                ty: ScalarTy::I64,
                value: 7,
            },
            IrInst::Store64 {
                addr: Reg(0),
                val: Reg(1),
            },
            IrInst::PtrOffset {
                dst: Reg(2),
                base: Reg(0),
                offset_bytes: 4,
            },
            IrInst::Load64 {
                dst: Reg(3),
                ty: ScalarTy::I64,
                addr: Reg(2),
            },
        ],
        IrTerm::Return(Some(Reg(3))),
    ));
    assert!(run_func(&m, FuncId(0), &[]).internal_error.is_some());

    // 6. Partially overlapping MemCopy rejected
    let mut m = IrModule::new();
    m.funcs.push(single_block_func(
        0,
        "overlap_memcopy",
        vec![],
        ScalarTy::Unit,
        vec![SlotDecl {
            id: Slot(0),
            size_bytes: 24,
            debug_name: "s".into(),
        }],
        5,
        vec![
            IrInst::SlotAddr {
                dst: Reg(0),
                slot: Slot(0),
            },
            IrInst::ConstInt {
                dst: Reg(1),
                ty: ScalarTy::I64,
                value: 1,
            },
            IrInst::Store64 {
                addr: Reg(0),
                val: Reg(1),
            },
            IrInst::PtrOffset {
                dst: Reg(2),
                base: Reg(0),
                offset_bytes: 8,
            },
            IrInst::Store64 {
                addr: Reg(2),
                val: Reg(1),
            },
            IrInst::PtrOffset {
                dst: Reg(3),
                base: Reg(0),
                offset_bytes: 16,
            },
            IrInst::Store64 {
                addr: Reg(3),
                val: Reg(1),
            },
            IrInst::MemCopy {
                dst_addr: Reg(2),
                src_addr: Reg(0),
                size_bytes: 16,
            },
        ],
        IrTerm::Return(None),
    ));
    assert!(run_func(&m, FuncId(0), &[]).internal_error.is_some());

    // 7. Dead frame pointer access, even after calling another function at the same call depth
    let mut m = IrModule::new();
    // fn #0: returns Ptr to its own local slot (dangling!)
    m.funcs.push(single_block_func(
        0,
        "leak_ptr",
        vec![],
        ScalarTy::Ptr,
        vec![SlotDecl {
            id: Slot(0),
            size_bytes: 8,
            debug_name: "local".into(),
        }],
        2,
        vec![
            IrInst::SlotAddr {
                dst: Reg(0),
                slot: Slot(0),
            },
            IrInst::ConstInt {
                dst: Reg(1),
                ty: ScalarTy::I64,
                value: 99,
            },
            IrInst::Store64 {
                addr: Reg(0),
                val: Reg(1),
            },
        ],
        IrTerm::Return(Some(Reg(0))),
    ));
    // fn #1: fresh frame at same call depth
    m.funcs.push(single_block_func(
        1,
        "reuse_depth",
        vec![],
        ScalarTy::Unit,
        vec![SlotDecl {
            id: Slot(0),
            size_bytes: 8,
            debug_name: "other".into(),
        }],
        2,
        vec![
            IrInst::SlotAddr {
                dst: Reg(0),
                slot: Slot(0),
            },
            IrInst::ConstInt {
                dst: Reg(1),
                ty: ScalarTy::I64,
                value: 123,
            },
            IrInst::Store64 {
                addr: Reg(0),
                val: Reg(1),
            },
        ],
        IrTerm::Return(None),
    ));
    // fn #2: calls #0, then calls #1, then loads from leaked pointer
    m.funcs.push(single_block_func(
        2,
        "caller",
        vec![],
        ScalarTy::I64,
        vec![],
        2,
        vec![
            IrInst::Call {
                dst: Some(Reg(0)),
                callee: FuncId(0),
                args: vec![],
            },
            IrInst::Call {
                dst: None,
                callee: FuncId(1),
                args: vec![],
            },
            IrInst::Load64 {
                dst: Reg(1),
                ty: ScalarTy::I64,
                addr: Reg(0),
            },
        ],
        IrTerm::Return(Some(Reg(1))),
    ));
    let out = run_func(&m, FuncId(2), &[]);
    assert!(out.internal_error.is_some(), "expected dead-frame error: {out:?}");
    assert_eq!(out.exit_code, 1);

    // 8. Null pointer deref fails, while zero-length PrintStr with null ptr succeeds
    let mut m = IrModule::new();
    m.funcs.push(single_block_func(
        0,
        "null_zero_len",
        vec![],
        ScalarTy::Unit,
        vec![],
        2,
        vec![
            IrInst::ConstInt {
                dst: Reg(0),
                ty: ScalarTy::Ptr,
                value: 0,
            },
            IrInst::ConstInt {
                dst: Reg(1),
                ty: ScalarTy::U64,
                value: 0,
            },
            IrInst::Effect(EffectOp::PrintStr {
                ptr: Reg(0),
                len: Reg(1),
                stderr: false,
                newline: true,
            }),
        ],
        IrTerm::Return(None),
    ));
    let ok = run_func(&m, FuncId(0), &[]);
    assert_eq!(ok.internal_error, None);
    assert_eq!(ok.stdout, "\n");

    let mut m_bad = IrModule::new();
    m_bad.funcs.push(single_block_func(
        0,
        "null_nonzero_len",
        vec![],
        ScalarTy::Unit,
        vec![],
        2,
        vec![
            IrInst::ConstInt {
                dst: Reg(0),
                ty: ScalarTy::Ptr,
                value: 0,
            },
            IrInst::ConstInt {
                dst: Reg(1),
                ty: ScalarTy::U64,
                value: 1,
            },
            IrInst::Effect(EffectOp::PrintStr {
                ptr: Reg(0),
                len: Reg(1),
                stderr: false,
                newline: false,
            }),
        ],
        IrTerm::Return(None),
    ));
    assert!(run_func(&m_bad, FuncId(0), &[]).internal_error.is_some());

    // 9. Partially initialized slot read via PrintStr (word 0 init, word 1 uninit, len = 9)
    let mut m_partial = IrModule::new();
    m_partial.funcs.push(single_block_func(
        0,
        "partial_slot_str",
        vec![],
        ScalarTy::Unit,
        vec![SlotDecl {
            id: Slot(0),
            size_bytes: 16,
            debug_name: "buf".into(),
        }],
        3,
        vec![
            IrInst::SlotAddr {
                dst: Reg(0),
                slot: Slot(0),
            },
            IrInst::ConstInt {
                dst: Reg(1),
                ty: ScalarTy::U64,
                value: u64::from_le_bytes(*b"abcdefgh"),
            },
            IrInst::Store64 {
                addr: Reg(0),
                val: Reg(1),
            },
            IrInst::ConstInt {
                dst: Reg(2),
                ty: ScalarTy::U64,
                value: 9,
            },
            IrInst::Effect(EffectOp::PrintStr {
                ptr: Reg(0),
                len: Reg(2),
                stderr: false,
                newline: false,
            }),
        ],
        IrTerm::Return(None),
    ));
    assert!(run_func(&m_partial, FuncId(0), &[]).internal_error.is_some());

    // 10. Load64 from StrAddr and out-of-bounds PrintStr from StrAddr must fail
    let mut m_str_load = IrModule::new();
    let sid = m_str_load.intern_str("abc");
    m_str_load.funcs.push(single_block_func(
        0,
        "load_str",
        vec![],
        ScalarTy::U64,
        vec![],
        2,
        vec![
            IrInst::StrAddr {
                dst: Reg(0),
                str_id: sid,
            },
            IrInst::Load64 {
                dst: Reg(1),
                ty: ScalarTy::U64,
                addr: Reg(0),
            },
        ],
        IrTerm::Return(Some(Reg(1))),
    ));
    assert!(run_func(&m_str_load, FuncId(0), &[]).internal_error.is_some());

    let mut m_str_oob = IrModule::new();
    let sid = m_str_oob.intern_str("abc");
    m_str_oob.funcs.push(single_block_func(
        0,
        "oob_str_print",
        vec![],
        ScalarTy::Unit,
        vec![],
        2,
        vec![
            IrInst::StrAddr {
                dst: Reg(0),
                str_id: sid,
            },
            IrInst::ConstInt {
                dst: Reg(1),
                ty: ScalarTy::U64,
                value: 4,
            },
            IrInst::Effect(EffectOp::PrintStr {
                ptr: Reg(0),
                len: Reg(1),
                stderr: false,
                newline: false,
            }),
        ],
        IrTerm::Return(None),
    ));
    assert!(run_func(&m_str_oob, FuncId(0), &[]).internal_error.is_some());

    // 11. Out-of-bounds Store64 and unaligned MemCopy must fail
    let mut m_oob_store = IrModule::new();
    m_oob_store.funcs.push(single_block_func(
        0,
        "oob_store",
        vec![],
        ScalarTy::Unit,
        vec![SlotDecl {
            id: Slot(0),
            size_bytes: 8,
            debug_name: "s".into(),
        }],
        3,
        vec![
            IrInst::SlotAddr {
                dst: Reg(0),
                slot: Slot(0),
            },
            IrInst::PtrOffset {
                dst: Reg(1),
                base: Reg(0),
                offset_bytes: 8,
            },
            IrInst::ConstInt {
                dst: Reg(2),
                ty: ScalarTy::I64,
                value: 1,
            },
            IrInst::Store64 {
                addr: Reg(1),
                val: Reg(2),
            },
        ],
        IrTerm::Return(None),
    ));
    assert!(run_func(&m_oob_store, FuncId(0), &[]).internal_error.is_some());

    let mut m_unaligned_copy = IrModule::new();
    m_unaligned_copy.funcs.push(single_block_func(
        0,
        "unaligned_copy",
        vec![],
        ScalarTy::Unit,
        vec![
            SlotDecl {
                id: Slot(0),
                size_bytes: 16,
                debug_name: "s0".into(),
            },
            SlotDecl {
                id: Slot(1),
                size_bytes: 16,
                debug_name: "s1".into(),
            },
        ],
        4,
        vec![
            IrInst::SlotAddr {
                dst: Reg(0),
                slot: Slot(0),
            },
            IrInst::SlotAddr {
                dst: Reg(1),
                slot: Slot(1),
            },
            IrInst::ConstInt {
                dst: Reg(2),
                ty: ScalarTy::I64,
                value: 1,
            },
            IrInst::Store64 {
                addr: Reg(0),
                val: Reg(2),
            },
            IrInst::PtrOffset {
                dst: Reg(3),
                base: Reg(0),
                offset_bytes: 4,
            },
            IrInst::MemCopy {
                dst_addr: Reg(1),
                src_addr: Reg(3),
                size_bytes: 8,
            },
        ],
        IrTerm::Return(None),
    ));
    assert!(run_func(&m_unaligned_copy, FuncId(0), &[]).internal_error.is_some());
}

#[test]
fn print_effects_loops_memcopy_and_stack_slot_strings() {
    let mut m = IrModule::new();
    let s_hello = m.intern_str("hello world");

    // fn #0: helper(dst_ptr: Ptr, val: i64) -> Unit, copies struct-like 16-byte pair into caller's slot
    m.funcs.push(single_block_func(
        0,
        "make_pair",
        vec![ScalarTy::Ptr, ScalarTy::I64],
        ScalarTy::Unit,
        vec![SlotDecl {
            id: Slot(0),
            size_bytes: 16,
            debug_name: "tmp".into(),
        }],
        5,
        vec![
            IrInst::SlotAddr {
                dst: Reg(2),
                slot: Slot(0),
            },
            IrInst::Store64 {
                addr: Reg(2),
                val: Reg(1),
            },
            IrInst::PtrOffset {
                dst: Reg(3),
                base: Reg(2),
                offset_bytes: 8,
            },
            IrInst::ConstInt {
                dst: Reg(4),
                ty: ScalarTy::I64,
                value: 77,
            },
            IrInst::Store64 {
                addr: Reg(3),
                val: Reg(4),
            },
            IrInst::MemCopy {
                dst_addr: Reg(0),
                src_addr: Reg(2),
                size_bytes: 16,
            },
        ],
        IrTerm::Return(None),
    ));

    // fn #1: main, tests PrintStr from stack slot (with offset), PrintStr from StrAddr (with offset),
    // PrintI64, PrintU64, PrintBool, and loop redefinition of SSA regs + cross-frame MemCopy.
    let mut main_fn = IrFunc {
        id: FuncId(1),
        name: "main".into(),
        params: vec![],
        ret_ty: ScalarTy::I64,
        slots: vec![
            SlotDecl {
                id: Slot(0),
                size_bytes: 16,
                debug_name: "pair".into(),
            },
            SlotDecl {
                id: Slot(1),
                size_bytes: 8,
                debug_name: "str_buf".into(),
            },
            SlotDecl {
                id: Slot(2),
                size_bytes: 8,
                debug_name: "counter".into(),
            },
        ],
        num_regs: 14,
        blocks: vec![
            IrBlock {
                id: BlockId(0),
                insts: vec![
                    // Call make_pair(&pair, 10)
                    IrInst::SlotAddr {
                        dst: Reg(0),
                        slot: Slot(0),
                    },
                    IrInst::ConstInt {
                        dst: Reg(1),
                        ty: ScalarTy::I64,
                        value: 10,
                    },
                    IrInst::Call {
                        dst: None,
                        callee: FuncId(0),
                        args: vec![Reg(0), Reg(1)],
                    },
                    // Print "world" via StrAddr + PtrOffset 6
                    IrInst::StrAddr {
                        dst: Reg(2),
                        str_id: s_hello,
                    },
                    IrInst::PtrOffset {
                        dst: Reg(3),
                        base: Reg(2),
                        offset_bytes: 6,
                    },
                    IrInst::ConstInt {
                        dst: Reg(4),
                        ty: ScalarTy::U64,
                        value: 5,
                    },
                    IrInst::Effect(EffectOp::PrintStr {
                        ptr: Reg(3),
                        len: Reg(4),
                        stderr: false,
                        newline: true,
                    }),
                    // Write "abcd" little-endian into stack slot and print "bc" (offset 1, len 2)
                    IrInst::SlotAddr {
                        dst: Reg(5),
                        slot: Slot(1),
                    },
                    IrInst::ConstInt {
                        dst: Reg(6),
                        ty: ScalarTy::U64,
                        value: u64::from_le_bytes(*b"abcd\0\0\0\0"),
                    },
                    IrInst::Store64 {
                        addr: Reg(5),
                        val: Reg(6),
                    },
                    IrInst::PtrOffset {
                        dst: Reg(7),
                        base: Reg(5),
                        offset_bytes: 1,
                    },
                    IrInst::ConstInt {
                        dst: Reg(8),
                        ty: ScalarTy::U64,
                        value: 2,
                    },
                    IrInst::Effect(EffectOp::PrintStr {
                        ptr: Reg(7),
                        len: Reg(8),
                        stderr: false,
                        newline: true,
                    }),
                    // PrintI64(-42), PrintU64(99), PrintBool(true), PrintBool(false)
                    IrInst::ConstInt {
                        dst: Reg(9),
                        ty: ScalarTy::I64,
                        value: (-42i64) as u64,
                    },
                    IrInst::Effect(EffectOp::PrintI64 {
                        val: Reg(9),
                        newline: true,
                    }),
                    IrInst::ConstInt {
                        dst: Reg(10),
                        ty: ScalarTy::U64,
                        value: 99,
                    },
                    IrInst::Effect(EffectOp::PrintU64 {
                        val: Reg(10),
                        newline: false,
                    }),
                    IrInst::ConstInt {
                        dst: Reg(11),
                        ty: ScalarTy::Bool,
                        value: 1,
                    },
                    IrInst::Effect(EffectOp::PrintBool {
                        val: Reg(11),
                        newline: true,
                    }),
                    IrInst::ConstInt {
                        dst: Reg(12),
                        ty: ScalarTy::Bool,
                        value: 0,
                    },
                    IrInst::Effect(EffectOp::PrintBool {
                        val: Reg(12),
                        newline: false,
                    }),
                    // Init counter = 0
                    IrInst::SlotAddr {
                        dst: Reg(13),
                        slot: Slot(2),
                    },
                    IrInst::ConstInt {
                        dst: Reg(1),
                        ty: ScalarTy::I64,
                        value: 0,
                    },
                    IrInst::Store64 {
                        addr: Reg(13),
                        val: Reg(1),
                    },
                ],
                term: IrTerm::Jump(BlockId(1)),
            },
            // Loop header: bb1
            IrBlock {
                id: BlockId(1),
                insts: vec![
                    IrInst::Load64 {
                        dst: Reg(1),
                        ty: ScalarTy::I64,
                        addr: Reg(13),
                    },
                    IrInst::ConstInt {
                        dst: Reg(2),
                        ty: ScalarTy::I64,
                        value: 5,
                    },
                    IrInst::Binary {
                        dst: Reg(3),
                        op: IrBinOp::SLt,
                        lhs: Reg(1),
                        rhs: Reg(2),
                    },
                ],
                term: IrTerm::Branch {
                    cond: Reg(3),
                    then_bb: BlockId(2),
                    else_bb: BlockId(3),
                },
            },
            // Loop body: bb2 (counter += 1)
            IrBlock {
                id: BlockId(2),
                insts: vec![
                    IrInst::ConstInt {
                        dst: Reg(4),
                        ty: ScalarTy::I64,
                        value: 1,
                    },
                    IrInst::Binary {
                        dst: Reg(5),
                        op: IrBinOp::Add,
                        lhs: Reg(1),
                        rhs: Reg(4),
                    },
                    IrInst::Store64 {
                        addr: Reg(13),
                        val: Reg(5),
                    },
                ],
                term: IrTerm::Jump(BlockId(1)),
            },
            // Exit: return pair.a + pair.b + counter == 10 + 77 + 5 = 92
            IrBlock {
                id: BlockId(3),
                insts: vec![
                    IrInst::Load64 {
                        dst: Reg(2),
                        ty: ScalarTy::I64,
                        addr: Reg(0),
                    },
                    IrInst::PtrOffset {
                        dst: Reg(3),
                        base: Reg(0),
                        offset_bytes: 8,
                    },
                    IrInst::Load64 {
                        dst: Reg(4),
                        ty: ScalarTy::I64,
                        addr: Reg(3),
                    },
                    IrInst::Binary {
                        dst: Reg(5),
                        op: IrBinOp::Add,
                        lhs: Reg(2),
                        rhs: Reg(4),
                    },
                    IrInst::Binary {
                        dst: Reg(6),
                        op: IrBinOp::Add,
                        lhs: Reg(5),
                        rhs: Reg(1),
                    },
                ],
                term: IrTerm::Return(Some(Reg(6))),
            },
        ],
        is_test: false,
    };
    m.funcs.push(main_fn.clone());
    main_fn.id = FuncId(1);
    m.entry = Some(FuncId(1));

    let out = run_entry(&m);
    assert_eq!(out.internal_error, None);
    assert_eq!(out.trapped, None);
    assert_eq!(out.raw_return, 92);
    assert_eq!(out.exit_code, 92);
    assert_eq!(out.stdout, "world\nbc\n-42\n99true\nfalse");
}

fn run_fs_exists(prefix: Option<&str>, path_bytes: &[u8]) -> RunOutcome {
    let mut m = IrModule::new();
    let prefix_id = prefix.map(|p| m.intern_str(p));

    let word_count = (path_bytes.len() + 7).max(8) / 8;
    let slot_bytes = (word_count * 8) as u32;

    let mut insts = Vec::new();
    if let (Some(pid), Some(p)) = (prefix_id, prefix) {
        insts.push(IrInst::StrAddr {
            dst: Reg(0),
            str_id: pid,
        });
        insts.push(IrInst::ConstInt {
            dst: Reg(1),
            ty: ScalarTy::U64,
            value: p.len() as u64,
        });
    } else {
        insts.push(IrInst::ConstInt {
            dst: Reg(0),
            ty: ScalarTy::Ptr,
            value: 0,
        });
        insts.push(IrInst::ConstInt {
            dst: Reg(1),
            ty: ScalarTy::U64,
            value: 0,
        });
    }

    insts.push(IrInst::SlotAddr {
        dst: Reg(2),
        slot: Slot(0),
    });
    for w in 0..word_count {
        let mut chunk = [0u8; 8];
        let start = w * 8;
        let end = (start + 8).min(path_bytes.len());
        if start < end {
            chunk[..end - start].copy_from_slice(&path_bytes[start..end]);
        }
        insts.push(IrInst::PtrOffset {
            dst: Reg(4),
            base: Reg(2),
            offset_bytes: (w * 8) as u32,
        });
        insts.push(IrInst::ConstInt {
            dst: Reg(5),
            ty: ScalarTy::U64,
            value: u64::from_le_bytes(chunk),
        });
        insts.push(IrInst::Store64 {
            addr: Reg(4),
            val: Reg(5),
        });
    }
    insts.push(IrInst::ConstInt {
        dst: Reg(3),
        ty: ScalarTy::U64,
        value: path_bytes.len() as u64,
    });
    insts.push(IrInst::Effect(EffectOp::FsExists {
        prefix_ptr: Reg(0),
        prefix_len: Reg(1),
        path_ptr: Reg(2),
        path_len: Reg(3),
        dst: Reg(6),
    }));

    m.funcs.push(single_block_func(
        0,
        "fs_exists_test",
        vec![],
        ScalarTy::Bool,
        vec![SlotDecl {
            id: Slot(0),
            size_bytes: slot_bytes,
            debug_name: "path".into(),
        }],
        7,
        insts,
        IrTerm::Return(Some(Reg(6))),
    ));
    run_func(&m, FuncId(0), &[])
}

fn run_fs_write(prefix: Option<&str>, path: &str, data: &str) -> RunOutcome {
    let mut m = IrModule::new();
    let path_id = m.intern_str(path);
    let data_id = m.intern_str(data);
    let mut insts = Vec::new();

    if let Some(p) = prefix {
        let pid = m.intern_str(p);
        insts.push(IrInst::StrAddr {
            dst: Reg(0),
            str_id: pid,
        });
        insts.push(IrInst::ConstInt {
            dst: Reg(1),
            ty: ScalarTy::U64,
            value: p.len() as u64,
        });
    } else {
        insts.push(IrInst::ConstInt {
            dst: Reg(0),
            ty: ScalarTy::Ptr,
            value: 0,
        });
        insts.push(IrInst::ConstInt {
            dst: Reg(1),
            ty: ScalarTy::U64,
            value: 0,
        });
    }

    insts.push(IrInst::StrAddr {
        dst: Reg(2),
        str_id: path_id,
    });
    insts.push(IrInst::ConstInt {
        dst: Reg(3),
        ty: ScalarTy::U64,
        value: path.len() as u64,
    });
    if data.is_empty() {
        // Also exercises len == 0 with null ptr in FsWriteStr
        insts.push(IrInst::ConstInt {
            dst: Reg(4),
            ty: ScalarTy::Ptr,
            value: 0,
        });
    } else {
        insts.push(IrInst::StrAddr {
            dst: Reg(4),
            str_id: data_id,
        });
    }
    insts.push(IrInst::ConstInt {
        dst: Reg(5),
        ty: ScalarTy::U64,
        value: data.len() as u64,
    });
    insts.push(IrInst::Effect(EffectOp::FsWriteStr {
        prefix_ptr: Reg(0),
        prefix_len: Reg(1),
        path_ptr: Reg(2),
        path_len: Reg(3),
        data_ptr: Reg(4),
        data_len: Reg(5),
        dst: Reg(6),
    }));

    m.funcs.push(single_block_func(
        0,
        "fs_write_test",
        vec![],
        ScalarTy::Bool,
        vec![],
        7,
        insts,
        IrTerm::Return(Some(Reg(6))),
    ));
    run_func(&m, FuncId(0), &[])
}

#[test]
fn fs_write_and_exists_real_temp_dir_and_scope_escapes() {
    let tmp = TempDirGuard::new("main");
    let sub = tmp.path.join("sub");
    std::fs::create_dir_all(&sub).unwrap();
    let prefix = tmp.path.to_str().unwrap();

    // Directory exists under prefix
    assert_ok_val(&run_fs_exists(Some(prefix), b"sub"), 1);
    assert_ok_val(&run_fs_exists(Some(prefix), b"missing.txt"), 0);

    // Write nested file under prefix, check existence and content, then overwrite with empty file
    let payload = "merhaba whit ğüşİ\n";
    assert_ok_val(&run_fs_write(Some(prefix), "sub/hello.txt", payload), 1);
    assert_ok_val(&run_fs_exists(Some(prefix), b"sub\\hello.txt"), 1);
    assert_eq!(
        std::fs::read_to_string(sub.join("hello.txt")).unwrap(),
        payload
    );

    assert_ok_val(&run_fs_write(Some(prefix), "sub/hello.txt", ""), 1);
    assert_eq!(std::fs::read(sub.join("hello.txt")).unwrap(), b"");

    // Root authority (prefix_len == 0) allows absolute path with ':'
    let abs_file = tmp.path.join("root_created.txt");
    let abs_str = abs_file.to_str().unwrap();
    assert_ok_val(&run_fs_write(None, abs_str, "root-ok"), 1);
    assert_ok_val(&run_fs_exists(None, abs_str.as_bytes()), 1);
    assert_eq!(std::fs::read_to_string(&abs_file).unwrap(), "root-ok");

    // All scope escapes under non-empty prefix must trap 103 (both FsExists and FsWriteStr)
    let escapes = [
        "..",
        "../outside.txt",
        "sub/../a.txt",
        "a..b",
        "\\abs.txt",
        "/abs.txt",
        "C:rel.txt",
        "C:\\abs.txt",
        "a:b",
        // Scope trap precedes step 3 representability checks (NUL / >260)
        "../bad\0name",
    ];
    for esc in escapes {
        let ex = run_fs_exists(Some(prefix), esc.as_bytes());
        assert_eq!(
            ex.trapped,
            Some(trap::CAP_SCOPE_VIOLATION),
            "FsExists({esc:?}) did not trap 103: {ex:?}"
        );
        assert_eq!(ex.exit_code, trap::CAP_SCOPE_VIOLATION);

        let wr = run_fs_write(Some(prefix), esc, "x");
        assert_eq!(
            wr.trapped,
            Some(trap::CAP_SCOPE_VIOLATION),
            "FsWriteStr({esc:?}) did not trap 103: {wr:?}"
        );
        assert_eq!(wr.exit_code, trap::CAP_SCOPE_VIOLATION);
    }

    // Representability failures (step 3) return false (0), not trap
    assert_ok_val(&run_fs_exists(Some(prefix), b"has\0nul.txt"), 0);
    assert_ok_val(&run_fs_write(Some(prefix), "has\0nul.txt", "x"), 0);
    assert_ok_val(&run_fs_exists(Some(prefix), b"\xFF\xFEinvalid_utf8"), 0);

    // >260 UTF-16 units including NUL returns false (0)
    // Exact boundary under real temp dir: 259 ASCII chars (260 UTF-16 units incl NUL) vs 260 ASCII chars (261 units)
    let prefix_utf16 = prefix.encode_utf16().count();
    if prefix_utf16 + 2 < 258 {
        let exact_259_name = "a".repeat(259 - (prefix_utf16 + 1));
        let over_260_name = "b".repeat(260 - (prefix_utf16 + 1));
        let mut surrogate_over_name = "c".repeat(258 - (prefix_utf16 + 1));
        surrogate_over_name.push('🦀');

        assert_ok_val(&run_fs_write(Some(prefix), &exact_259_name, "ok259"), 1);
        assert_ok_val(&run_fs_exists(Some(prefix), exact_259_name.as_bytes()), 1);

        assert_ok_val(&run_fs_write(Some(prefix), &over_260_name, "no260"), 0);
        assert_ok_val(&run_fs_exists(Some(prefix), over_260_name.as_bytes()), 0);
        assert!(!tmp.path.join(&over_260_name).exists());

        assert_ok_val(&run_fs_write(Some(prefix), &surrogate_over_name, "no"), 0);
        assert_ok_val(&run_fs_exists(Some(prefix), surrogate_over_name.as_bytes()), 0);
    }

    let max_259 = "a".repeat(259);
    let over_260 = "a".repeat(260);
    assert_ok_val(&run_fs_exists(None, max_259.as_bytes()), 0);
    assert_ok_val(&run_fs_exists(None, over_260.as_bytes()), 0);
    assert_ok_val(&run_fs_write(None, &over_260, "x"), 0);

    // Surrogate pair boundary: 258 ASCII + "🦀" (2 UTF-16 units) + NUL = 261 > 260 -> false (0)
    let mut surrogate_over = "a".repeat(258);
    surrogate_over.push('🦀');
    assert_ok_val(&run_fs_write(None, &surrogate_over, "x"), 0);

    // Invalid UTF-8 path in FsWriteStr returns 0 (false)
    let mut m_utf8 = IrModule::new();
    let pid = m_utf8.intern_str(prefix);
    let data_id = m_utf8.intern_str("hi");
    m_utf8.funcs.push(single_block_func(
        0,
        "fs_write_bad_utf8",
        vec![],
        ScalarTy::Bool,
        vec![SlotDecl {
            id: Slot(0),
            size_bytes: 8,
            debug_name: "bad_path".into(),
        }],
        8,
        vec![
            IrInst::StrAddr { dst: Reg(0), str_id: pid },
            IrInst::ConstInt { dst: Reg(1), ty: ScalarTy::U64, value: prefix.len() as u64 },
            IrInst::SlotAddr { dst: Reg(2), slot: Slot(0) },
            IrInst::ConstInt { dst: Reg(3), ty: ScalarTy::U64, value: 0x0000_0000_0000_FEFF },
            IrInst::Store64 { addr: Reg(2), val: Reg(3) },
            IrInst::ConstInt { dst: Reg(4), ty: ScalarTy::U64, value: 2 },
            IrInst::StrAddr { dst: Reg(5), str_id: data_id },
            IrInst::ConstInt { dst: Reg(6), ty: ScalarTy::U64, value: 2 },
            IrInst::Effect(EffectOp::FsWriteStr {
                prefix_ptr: Reg(0),
                prefix_len: Reg(1),
                path_ptr: Reg(2),
                path_len: Reg(4),
                data_ptr: Reg(5),
                data_len: Reg(6),
                dst: Reg(7),
            }),
        ],
        IrTerm::Return(Some(Reg(7))),
    ));
    assert_ok_val(&run_func(&m_utf8, FuncId(0), &[]), 0);

    // FsWriteStr & FsExists reading prefix, path, and data from stack slots; plus empty path (len=0, ptr=0)
    let mut m_slot_fs = IrModule::new();
    let p_bytes = prefix.as_bytes();
    let p_words = (p_bytes.len() + 7).max(8) / 8;
    let mut insts = vec![
        IrInst::SlotAddr { dst: Reg(0), slot: Slot(0) },
        IrInst::SlotAddr { dst: Reg(1), slot: Slot(1) },
        IrInst::SlotAddr { dst: Reg(2), slot: Slot(2) },
    ];
    for w in 0..p_words {
        let mut chunk = [0u8; 8];
        let s = w * 8;
        let e = (s + 8).min(p_bytes.len());
        if s < e {
            chunk[..e - s].copy_from_slice(&p_bytes[s..e]);
        }
        insts.push(IrInst::PtrOffset { dst: Reg(3), base: Reg(0), offset_bytes: (w * 8) as u32 });
        insts.push(IrInst::ConstInt { dst: Reg(4), ty: ScalarTy::U64, value: u64::from_le_bytes(chunk) });
        insts.push(IrInst::Store64 { addr: Reg(3), val: Reg(4) });
    }
    insts.extend([
        IrInst::ConstInt { dst: Reg(3), ty: ScalarTy::U64, value: u64::from_le_bytes(*b"slot.txt") },
        IrInst::Store64 { addr: Reg(1), val: Reg(3) },
        IrInst::ConstInt { dst: Reg(3), ty: ScalarTy::U64, value: u64::from_le_bytes(*b"slotdata") },
        IrInst::Store64 { addr: Reg(2), val: Reg(3) },
        IrInst::ConstInt { dst: Reg(4), ty: ScalarTy::U64, value: p_bytes.len() as u64 },
        IrInst::ConstInt { dst: Reg(5), ty: ScalarTy::U64, value: 8 },
        IrInst::ConstInt { dst: Reg(6), ty: ScalarTy::U64, value: 8 },
        IrInst::Effect(EffectOp::FsWriteStr {
            prefix_ptr: Reg(0),
            prefix_len: Reg(4),
            path_ptr: Reg(1),
            path_len: Reg(5),
            data_ptr: Reg(2),
            data_len: Reg(6),
            dst: Reg(7),
        }),
    ]);
    m_slot_fs.funcs.push(single_block_func(
        0,
        "fs_write_from_slots",
        vec![],
        ScalarTy::Bool,
        vec![
            SlotDecl { id: Slot(0), size_bytes: (p_words * 8) as u32, debug_name: "prefix".into() },
            SlotDecl { id: Slot(1), size_bytes: 8, debug_name: "path".into() },
            SlotDecl { id: Slot(2), size_bytes: 8, debug_name: "data".into() },
        ],
        8,
        insts,
        IrTerm::Return(Some(Reg(7))),
    ));
    assert_ok_val(&run_func(&m_slot_fs, FuncId(0), &[]), 1);
    assert_eq!(std::fs::read_to_string(tmp.path.join("slot.txt")).unwrap(), "slotdata");

    // Empty path with null ptr (len = 0, ptr = 0) under valid prefix -> directory exists (true), write fails (false)
    let mut m_empty_path = IrModule::new();
    let pid = m_empty_path.intern_str(prefix);
    m_empty_path.funcs.push(single_block_func(
        0,
        "fs_empty_path",
        vec![],
        ScalarTy::Bool,
        vec![],
        6,
        vec![
            IrInst::StrAddr { dst: Reg(0), str_id: pid },
            IrInst::ConstInt { dst: Reg(1), ty: ScalarTy::U64, value: prefix.len() as u64 },
            IrInst::ConstInt { dst: Reg(2), ty: ScalarTy::Ptr, value: 0 },
            IrInst::ConstInt { dst: Reg(3), ty: ScalarTy::U64, value: 0 },
            IrInst::Effect(EffectOp::FsExists {
                prefix_ptr: Reg(0),
                prefix_len: Reg(1),
                path_ptr: Reg(2),
                path_len: Reg(3),
                dst: Reg(4),
            }),
        ],
        IrTerm::Return(Some(Reg(4))),
    ));
    assert_ok_val(&run_func(&m_empty_path, FuncId(0), &[]), 1);
}

#[test]
fn div_trap_after_stdout_preserves_output() {
    let mut m = IrModule::new();
    let sid = m.intern_str("before-div");
    m.funcs.push(single_block_func(
        0,
        "div_trap_stdout",
        vec![],
        ScalarTy::I64,
        vec![],
        5,
        vec![
            IrInst::StrAddr { dst: Reg(0), str_id: sid },
            IrInst::ConstInt { dst: Reg(1), ty: ScalarTy::U64, value: "before-div".len() as u64 },
            IrInst::Effect(EffectOp::PrintStr {
                ptr: Reg(0),
                len: Reg(1),
                stderr: false,
                newline: true,
            }),
            IrInst::ConstInt { dst: Reg(2), ty: ScalarTy::I64, value: i64::MIN as u64 },
            IrInst::ConstInt { dst: Reg(3), ty: ScalarTy::I64, value: (-1i64) as u64 },
            IrInst::Binary {
                dst: Reg(4),
                op: IrBinOp::SRem,
                lhs: Reg(2),
                rhs: Reg(3),
            },
        ],
        IrTerm::Return(Some(Reg(4))),
    ));
    let out = run_func(&m, FuncId(0), &[]);
    assert_eq!(out.trapped, Some(trap::DIV_ERROR));
    assert_eq!(out.exit_code, trap::DIV_ERROR);
    assert_eq!(out.raw_return, 0);
    assert_eq!(out.internal_error, None);
    assert_eq!(out.stdout, "before-div\n");
}
