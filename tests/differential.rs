//! Verifier unit tests, randomized IR differential tests, and end-to-end `.whit` corpus tests.
//!
//! Section A (`verify_*`): structural verifier tests (runnable immediately).
//! Section B (`diff_random_*`, `diff_ir_traps`): 500+ seeded random IR functions & trap modules
//!   compared between `interp` and real Windows PE executables.
//! Section C (`diff_corpus_*`): end-to-end `.whit` corpus differential tests.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

use whit::interp;
use whit::ir::{
    trap, BlockId, EffectOp, FuncId, IrBinOp, IrBlock, IrFunc, IrInst, IrModule, IrTerm, IrUnaryOp,
    Reg, ScalarTy, Slot, SlotDecl, StrId,
};
use whit::pe;
use whit::verify::verify;

// ============================================================================
// Helpers for building IR
// ============================================================================

fn simple_module(ret_ty: ScalarTy, params: Vec<ScalarTy>, num_regs: u32, insts: Vec<IrInst>, term: IrTerm) -> IrModule {
    let mut m = IrModule::new();
    m.funcs.push(IrFunc {
        id: FuncId(0),
        name: "f".to_string(),
        params,
        ret_ty,
        slots: Vec::new(),
        num_regs,
        blocks: vec![IrBlock {
            id: BlockId(0),
            insts,
            term,
        }],
        is_test: false,
    });
    m
}

fn minimal_valid_module() -> IrModule {
    let mut m = simple_module(
        ScalarTy::I64,
        Vec::new(),
        1,
        vec![IrInst::ConstInt {
            dst: Reg(0),
            ty: ScalarTy::I64,
            value: 42,
        }],
        IrTerm::Return(Some(Reg(0))),
    );
    m.entry = Some(FuncId(0));
    m
}

fn assert_rejected(m: &IrModule, label: &str) {
    let res = verify(m);
    assert!(res.is_err(), "expected verifier to reject '{label}', but it passed:\n{m}");
}

// ============================================================================
// Section A: Verifier unit tests (verify_*)
// ============================================================================

#[test]
fn verify_valid_minimal_and_complex_cfgs() {
    let m = minimal_valid_module();
    verify(&m).expect("minimal module should verify");

    // Loop + diamond + slot + call + effects
    let mut m = IrModule::new();
    let s = m.intern_str("hello");

    // fn helper(x: i64, p: Ptr) -> i64
    m.funcs.push(IrFunc {
        id: FuncId(0),
        name: "helper".to_string(),
        params: vec![ScalarTy::I64, ScalarTy::Ptr],
        ret_ty: ScalarTy::I64,
        slots: Vec::new(),
        num_regs: 5,
        blocks: vec![IrBlock {
            id: BlockId(0),
            insts: vec![
                IrInst::Load64 {
                    dst: Reg(2),
                    ty: ScalarTy::I64,
                    addr: Reg(1),
                },
                IrInst::Binary {
                    dst: Reg(3),
                    op: IrBinOp::Add,
                    lhs: Reg(0),
                    rhs: Reg(2),
                },
                IrInst::Unary {
                    dst: Reg(4),
                    op: IrUnaryOp::Neg,
                    val: Reg(3),
                },
            ],
            term: IrTerm::Return(Some(Reg(4))),
        }],
        is_test: false,
    });

    // fn main() -> Unit
    m.funcs.push(IrFunc {
        id: FuncId(1),
        name: "main".to_string(),
        params: Vec::new(),
        ret_ty: ScalarTy::Unit,
        slots: vec![SlotDecl {
            id: Slot(0),
            size_bytes: 16,
            debug_name: "buf".to_string(),
        }],
        num_regs: 10,
        blocks: vec![
            IrBlock {
                id: BlockId(0),
                insts: vec![
                    IrInst::SlotAddr { dst: Reg(0), slot: Slot(0) },
                    IrInst::ConstInt { dst: Reg(1), ty: ScalarTy::I64, value: 10 },
                    IrInst::Store64 { addr: Reg(0), val: Reg(1) },
                    IrInst::PtrOffset { dst: Reg(2), base: Reg(0), offset_bytes: 8 },
                    IrInst::Store64 { addr: Reg(2), val: Reg(1) },
                    IrInst::ConstInt { dst: Reg(3), ty: ScalarTy::Bool, value: 1 },
                ],
                term: IrTerm::Branch {
                    cond: Reg(3),
                    then_bb: BlockId(1),
                    else_bb: BlockId(2),
                },
            },
            IrBlock {
                id: BlockId(1),
                insts: vec![
                    IrInst::Call {
                        dst: Some(Reg(4)),
                        callee: FuncId(0),
                        args: vec![Reg(1), Reg(0)],
                    },
                    IrInst::Effect(EffectOp::PrintI64 { val: Reg(4), newline: true }),
                ],
                term: IrTerm::Jump(BlockId(3)),
            },
            IrBlock {
                id: BlockId(2),
                insts: vec![
                    IrInst::StrAddr { dst: Reg(5), str_id: s },
                    IrInst::ConstInt { dst: Reg(6), ty: ScalarTy::U64, value: 5 },
                    IrInst::Effect(EffectOp::PrintStr {
                        ptr: Reg(5),
                        len: Reg(6),
                        stderr: false,
                        newline: true,
                    }),
                ],
                term: IrTerm::Jump(BlockId(3)),
            },
            IrBlock {
                id: BlockId(3),
                insts: vec![
                    IrInst::ConstInt { dst: Reg(7), ty: ScalarTy::Ptr, value: 0 },
                    IrInst::ConstInt { dst: Reg(8), ty: ScalarTy::U64, value: 0 },
                    IrInst::Effect(EffectOp::FsExists {
                        prefix_ptr: Reg(7),
                        prefix_len: Reg(8),
                        path_ptr: Reg(7),
                        path_len: Reg(8),
                        dst: Reg(9),
                    }),
                    IrInst::Effect(EffectOp::PrintBool { val: Reg(9), newline: true }),
                ],
                term: IrTerm::Return(None),
            },
        ],
        is_test: false,
    });
    m.entry = Some(FuncId(1));
    verify(&m).expect("complex CFG module should verify");
}

#[test]
fn verify_rejects_func_index_mismatch() {
    let mut m = minimal_valid_module();
    m.funcs[0].id = FuncId(1);
    assert_rejected(&m, "func index mismatch");
}

#[test]
fn verify_rejects_block_index_mismatch() {
    let mut m = minimal_valid_module();
    m.funcs[0].blocks[0].id = BlockId(5);
    assert_rejected(&m, "block index mismatch");
}

#[test]
fn verify_rejects_slot_index_mismatch() {
    let mut m = minimal_valid_module();
    m.funcs[0].slots.push(SlotDecl {
        id: Slot(2),
        size_bytes: 8,
        debug_name: "bad".to_string(),
    });
    assert_rejected(&m, "slot index mismatch");
}

#[test]
fn verify_rejects_empty_blocks() {
    let mut m = IrModule::new();
    m.funcs.push(IrFunc {
        id: FuncId(0),
        name: "empty".to_string(),
        params: Vec::new(),
        ret_ty: ScalarTy::Unit,
        slots: Vec::new(),
        num_regs: 0,
        blocks: Vec::new(),
        is_test: false,
    });
    assert_rejected(&m, "empty blocks");
}

#[test]
fn verify_rejects_double_definition_inst() {
    let m = simple_module(
        ScalarTy::I64,
        Vec::new(),
        2,
        vec![
            IrInst::ConstInt { dst: Reg(0), ty: ScalarTy::I64, value: 1 },
            IrInst::ConstInt { dst: Reg(0), ty: ScalarTy::I64, value: 2 },
        ],
        IrTerm::Return(Some(Reg(0))),
    );
    assert_rejected(&m, "double definition of inst dst");
}

#[test]
fn verify_rejects_double_definition_param() {
    let m = simple_module(
        ScalarTy::I64,
        vec![ScalarTy::I64],
        2,
        vec![IrInst::ConstInt { dst: Reg(0), ty: ScalarTy::I64, value: 1 }],
        IrTerm::Return(Some(Reg(0))),
    );
    assert_rejected(&m, "redefinition of param register");
}

#[test]
fn verify_rejects_dominance_violation_diamond() {
    let mut m = IrModule::new();
    m.funcs.push(IrFunc {
        id: FuncId(0),
        name: "dom_diamond".to_string(),
        params: vec![ScalarTy::Bool],
        ret_ty: ScalarTy::I64,
        slots: Vec::new(),
        num_regs: 2,
        blocks: vec![
            IrBlock {
                id: BlockId(0),
                insts: Vec::new(),
                term: IrTerm::Branch {
                    cond: Reg(0),
                    then_bb: BlockId(1),
                    else_bb: BlockId(2),
                },
            },
            IrBlock {
                id: BlockId(1),
                insts: vec![IrInst::ConstInt {
                    dst: Reg(1),
                    ty: ScalarTy::I64,
                    value: 10,
                }],
                term: IrTerm::Jump(BlockId(3)),
            },
            IrBlock {
                id: BlockId(2),
                insts: Vec::new(),
                term: IrTerm::Jump(BlockId(3)),
            },
            IrBlock {
                id: BlockId(3),
                insts: Vec::new(),
                // r1 is defined only in bb1, which does NOT dominate bb3!
                term: IrTerm::Return(Some(Reg(1))),
            },
        ],
        is_test: false,
    });
    assert_rejected(&m, "diamond dominance violation");
}

#[test]
fn verify_rejects_dominance_violation_same_block_order() {
    let m = simple_module(
        ScalarTy::I64,
        Vec::new(),
        2,
        vec![
            IrInst::Unary {
                dst: Reg(1),
                op: IrUnaryOp::Neg,
                val: Reg(0),
            },
            IrInst::ConstInt {
                dst: Reg(0),
                ty: ScalarTy::I64,
                value: 5,
            },
        ],
        IrTerm::Return(Some(Reg(1))),
    );
    assert_rejected(&m, "use before def in same block");
}

#[test]
fn verify_rejects_dominance_violation_self_use() {
    let m = simple_module(
        ScalarTy::I64,
        Vec::new(),
        1,
        vec![IrInst::Unary {
            dst: Reg(0),
            op: IrUnaryOp::Neg,
            val: Reg(0),
        }],
        IrTerm::Return(Some(Reg(0))),
    );
    assert_rejected(&m, "self-use dominance violation");
}

#[test]
fn verify_rejects_dominance_violation_loop_body_to_header() {
    let mut m = IrModule::new();
    m.funcs.push(IrFunc {
        id: FuncId(0),
        name: "dom_loop".to_string(),
        params: Vec::new(),
        ret_ty: ScalarTy::Bool,
        slots: Vec::new(),
        num_regs: 1,
        blocks: vec![
            IrBlock {
                id: BlockId(0),
                insts: Vec::new(),
                term: IrTerm::Jump(BlockId(1)),
            },
            IrBlock {
                id: BlockId(1),
                insts: Vec::new(),
                term: IrTerm::Branch {
                    cond: Reg(0), // defined in bb2, not dominating bb1!
                    then_bb: BlockId(2),
                    else_bb: BlockId(3),
                },
            },
            IrBlock {
                id: BlockId(2),
                insts: vec![IrInst::ConstInt {
                    dst: Reg(0),
                    ty: ScalarTy::Bool,
                    value: 0,
                }],
                term: IrTerm::Jump(BlockId(1)),
            },
            IrBlock {
                id: BlockId(3),
                insts: Vec::new(),
                term: IrTerm::Return(Some(Reg(0))),
            },
        ],
        is_test: false,
    });
    assert_rejected(&m, "loop body def used in header");
}

#[test]
fn verify_rejects_dominance_violation_def_in_unreachable_block() {
    let mut m = IrModule::new();
    m.funcs.push(IrFunc {
        id: FuncId(0),
        name: "unreach_def".to_string(),
        params: Vec::new(),
        ret_ty: ScalarTy::I64,
        slots: Vec::new(),
        num_regs: 1,
        blocks: vec![
            IrBlock {
                id: BlockId(0),
                insts: Vec::new(),
                term: IrTerm::Return(Some(Reg(0))),
            },
            IrBlock {
                id: BlockId(1),
                insts: vec![IrInst::ConstInt {
                    dst: Reg(0),
                    ty: ScalarTy::I64,
                    value: 9,
                }],
                term: IrTerm::Trap { code: trap::ASSERT_FAILED },
            },
        ],
        is_test: false,
    });
    assert_rejected(&m, "def in unreachable block used in reachable block");
}

#[test]
fn verify_rejects_reg_out_of_bounds() {
    let m = simple_module(
        ScalarTy::I64,
        Vec::new(),
        1,
        vec![IrInst::ConstInt {
            dst: Reg(1),
            ty: ScalarTy::I64,
            value: 0,
        }],
        IrTerm::Return(Some(Reg(1))),
    );
    assert_rejected(&m, "reg out of bounds");
}

#[test]
fn verify_rejects_bool_const_2() {
    let m = simple_module(
        ScalarTy::Bool,
        Vec::new(),
        1,
        vec![IrInst::ConstInt {
            dst: Reg(0),
            ty: ScalarTy::Bool,
            value: 2,
        }],
        IrTerm::Return(Some(Reg(0))),
    );
    assert_rejected(&m, "Bool ConstInt = 2");
}

#[test]
fn verify_rejects_ptr_const_nonzero() {
    let m = simple_module(
        ScalarTy::Ptr,
        Vec::new(),
        1,
        vec![IrInst::ConstInt {
            dst: Reg(0),
            ty: ScalarTy::Ptr,
            value: 8,
        }],
        IrTerm::Return(Some(Reg(0))),
    );
    assert_rejected(&m, "Ptr ConstInt != 0");
}

#[test]
fn verify_rejects_unit_const() {
    let m = simple_module(
        ScalarTy::Unit,
        Vec::new(),
        1,
        vec![IrInst::ConstInt {
            dst: Reg(0),
            ty: ScalarTy::Unit,
            value: 0,
        }],
        IrTerm::Return(None),
    );
    assert_rejected(&m, "Unit ConstInt");
}

#[test]
fn verify_rejects_zero_byte_slot() {
    let mut m = minimal_valid_module();
    m.funcs[0].slots.push(SlotDecl {
        id: Slot(0),
        size_bytes: 0,
        debug_name: "zero".to_string(),
    });
    assert_rejected(&m, "0-byte slot");
}

#[test]
fn verify_rejects_unaligned_slot() {
    let mut m = minimal_valid_module();
    m.funcs[0].slots.push(SlotDecl {
        id: Slot(0),
        size_bytes: 12,
        debug_name: "unaligned".to_string(),
    });
    assert_rejected(&m, "unaligned slot");
}

#[test]
fn verify_rejects_zero_or_unaligned_memcopy() {
    let mut m = simple_module(
        ScalarTy::Unit,
        Vec::new(),
        1,
        vec![
            IrInst::SlotAddr { dst: Reg(0), slot: Slot(0) },
            IrInst::MemCopy { dst_addr: Reg(0), src_addr: Reg(0), size_bytes: 0 },
        ],
        IrTerm::Return(None),
    );
    m.funcs[0].slots.push(SlotDecl {
        id: Slot(0),
        size_bytes: 8,
        debug_name: "s".to_string(),
    });
    assert_rejected(&m, "0-byte MemCopy");

    if let IrInst::MemCopy { size_bytes, .. } = &mut m.funcs[0].blocks[0].insts[1] {
        *size_bytes = 4;
    }
    assert_rejected(&m, "unaligned MemCopy");
}

#[test]
fn verify_rejects_unit_param() {
    let m = simple_module(
        ScalarTy::Unit,
        vec![ScalarTy::Unit],
        1,
        Vec::new(),
        IrTerm::Return(None),
    );
    assert_rejected(&m, "Unit parameter");
}

#[test]
fn verify_rejects_unit_load() {
    let mut m = simple_module(
        ScalarTy::Unit,
        Vec::new(),
        2,
        vec![
            IrInst::SlotAddr { dst: Reg(0), slot: Slot(0) },
            IrInst::Load64 { dst: Reg(1), ty: ScalarTy::Unit, addr: Reg(0) },
        ],
        IrTerm::Return(None),
    );
    m.funcs[0].slots.push(SlotDecl {
        id: Slot(0),
        size_bytes: 8,
        debug_name: "s".to_string(),
    });
    assert_rejected(&m, "Unit Load64");
}

#[test]
fn verify_rejects_wrong_call_arity() {
    let mut m = IrModule::new();
    m.funcs.push(IrFunc {
        id: FuncId(0),
        name: "callee".to_string(),
        params: vec![ScalarTy::I64, ScalarTy::I64],
        ret_ty: ScalarTy::I64,
        slots: Vec::new(),
        num_regs: 2,
        blocks: vec![IrBlock {
            id: BlockId(0),
            insts: Vec::new(),
            term: IrTerm::Return(Some(Reg(0))),
        }],
        is_test: false,
    });
    m.funcs.push(IrFunc {
        id: FuncId(1),
        name: "caller".to_string(),
        params: Vec::new(),
        ret_ty: ScalarTy::I64,
        slots: Vec::new(),
        num_regs: 2,
        blocks: vec![IrBlock {
            id: BlockId(0),
            insts: vec![
                IrInst::ConstInt { dst: Reg(0), ty: ScalarTy::I64, value: 1 },
                IrInst::Call { dst: Some(Reg(1)), callee: FuncId(0), args: vec![Reg(0)] },
            ],
            term: IrTerm::Return(Some(Reg(1))),
        }],
        is_test: false,
    });
    assert_rejected(&m, "wrong call arity");
}

#[test]
fn verify_rejects_wrong_call_arg_type() {
    let mut m = IrModule::new();
    m.funcs.push(IrFunc {
        id: FuncId(0),
        name: "callee".to_string(),
        params: vec![ScalarTy::U64],
        ret_ty: ScalarTy::Unit,
        slots: Vec::new(),
        num_regs: 1,
        blocks: vec![IrBlock {
            id: BlockId(0),
            insts: Vec::new(),
            term: IrTerm::Return(None),
        }],
        is_test: false,
    });
    m.funcs.push(IrFunc {
        id: FuncId(1),
        name: "caller".to_string(),
        params: Vec::new(),
        ret_ty: ScalarTy::Unit,
        slots: Vec::new(),
        num_regs: 1,
        blocks: vec![IrBlock {
            id: BlockId(0),
            insts: vec![
                IrInst::ConstInt { dst: Reg(0), ty: ScalarTy::I64, value: 1 },
                IrInst::Call { dst: None, callee: FuncId(0), args: vec![Reg(0)] },
            ],
            term: IrTerm::Return(None),
        }],
        is_test: false,
    });
    assert_rejected(&m, "wrong call arg type");
}

#[test]
fn verify_rejects_call_dst_mismatch_unit() {
    let mut m = IrModule::new();
    m.funcs.push(IrFunc {
        id: FuncId(0),
        name: "void_fn".to_string(),
        params: Vec::new(),
        ret_ty: ScalarTy::Unit,
        slots: Vec::new(),
        num_regs: 0,
        blocks: vec![IrBlock {
            id: BlockId(0),
            insts: Vec::new(),
            term: IrTerm::Return(None),
        }],
        is_test: false,
    });
    m.funcs.push(IrFunc {
        id: FuncId(1),
        name: "caller".to_string(),
        params: Vec::new(),
        ret_ty: ScalarTy::Unit,
        slots: Vec::new(),
        num_regs: 1,
        blocks: vec![IrBlock {
            id: BlockId(0),
            insts: vec![IrInst::Call {
                dst: Some(Reg(0)),
                callee: FuncId(0),
                args: Vec::new(),
            }],
            term: IrTerm::Return(None),
        }],
        is_test: false,
    });
    assert_rejected(&m, "Some(dst) on Unit call");
}

#[test]
fn verify_rejects_invalid_block_id() {
    let m = simple_module(
        ScalarTy::Unit,
        Vec::new(),
        0,
        Vec::new(),
        IrTerm::Jump(BlockId(9)),
    );
    assert_rejected(&m, "invalid BlockId");
}

#[test]
fn verify_rejects_invalid_str_id() {
    let m = simple_module(
        ScalarTy::Ptr,
        Vec::new(),
        1,
        vec![IrInst::StrAddr { dst: Reg(0), str_id: StrId(0) }],
        IrTerm::Return(Some(Reg(0))),
    );
    assert_rejected(&m, "invalid StrId");
}

#[test]
fn verify_rejects_invalid_slot_id() {
    let m = simple_module(
        ScalarTy::Ptr,
        Vec::new(),
        1,
        vec![IrInst::SlotAddr { dst: Reg(0), slot: Slot(0) }],
        IrTerm::Return(Some(Reg(0))),
    );
    assert_rejected(&m, "invalid Slot");
}

#[test]
fn verify_rejects_invalid_callee_func_id() {
    let m = simple_module(
        ScalarTy::Unit,
        Vec::new(),
        0,
        vec![IrInst::Call {
            dst: None,
            callee: FuncId(7),
            args: Vec::new(),
        }],
        IrTerm::Return(None),
    );
    assert_rejected(&m, "invalid callee FuncId");
}

#[test]
fn verify_rejects_test_with_params() {
    let mut m = simple_module(
        ScalarTy::Unit,
        vec![ScalarTy::I64],
        1,
        Vec::new(),
        IrTerm::Return(None),
    );
    m.funcs[0].is_test = true;
    assert_rejected(&m, "test with params");
}

#[test]
fn verify_rejects_test_with_non_unit_return() {
    let mut m = minimal_valid_module();
    m.funcs[0].is_test = true;
    assert_rejected(&m, "test with non-Unit return");
}

#[test]
fn verify_rejects_entry_with_params() {
    let mut m = simple_module(
        ScalarTy::I64,
        vec![ScalarTy::I64],
        1,
        Vec::new(),
        IrTerm::Return(Some(Reg(0))),
    );
    m.entry = Some(FuncId(0));
    assert_rejected(&m, "entry with params");
}

#[test]
fn verify_rejects_entry_with_bool_return() {
    let mut m = simple_module(
        ScalarTy::Bool,
        Vec::new(),
        1,
        vec![IrInst::ConstInt { dst: Reg(0), ty: ScalarTy::Bool, value: 1 }],
        IrTerm::Return(Some(Reg(0))),
    );
    m.entry = Some(FuncId(0));
    assert_rejected(&m, "entry returning Bool");
}

#[test]
fn verify_rejects_add_on_ptr() {
    let m = simple_module(
        ScalarTy::Ptr,
        vec![ScalarTy::Ptr, ScalarTy::Ptr],
        3,
        vec![IrInst::Binary {
            dst: Reg(2),
            op: IrBinOp::Add,
            lhs: Reg(0),
            rhs: Reg(1),
        }],
        IrTerm::Return(Some(Reg(2))),
    );
    assert_rejected(&m, "Add on Ptr");
}

#[test]
fn verify_rejects_signed_op_on_u64() {
    let m = simple_module(
        ScalarTy::I64,
        vec![ScalarTy::U64, ScalarTy::U64],
        3,
        vec![IrInst::Binary {
            dst: Reg(2),
            op: IrBinOp::SDiv,
            lhs: Reg(0),
            rhs: Reg(1),
        }],
        IrTerm::Return(Some(Reg(2))),
    );
    assert_rejected(&m, "SDiv on U64");
}

#[test]
fn verify_rejects_unsigned_op_on_i64() {
    let m = simple_module(
        ScalarTy::Bool,
        vec![ScalarTy::I64, ScalarTy::I64],
        3,
        vec![IrInst::Binary {
            dst: Reg(2),
            op: IrBinOp::ULt,
            lhs: Reg(0),
            rhs: Reg(1),
        }],
        IrTerm::Return(Some(Reg(2))),
    );
    assert_rejected(&m, "ULt on I64");
}

#[test]
fn verify_rejects_mismatched_binary_operand_types() {
    let m = simple_module(
        ScalarTy::Bool,
        vec![ScalarTy::I64, ScalarTy::U64],
        3,
        vec![IrInst::Binary {
            dst: Reg(2),
            op: IrBinOp::Eq,
            lhs: Reg(0),
            rhs: Reg(1),
        }],
        IrTerm::Return(Some(Reg(2))),
    );
    assert_rejected(&m, "Eq with I64 vs U64");
}

#[test]
fn verify_rejects_neg_and_bool_not_wrong_types() {
    let m1 = simple_module(
        ScalarTy::I64,
        vec![ScalarTy::U64],
        2,
        vec![IrInst::Unary {
            dst: Reg(1),
            op: IrUnaryOp::Neg,
            val: Reg(0),
        }],
        IrTerm::Return(Some(Reg(1))),
    );
    assert_rejected(&m1, "Neg on U64");

    let m2 = simple_module(
        ScalarTy::Bool,
        vec![ScalarTy::I64],
        2,
        vec![IrInst::Unary {
            dst: Reg(1),
            op: IrUnaryOp::BoolNot,
            val: Reg(0),
        }],
        IrTerm::Return(Some(Reg(1))),
    );
    assert_rejected(&m2, "BoolNot on I64");
}

#[test]
fn verify_rejects_branch_non_bool_cond() {
    let m = simple_module(
        ScalarTy::Unit,
        vec![ScalarTy::I64],
        1,
        Vec::new(),
        IrTerm::Branch {
            cond: Reg(0),
            then_bb: BlockId(0),
            else_bb: BlockId(0),
        },
    );
    assert_rejected(&m, "Branch with I64 cond");
}

#[test]
fn verify_rejects_return_type_mismatch() {
    let m = simple_module(
        ScalarTy::I64,
        vec![ScalarTy::U64],
        1,
        Vec::new(),
        IrTerm::Return(Some(Reg(0))),
    );
    assert_rejected(&m, "Return U64 from I64 fn");
}

#[test]
fn verify_rejects_stack_overflow_trap() {
    let m = simple_module(
        ScalarTy::Unit,
        Vec::new(),
        0,
        Vec::new(),
        IrTerm::Trap {
            code: trap::STACK_OVERFLOW,
        },
    );
    assert_rejected(&m, "IrTerm::Trap STACK_OVERFLOW");
}

#[test]
fn verify_rejects_effect_wrong_types() {
    let m = simple_module(
        ScalarTy::Unit,
        vec![ScalarTy::U64],
        1,
        vec![IrInst::Effect(EffectOp::PrintI64 {
            val: Reg(0),
            newline: true,
        })],
        IrTerm::Return(None),
    );
    assert_rejected(&m, "PrintI64 with U64");
}

#[test]
fn verify_allows_unreachable_block_and_mixed_shifts_and_test_entry() {
    let mut m = IrModule::new();
    m.funcs.push(IrFunc {
        id: FuncId(0),
        name: "mixed_shift_test".to_string(),
        params: Vec::new(),
        ret_ty: ScalarTy::Unit,
        slots: Vec::new(),
        num_regs: 5,
        blocks: vec![
            IrBlock {
                id: BlockId(0),
                insts: vec![
                    IrInst::ConstInt { dst: Reg(0), ty: ScalarTy::I64, value: (-16i64) as u64 },
                    IrInst::ConstInt { dst: Reg(1), ty: ScalarTy::U64, value: 2 },
                    IrInst::Binary { dst: Reg(2), op: IrBinOp::AShr, lhs: Reg(0), rhs: Reg(1) },
                    IrInst::Binary { dst: Reg(3), op: IrBinOp::LShr, lhs: Reg(1), rhs: Reg(2) },
                    IrInst::Binary { dst: Reg(4), op: IrBinOp::Shl, lhs: Reg(0), rhs: Reg(3) },
                ],
                term: IrTerm::Return(None),
            },
            // Unreachable block with valid self-contained IR is allowed
            IrBlock {
                id: BlockId(1),
                insts: Vec::new(),
                term: IrTerm::Trap { code: trap::ASSERT_FAILED },
            },
        ],
        is_test: true,
    });
    m.entry = Some(FuncId(0));
    verify(&m).expect("mixed shifts, unreachable block, and test entry should verify");
}

#[test]
fn verify_allows_huge_num_regs_without_oom() {
    let m = simple_module(
        ScalarTy::I64,
        Vec::new(),
        u32::MAX,
        vec![IrInst::ConstInt {
            dst: Reg(1_000_000),
            ty: ScalarTy::I64,
            value: 7,
        }],
        IrTerm::Return(Some(Reg(1_000_000))),
    );
    verify(&m).expect("sparse reg map should handle huge num_regs without OOM");
}

// ============================================================================
// Differential Execution Helpers
// ============================================================================

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn cwd_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "whit_diff_{prefix}_{}_{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct CwdGuard {
    prev: PathBuf,
}

impl CwdGuard {
    fn enter(dir: &Path) -> Self {
        let prev = std::env::current_dir().expect("get current_dir");
        std::env::set_current_dir(dir).expect("set current_dir");
        Self { prev }
    }
}

impl Drop for CwdGuard {
    fn drop(&mut self) {
        let _ = std::env::set_current_dir(&self.prev);
    }
}

fn collect_files(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    fn walk(base: &Path, cur: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
        let entries = fs::read_dir(cur).expect("read_dir");
        for entry in entries {
            let entry = entry.expect("dir entry");
            let p = entry.path();
            if p.is_dir() {
                walk(base, &p, out);
            } else {
                let rel = p.strip_prefix(base).expect("strip prefix").to_path_buf();
                let data = fs::read(&p).expect("read file");
                out.insert(rel, data);
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

fn assert_ir_matches_native(
    label: &str,
    module: &IrModule,
    use_temp_cwd: bool,
    compare_files: bool,
    setup_fs: Option<&dyn Fn(&Path)>,
    expected_exit: Option<u32>,
) {
    verify(module).unwrap_or_else(|e| panic!("[{label}] verify failed: {e}\n{module}"));

    let exe_bytes = pe::emit_windows_exe(module)
        .unwrap_or_else(|e| panic!("[{label}] emit_windows_exe failed: {e}"));
    let exe_dir = TempDir::new("exe_bin");
    let exe_path = exe_dir.path.join("prog.exe");
    fs::write(&exe_path, &exe_bytes).expect("write exe");

    let (interp_out, exe_out, interp_files, exe_files) = if use_temp_cwd {
        let _guard = cwd_lock().lock().unwrap_or_else(|e| e.into_inner());
        let idir = TempDir::new("interp_cwd");
        let edir = TempDir::new("native_cwd");
        if let Some(setup) = setup_fs {
            setup(&idir.path);
            setup(&edir.path);
        }

        let i_out = {
            let _cwd = CwdGuard::enter(&idir.path);
            interp::run_entry(module)
        };
        let e_out = Command::new(&exe_path)
            .current_dir(&edir.path)
            .output()
            .unwrap_or_else(|e| panic!("[{label}] failed to run exe: {e}"));

        let ifiles = if compare_files {
            collect_files(&idir.path)
        } else {
            BTreeMap::new()
        };
        let efiles = if compare_files {
            collect_files(&edir.path)
        } else {
            BTreeMap::new()
        };
        (i_out, e_out, ifiles, efiles)
    } else {
        let i_out = interp::run_entry(module);
        let e_out = Command::new(&exe_path)
            .output()
            .unwrap_or_else(|e| panic!("[{label}] failed to run exe: {e}"));
        (i_out, e_out, BTreeMap::new(), BTreeMap::new())
    };

    assert!(
        interp_out.internal_error.is_none(),
        "[{label}] interp internal error: {:?}",
        interp_out.internal_error
    );

    let native_exit = exe_out
        .status
        .code()
        .unwrap_or_else(|| panic!("[{label}] exe terminated without exit code")) as u32;

    assert_eq!(
        interp_out.exit_code, native_exit,
        "[{label}] exit code mismatch: interp={} native={}\ninterp stdout: {:?}\nnative stdout: {:?}\ninterp stderr: {:?}\nnative stderr: {:?}",
        interp_out.exit_code,
        native_exit,
        interp_out.stdout,
        String::from_utf8_lossy(&exe_out.stdout),
        interp_out.stderr,
        String::from_utf8_lossy(&exe_out.stderr),
    );
    assert_eq!(
        interp_out.stdout_bytes.as_slice(),
        exe_out.stdout.as_slice(),
        "[{label}] stdout bytes mismatch:\ninterp: {:?}\nnative: {:?}",
        interp_out.stdout_bytes,
        exe_out.stdout,
    );
    assert_eq!(
        interp_out.stderr_bytes.as_slice(),
        exe_out.stderr.as_slice(),
        "[{label}] stderr bytes mismatch:\ninterp: {:?}\nnative: {:?}",
        interp_out.stderr_bytes,
        exe_out.stderr,
    );
    if compare_files {
        assert_eq!(interp_files, exe_files, "[{label}] written files mismatch");
    }
    if let Some(code) = expected_exit {
        assert_eq!(interp_out.exit_code, code, "[{label}] unexpected exit code");
    }
}

// ============================================================================
// Section B: 500+ fixed-seed random IR differential tests + IR trap tests
// ============================================================================

struct Xorshift64(u64);

impl Xorshift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn range(&mut self, n: usize) -> usize {
        (self.next_u64() as usize) % n
    }
}

struct FuncBuilder {
    id: FuncId,
    name: String,
    params: Vec<ScalarTy>,
    ret_ty: ScalarTy,
    slots: Vec<SlotDecl>,
    next_reg: u32,
    blocks: Vec<IrBlock>,
    cur_bb: usize,
}

impl FuncBuilder {
    fn new(id: FuncId, name: String, params: Vec<ScalarTy>, ret_ty: ScalarTy) -> Self {
        let next_reg = params.len() as u32;
        Self {
            id,
            name,
            params,
            ret_ty,
            slots: Vec::new(),
            next_reg,
            blocks: vec![IrBlock {
                id: BlockId(0),
                insts: Vec::new(),
                term: IrTerm::Return(None),
            }],
            cur_bb: 0,
        }
    }

    fn fresh_reg(&mut self) -> Reg {
        let r = Reg(self.next_reg);
        self.next_reg += 1;
        r
    }

    fn fresh_slot(&mut self, name: &str) -> Slot {
        let s = Slot(self.slots.len() as u32);
        self.slots.push(SlotDecl {
            id: s,
            size_bytes: 8,
            debug_name: name.to_string(),
        });
        s
    }

    fn new_block(&mut self) -> BlockId {
        let id = BlockId(self.blocks.len() as u32);
        self.blocks.push(IrBlock {
            id,
            insts: Vec::new(),
            term: IrTerm::Return(None),
        });
        id
    }

    fn emit(&mut self, inst: IrInst) {
        self.blocks[self.cur_bb].insts.push(inst);
    }

    fn set_term(&mut self, term: IrTerm) {
        self.blocks[self.cur_bb].term = term;
    }

    fn const_int(&mut self, ty: ScalarTy, value: u64) -> Reg {
        let dst = self.fresh_reg();
        self.emit(IrInst::ConstInt { dst, ty, value });
        dst
    }

    fn bin(&mut self, op: IrBinOp, lhs: Reg, rhs: Reg) -> Reg {
        let dst = self.fresh_reg();
        self.emit(IrInst::Binary { dst, op, lhs, rhs });
        dst
    }

    fn un(&mut self, op: IrUnaryOp, val: Reg) -> Reg {
        let dst = self.fresh_reg();
        self.emit(IrInst::Unary { dst, op, val });
        dst
    }

    fn finish(self) -> IrFunc {
        IrFunc {
            id: self.id,
            name: self.name,
            params: self.params,
            ret_ty: self.ret_ty,
            slots: self.slots,
            num_regs: self.next_reg,
            blocks: self.blocks,
            is_test: false,
        }
    }
}

fn interesting_u64(rng: &mut Xorshift64) -> u64 {
    const SPECIAL: &[u64] = &[
        0,
        1,
        2,
        3,
        7,
        31,
        32,
        63,
        64,
        65,
        127,
        128,
        0xffff_ffff,
        0x1_0000_0000,
        0x7fff_ffff_ffff_ffff,
        0x8000_0000_0000_0000,
        0xffff_ffff_ffff_fffe,
        0xffff_ffff_ffff_ffff,
    ];
    if rng.range(2) == 0 {
        SPECIAL[rng.range(SPECIAL.len())]
    } else {
        rng.next_u64()
    }
}

fn gen_random_arith_func(rng: &mut Xorshift64, id: FuncId) -> IrFunc {
    let ret_ty = match rng.range(3) {
        0 => ScalarTy::I64,
        1 => ScalarTy::U64,
        _ => ScalarTy::Bool,
    };
    let mut fb = FuncBuilder::new(id, format!("rand_{}", id.0), Vec::new(), ret_ty);

    let mut i64_regs: Vec<Reg> = Vec::new();
    let mut u64_regs: Vec<Reg> = Vec::new();
    let mut bool_regs: Vec<Reg> = Vec::new();

    for _ in 0..4 {
        let v = interesting_u64(rng);
        i64_regs.push(fb.const_int(ScalarTy::I64, v));
    }
    for _ in 0..4 {
        let v = interesting_u64(rng);
        u64_regs.push(fb.const_int(ScalarTy::U64, v));
    }
    for _ in 0..2 {
        let v = rng.range(2) as u64;
        bool_regs.push(fb.const_int(ScalarTy::Bool, v));
    }

    // Emit a sequence of random unary/binary ops (including safe guarded div/rem)
    let ops_count = 6 + rng.range(8);
    for _ in 0..ops_count {
        match rng.range(16) {
            0..=4 => {
                // I64 binary (wrapping/bitwise/shift)
                let lhs = i64_regs[rng.range(i64_regs.len())];
                let op = match rng.range(7) {
                    0 => IrBinOp::Add,
                    1 => IrBinOp::Sub,
                    2 => IrBinOp::Mul,
                    3 => IrBinOp::BitAnd,
                    4 => IrBinOp::BitOr,
                    5 => IrBinOp::BitXor,
                    _ => {
                        let rhs = if rng.range(2) == 0 {
                            i64_regs[rng.range(i64_regs.len())]
                        } else {
                            u64_regs[rng.range(u64_regs.len())]
                        };
                        let sh = if rng.range(2) == 0 { IrBinOp::Shl } else { IrBinOp::AShr };
                        let r = fb.bin(sh, lhs, rhs);
                        i64_regs.push(r);
                        continue;
                    }
                };
                let rhs = i64_regs[rng.range(i64_regs.len())];
                let r = fb.bin(op, lhs, rhs);
                i64_regs.push(r);
            }
            5..=8 => {
                // U64 binary (wrapping/bitwise/shift)
                let lhs = u64_regs[rng.range(u64_regs.len())];
                let op = match rng.range(7) {
                    0 => IrBinOp::Add,
                    1 => IrBinOp::Sub,
                    2 => IrBinOp::Mul,
                    3 => IrBinOp::BitAnd,
                    4 => IrBinOp::BitOr,
                    5 => IrBinOp::BitXor,
                    _ => {
                        let rhs = if rng.range(2) == 0 {
                            i64_regs[rng.range(i64_regs.len())]
                        } else {
                            u64_regs[rng.range(u64_regs.len())]
                        };
                        let sh = if rng.range(2) == 0 { IrBinOp::Shl } else { IrBinOp::LShr };
                        let r = fb.bin(sh, lhs, rhs);
                        u64_regs.push(r);
                        continue;
                    }
                };
                let rhs = u64_regs[rng.range(u64_regs.len())];
                let r = fb.bin(op, lhs, rhs);
                u64_regs.push(r);
            }
            9 => {
                // Safe guarded SDiv/SRem
                let lhs = i64_regs[rng.range(i64_regs.len())];
                let rhs = i64_regs[rng.range(i64_regs.len())];
                let op = if rng.range(2) == 0 { IrBinOp::SDiv } else { IrBinOp::SRem };
                let zero = fb.const_int(ScalarTy::I64, 0);
                let neg1 = fb.const_int(ScalarTy::I64, (-1i64) as u64);
                let imin = fb.const_int(ScalarTy::I64, i64::MIN as u64);
                let is_zero = fb.bin(IrBinOp::Eq, rhs, zero);
                let slot = fb.fresh_slot("sdiv_res");
                let addr = fb.fresh_reg();
                fb.emit(IrInst::SlotAddr { dst: addr, slot });
                let fallback_bb = fb.new_block();
                let check_ovf_bb = fb.new_block();
                let check_min_bb = fb.new_block();
                let do_div_bb = fb.new_block();
                let join_bb = fb.new_block();
                fb.set_term(IrTerm::Branch {
                    cond: is_zero,
                    then_bb: fallback_bb,
                    else_bb: check_ovf_bb,
                });
                fb.cur_bb = fallback_bb.0 as usize;
                fb.emit(IrInst::Store64 { addr, val: lhs });
                fb.set_term(IrTerm::Jump(join_bb));

                fb.cur_bb = check_ovf_bb.0 as usize;
                let rhs_is_neg1 = fb.bin(IrBinOp::Eq, rhs, neg1);
                fb.set_term(IrTerm::Branch {
                    cond: rhs_is_neg1,
                    then_bb: check_min_bb,
                    else_bb: do_div_bb,
                });

                fb.cur_bb = check_min_bb.0 as usize;
                let lhs_is_min = fb.bin(IrBinOp::Eq, lhs, imin);
                fb.set_term(IrTerm::Branch {
                    cond: lhs_is_min,
                    then_bb: fallback_bb,
                    else_bb: do_div_bb,
                });

                fb.cur_bb = do_div_bb.0 as usize;
                let q = fb.bin(op, lhs, rhs);
                fb.emit(IrInst::Store64 { addr, val: q });
                fb.set_term(IrTerm::Jump(join_bb));

                fb.cur_bb = join_bb.0 as usize;
                let res = fb.fresh_reg();
                fb.emit(IrInst::Load64 { dst: res, ty: ScalarTy::I64, addr });
                i64_regs.push(res);
            }
            10 => {
                // Safe guarded UDiv/URem
                let lhs = u64_regs[rng.range(u64_regs.len())];
                let rhs = u64_regs[rng.range(u64_regs.len())];
                let op = if rng.range(2) == 0 { IrBinOp::UDiv } else { IrBinOp::URem };
                let zero = fb.const_int(ScalarTy::U64, 0);
                let is_zero = fb.bin(IrBinOp::Eq, rhs, zero);
                let slot = fb.fresh_slot("udiv_res");
                let addr = fb.fresh_reg();
                fb.emit(IrInst::SlotAddr { dst: addr, slot });
                let fallback_bb = fb.new_block();
                let do_div_bb = fb.new_block();
                let join_bb = fb.new_block();
                fb.set_term(IrTerm::Branch {
                    cond: is_zero,
                    then_bb: fallback_bb,
                    else_bb: do_div_bb,
                });
                fb.cur_bb = fallback_bb.0 as usize;
                fb.emit(IrInst::Store64 { addr, val: lhs });
                fb.set_term(IrTerm::Jump(join_bb));

                fb.cur_bb = do_div_bb.0 as usize;
                let q = fb.bin(op, lhs, rhs);
                fb.emit(IrInst::Store64 { addr, val: q });
                fb.set_term(IrTerm::Jump(join_bb));

                fb.cur_bb = join_bb.0 as usize;
                let res = fb.fresh_reg();
                fb.emit(IrInst::Load64 { dst: res, ty: ScalarTy::U64, addr });
                u64_regs.push(res);
            }
            11..=12 => {
                // Unary ops
                match rng.range(4) {
                    0 => {
                        let v = i64_regs[rng.range(i64_regs.len())];
                        let r = fb.un(IrUnaryOp::Neg, v);
                        i64_regs.push(r);
                    }
                    1 => {
                        let v = i64_regs[rng.range(i64_regs.len())];
                        let r = fb.un(IrUnaryOp::BitNot, v);
                        i64_regs.push(r);
                    }
                    2 => {
                        let v = u64_regs[rng.range(u64_regs.len())];
                        let r = fb.un(IrUnaryOp::BitNot, v);
                        u64_regs.push(r);
                    }
                    _ => {
                        let v = bool_regs[rng.range(bool_regs.len())];
                        let r = fb.un(IrUnaryOp::BoolNot, v);
                        bool_regs.push(r);
                    }
                }
            }
            _ => {
                // Comparisons producing Bool
                let r = match rng.range(3) {
                    0 => {
                        let a = i64_regs[rng.range(i64_regs.len())];
                        let b = i64_regs[rng.range(i64_regs.len())];
                        let op = match rng.range(6) {
                            0 => IrBinOp::Eq,
                            1 => IrBinOp::Ne,
                            2 => IrBinOp::SLt,
                            3 => IrBinOp::SLe,
                            4 => IrBinOp::SGt,
                            _ => IrBinOp::SGe,
                        };
                        fb.bin(op, a, b)
                    }
                    1 => {
                        let a = u64_regs[rng.range(u64_regs.len())];
                        let b = u64_regs[rng.range(u64_regs.len())];
                        let op = match rng.range(6) {
                            0 => IrBinOp::Eq,
                            1 => IrBinOp::Ne,
                            2 => IrBinOp::ULt,
                            3 => IrBinOp::ULe,
                            4 => IrBinOp::UGt,
                            _ => IrBinOp::UGe,
                        };
                        fb.bin(op, a, b)
                    }
                    _ => {
                        let a = bool_regs[rng.range(bool_regs.len())];
                        let b = bool_regs[rng.range(bool_regs.len())];
                        let op = if rng.range(2) == 0 { IrBinOp::Eq } else { IrBinOp::Ne };
                        fb.bin(op, a, b)
                    }
                };
                bool_regs.push(r);
            }
        }
    }

    // Small bounded loop on a slot (exercises loop back-edge + slot load/store)
    if rng.range(2) == 0 {
        let acc_slot = fb.fresh_slot("acc");
        let cnt_slot = fb.fresh_slot("cnt");
        let acc_addr = fb.fresh_reg();
        let cnt_addr = fb.fresh_reg();
        fb.emit(IrInst::SlotAddr { dst: acc_addr, slot: acc_slot });
        fb.emit(IrInst::SlotAddr { dst: cnt_addr, slot: cnt_slot });
        let init_acc = i64_regs[rng.range(i64_regs.len())];
        let iters = (1 + rng.range(5)) as u64;
        let init_cnt = fb.const_int(ScalarTy::I64, iters);
        let one = fb.const_int(ScalarTy::I64, 1);
        let zero = fb.const_int(ScalarTy::I64, 0);
        fb.emit(IrInst::Store64 { addr: acc_addr, val: init_acc });
        fb.emit(IrInst::Store64 { addr: cnt_addr, val: init_cnt });

        let hdr_bb = fb.new_block();
        let body_bb = fb.new_block();
        let exit_bb = fb.new_block();
        fb.set_term(IrTerm::Jump(hdr_bb));

        fb.cur_bb = hdr_bb.0 as usize;
        let c = fb.fresh_reg();
        fb.emit(IrInst::Load64 { dst: c, ty: ScalarTy::I64, addr: cnt_addr });
        let keep = fb.bin(IrBinOp::SGt, c, zero);
        fb.set_term(IrTerm::Branch {
            cond: keep,
            then_bb: body_bb,
            else_bb: exit_bb,
        });

        fb.cur_bb = body_bb.0 as usize;
        let a = fb.fresh_reg();
        fb.emit(IrInst::Load64 { dst: a, ty: ScalarTy::I64, addr: acc_addr });
        let a2 = fb.bin(IrBinOp::Add, a, c);
        let a3 = fb.bin(IrBinOp::BitXor, a2, init_acc);
        fb.emit(IrInst::Store64 { addr: acc_addr, val: a3 });
        let c2 = fb.bin(IrBinOp::Sub, c, one);
        fb.emit(IrInst::Store64 { addr: cnt_addr, val: c2 });
        fb.set_term(IrTerm::Jump(hdr_bb));

        fb.cur_bb = exit_bb.0 as usize;
        let final_acc = fb.fresh_reg();
        fb.emit(IrInst::Load64 { dst: final_acc, ty: ScalarTy::I64, addr: acc_addr });
        i64_regs.push(final_acc);
    }

    let ret_reg = match ret_ty {
        ScalarTy::I64 => i64_regs[i64_regs.len() - 1],
        ScalarTy::U64 => u64_regs[u64_regs.len() - 1],
        ScalarTy::Bool => bool_regs[bool_regs.len() - 1],
        _ => unreachable!(),
    };
    fb.set_term(IrTerm::Return(Some(ret_reg)));
    fb.finish()
}

#[test]
fn diff_random_arith_528_funcs() {
    let mut rng = Xorshift64(0x5748_4954_5F4D_3131); // "WHIT_M11"
    const BATCHES: usize = 24;
    const FUNCS_PER_BATCH: usize = 22; // 24 * 22 = 528 functions

    for batch in 0..BATCHES {
        let mut module = IrModule::new();
        let mut entry = FuncBuilder::new(
            FuncId(FUNCS_PER_BATCH as u32),
            format!("batch_entry_{batch}"),
            Vec::new(),
            ScalarTy::Unit,
        );

        for i in 0..FUNCS_PER_BATCH {
            let fid = FuncId(i as u32);
            let f = gen_random_arith_func(&mut rng, fid);
            let f_ret = f.ret_ty;
            module.funcs.push(f);

            let res = entry.fresh_reg();
            entry.emit(IrInst::Call {
                dst: Some(res),
                callee: fid,
                args: Vec::new(),
            });
            match f_ret {
                ScalarTy::I64 => entry.emit(IrInst::Effect(EffectOp::PrintI64 {
                    val: res,
                    newline: true,
                })),
                ScalarTy::U64 => entry.emit(IrInst::Effect(EffectOp::PrintU64 {
                    val: res,
                    newline: true,
                })),
                ScalarTy::Bool => entry.emit(IrInst::Effect(EffectOp::PrintBool {
                    val: res,
                    newline: true,
                })),
                _ => unreachable!(),
            }
        }

        entry.set_term(IrTerm::Return(None));
        module.funcs.push(entry.finish());
        module.entry = Some(FuncId(FUNCS_PER_BATCH as u32));

        assert_ir_matches_native(
            &format!("random_batch_{batch}"),
            &module,
            false,
            false,
            None,
            Some(0),
        );
    }
}

#[test]
fn diff_ir_traps() {
    // Explicit IrTerm::Trap for codes 101, 102, 103 with output before trap
    for code in [trap::DIV_ERROR, trap::ASSERT_FAILED, trap::CAP_SCOPE_VIOLATION] {
        let mut m = IrModule::new();
        let msg = m.intern_str(format!("pre_trap_{code}"));
        let mut fb = FuncBuilder::new(FuncId(0), "main".to_string(), Vec::new(), ScalarTy::Unit);
        let p = fb.fresh_reg();
        fb.emit(IrInst::StrAddr { dst: p, str_id: msg });
        let len = fb.const_int(ScalarTy::U64, m.strings[msg.0 as usize].len() as u64);
        fb.emit(IrInst::Effect(EffectOp::PrintStr {
            ptr: p,
            len,
            stderr: false,
            newline: true,
        }));
        fb.set_term(IrTerm::Trap { code });
        m.funcs.push(fb.finish());
        m.entry = Some(FuncId(0));
        assert_ir_matches_native(&format!("explicit_trap_{code}"), &m, false, false, None, Some(code));
    }

    // Dynamic division/remainder traps (code 101)
    let div_cases: Vec<(&str, ScalarTy, IrBinOp, u64, u64)> = vec![
        ("sdiv_zero", ScalarTy::I64, IrBinOp::SDiv, 10, 0),
        ("srem_zero", ScalarTy::I64, IrBinOp::SRem, 10, 0),
        ("udiv_zero", ScalarTy::U64, IrBinOp::UDiv, 10, 0),
        ("urem_zero", ScalarTy::U64, IrBinOp::URem, 10, 0),
        ("sdiv_min_neg1", ScalarTy::I64, IrBinOp::SDiv, i64::MIN as u64, (-1i64) as u64),
        ("srem_min_neg1", ScalarTy::I64, IrBinOp::SRem, i64::MIN as u64, (-1i64) as u64),
    ];
    for (name, ty, op, lhs_val, rhs_val) in div_cases {
        let mut m = IrModule::new();
        let mut fb = FuncBuilder::new(FuncId(0), "main".to_string(), Vec::new(), ScalarTy::Unit);
        let lhs = fb.const_int(ty, lhs_val);
        let rhs = fb.const_int(ty, rhs_val);
        let _q = fb.bin(op, lhs, rhs);
        fb.set_term(IrTerm::Return(None));
        m.funcs.push(fb.finish());
        m.entry = Some(FuncId(0));
        assert_ir_matches_native(name, &m, false, false, None, Some(trap::DIV_ERROR));
    }

    // Dynamic Fs scope violation traps (code 103)
    for (name, path, is_write) in [
        ("fs_exists_dotdot", "..\\secret.txt", false),
        ("fs_exists_colon", "C:file.txt", false),
        ("fs_exists_leading_slash", "/etc/passwd", false),
        ("fs_exists_leading_backslash", "\\windows\\win.ini", false),
        ("fs_write_dotdot", "../evil.txt", true),
    ] {
        let mut m = IrModule::new();
        let pfx = m.intern_str("sandbox");
        let pth = m.intern_str(path);
        let dat = m.intern_str("data");
        let mut fb = FuncBuilder::new(FuncId(0), "main".to_string(), Vec::new(), ScalarTy::Unit);
        let pp = fb.fresh_reg();
        fb.emit(IrInst::StrAddr { dst: pp, str_id: pfx });
        let pl = fb.const_int(ScalarTy::U64, "sandbox".len() as u64);
        let fp = fb.fresh_reg();
        fb.emit(IrInst::StrAddr { dst: fp, str_id: pth });
        let fl = fb.const_int(ScalarTy::U64, path.len() as u64);
        let dst = fb.fresh_reg();
        if is_write {
            let dp = fb.fresh_reg();
            fb.emit(IrInst::StrAddr { dst: dp, str_id: dat });
            let dl = fb.const_int(ScalarTy::U64, "data".len() as u64);
            fb.emit(IrInst::Effect(EffectOp::FsWriteStr {
                prefix_ptr: pp,
                prefix_len: pl,
                path_ptr: fp,
                path_len: fl,
                data_ptr: dp,
                data_len: dl,
                dst,
            }));
        } else {
            fb.emit(IrInst::Effect(EffectOp::FsExists {
                prefix_ptr: pp,
                prefix_len: pl,
                path_ptr: fp,
                path_len: fl,
                dst,
            }));
        }
        fb.set_term(IrTerm::Return(None));
        m.funcs.push(fb.finish());
        m.entry = Some(FuncId(0));
        assert_ir_matches_native(name, &m, true, false, None, Some(trap::CAP_SCOPE_VIOLATION));
    }
}

// ============================================================================
// Section C: End-to-end .whit corpus differential tests
// ============================================================================

fn compile_corpus(name: &str) -> IrModule {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("corpus")
        .join(name);
    let src = fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    whit::compile_to_ir(&src)
        .unwrap_or_else(|diags| panic!("compile_to_ir({name}) failed: {diags:?}"))
}

fn run_corpus(
    name: &str,
    use_temp_cwd: bool,
    compare_files: bool,
    setup_fs: Option<&dyn Fn(&Path)>,
    expected_exit: Option<u32>,
) {
    let module = compile_corpus(name);
    assert_ir_matches_native(name, &module, use_temp_cwd, compare_files, setup_fs, expected_exit);
}

#[test]
fn diff_corpus_arithmetic() {
    run_corpus("arithmetic.whit", false, false, None, Some(7));
}

#[test]
fn diff_corpus_control_flow() {
    run_corpus("control_flow.whit", false, false, None, Some(0));
}

#[test]
fn diff_corpus_structs_mut_move() {
    run_corpus("structs_mut_move.whit", false, false, None, Some(0));
}

#[test]
fn diff_corpus_recursion() {
    run_corpus("recursion.whit", false, false, None, Some(0));
}

#[test]
fn diff_corpus_utf8_turkish() {
    run_corpus("utf8_turkish.whit", false, false, None, Some(0));
}

#[test]
fn diff_corpus_fs_caps() {
    run_corpus(
        "fs_caps.whit",
        true,
        true,
        Some(&|dir| {
            fs::create_dir_all(dir.join("sandbox")).expect("create sandbox dir");
        }),
        Some(0),
    );
}

#[test]
fn diff_corpus_trap_div_zero() {
    run_corpus("trap_div_zero.whit", false, false, None, Some(trap::DIV_ERROR));
}

#[test]
fn diff_corpus_trap_min_div_neg1() {
    run_corpus("trap_min_div_neg1.whit", false, false, None, Some(trap::DIV_ERROR));
}

#[test]
fn diff_corpus_trap_assert() {
    run_corpus("trap_assert.whit", false, false, None, Some(trap::ASSERT_FAILED));
}

#[test]
fn diff_corpus_trap_cap_escape() {
    run_corpus(
        "trap_cap_escape.whit",
        true,
        false,
        Some(&|dir| {
            fs::create_dir_all(dir.join("sandbox")).expect("create sandbox dir");
        }),
        Some(trap::CAP_SCOPE_VIOLATION),
    );
}

#[test]
fn diff_corpus_tests_block() {
    let module = compile_corpus("tests_block.whit");
    assert_ir_matches_native("tests_block.whit::main", &module, false, false, None, Some(0));

    let test_ids: Vec<(FuncId, String)> = module
        .funcs
        .iter()
        .filter(|f| f.is_test)
        .map(|f| (f.id, f.name.clone()))
        .collect();
    assert!(!test_ids.is_empty(), "expected at least one test block in tests_block.whit");

    for (tid, tname) in test_ids {
        let mut tm = module.clone();
        tm.entry = Some(tid);
        assert_ir_matches_native(
            &format!("tests_block.whit::test({tname})"),
            &tm,
            false,
            false,
            None,
            Some(0),
        );
    }
}

// ============================================================================
// Audit Regression Tests (H1, H2, L1)
// ============================================================================

#[test]
fn diff_audit_h1_deep_5000_term_binary_chain() {
    let mut expr = String::from("1");
    for _ in 1..5000 {
        expr.push_str(" + 1");
    }
    let src = format!(
        "fn main() -> i64 needs {{ Stdio }} {{\n    let s = {expr}\n    println_i64(s)\n    s\n}}\n"
    );
    let module = whit::compile_to_ir(&src).expect("5000-term sum should compile without overflow");
    assert_ir_matches_native("audit_h1_5000_terms", &module, false, false, None, Some(5000));
}

#[test]
fn diff_audit_h2_16500_local_slots() {
    let mut src = String::from("fn main() -> i64 {\n");
    for _ in 0..16_500 {
        src.push_str("    let x = 1\n");
    }
    src.push_str("    42\n}\n");
    let module = whit::compile_to_ir(&src).expect("16500 locals should compile");
    assert_ir_matches_native("audit_h2_16500_slots", &module, false, false, None, Some(42));
}

#[test]
fn diff_audit_l1_invalid_utf8_ir_slice_raw_bytes() {
    let mut m = IrModule::new();
    let sid = m.intern_str("ğ"); // UTF-8 bytes: [0xC4, 0x9F]
    m.funcs.push(IrFunc {
        id: FuncId(0),
        name: "main".to_string(),
        params: vec![],
        ret_ty: ScalarTy::Unit,
        slots: vec![],
        num_regs: 3,
        blocks: vec![IrBlock {
            id: BlockId(0),
            insts: vec![
                IrInst::StrAddr {
                    dst: Reg(0),
                    str_id: sid,
                },
                IrInst::PtrOffset {
                    dst: Reg(1),
                    base: Reg(0),
                    offset_bytes: 1,
                },
                IrInst::ConstInt {
                    dst: Reg(2),
                    ty: ScalarTy::U64,
                    value: 1,
                },
                IrInst::Effect(EffectOp::PrintStr {
                    ptr: Reg(1),
                    len: Reg(2),
                    stderr: false,
                    newline: false,
                }),
            ],
            term: IrTerm::Return(None),
        }],
        is_test: false,
    });
    m.entry = Some(FuncId(0));
    whit::verify::verify(&m).expect("IR should verify");
    let interp_out = whit::interp::run_entry(&m);
    assert_eq!(interp_out.stdout_bytes, vec![0x9F]);
    assert_ir_matches_native("audit_l1_raw_utf8_slice", &m, false, false, None, Some(0));
}

#[test]
fn diff_audit_m4_handle_table_reclaimed_across_many_calls() {
    let src = r#"
fn bump(x: i64) -> i64 {
    let mut y = x
    y += 1
    y
}

fn main() -> i64 {
    let mut acc = 0
    for i in 0..200000 {
        acc = bump(i)
    }
    acc & 255
}
"#;
    let module = whit::compile_to_ir(src).expect("loop program should compile");
    let out = whit::interp::run_entry(&module);
    assert_eq!(out.internal_error, None);
    assert_eq!(out.exit_code, 200000 & 255);
}
