//! Semantic analysis and lowering tests for Whit M1 (v0.1).
//!
//! Lowered IR is checked twice without depending on `verify` or `interp`: `well_formed` tests the
//! structural rules of `ir`, and `Machine` runs the module, failing on any uninitialized read.

use whit::ir::*;
use whit::span::Diagnostic;
use whit::{lexer, lower, parser, sema};

// ---- Helpers ----

fn check(src: &str) -> Result<IrModule, Vec<Diagnostic>> {
    let tokens = lexer::lex(src).unwrap_or_else(|e| panic!("lex failed: {e:?}\n{src}"));
    let program = parser::parse(&tokens).unwrap_or_else(|e| panic!("parse failed: {e:?}\n{src}"));
    let checked = sema::check(&program)?;
    let module = lower::lower(&program, &checked);
    if let Err(msg) = well_formed(&module) {
        panic!("malformed IR: {msg}\n{src}\n{module}");
    }
    Ok(module)
}

fn compile(src: &str) -> IrModule {
    check(src).unwrap_or_else(|e| panic!("unexpected errors: {e:#?}\n{src}"))
}

/// The program is rejected with exactly these codes, in source order.
#[track_caller]
fn fails(src: &str, codes: &[&str]) {
    match check(src) {
        Ok(_) => panic!("expected {codes:?}, but the program was accepted:\n{src}"),
        Err(diags) => {
            let got: Vec<&str> = diags.iter().map(|d| d.code).collect();
            assert_eq!(got, codes, "{diags:#?}\n{src}");
        }
    }
}

/// Outcome of running a module's entry: return value or trap code, and everything it did.
#[derive(Debug, PartialEq)]
struct Run {
    result: Result<u64, u32>,
    out: String,
}

fn run(src: &str) -> Run {
    let module = compile(src);
    let entry = module.entry.expect("module has an entry");
    run_func(&module, entry)
}

fn run_func(module: &IrModule, func: FuncId) -> Run {
    let mut m = Machine {
        module,
        mem: Vec::new(),
        out: String::new(),
        steps: 0,
    };
    let result = m.call(func, &[]);
    Run { result, out: m.out }
}

#[track_caller]
fn returns(src: &str, want: i64) {
    assert_eq!(run(src).result, Ok(want as u64), "{src}");
}

#[track_caller]
fn prints(src: &str, want: &str) {
    let r = run(src);
    assert!(r.result.is_ok(), "trapped: {r:?}\n{src}");
    assert_eq!(r.out, want, "{src}");
}

fn block_targets(b: &IrBlock) -> Vec<BlockId> {
    match &b.term {
        IrTerm::Jump(t) => vec![*t],
        IrTerm::Branch {
            then_bb, else_bb, ..
        } => vec![*then_bb, *else_bb],
        IrTerm::Return(_) | IrTerm::Trap { .. } => vec![],
    }
}

/// Registers written and read by an instruction, with the types the contract requires
/// (`None` where several types are allowed).
type Uses = Vec<(Reg, Option<ScalarTy>)>;

fn def_use(module: &IrModule, f: &IrFunc, i: &IrInst) -> (Option<(Reg, Option<ScalarTy>)>, Uses) {
    use ScalarTy::*;
    let p = Some(Ptr);
    match i {
        IrInst::ConstInt { dst, ty, .. } => (Some((*dst, Some(*ty))), vec![]),
        IrInst::StrAddr { dst, str_id } => {
            assert!((str_id.0 as usize) < module.strings.len());
            (Some((*dst, p)), vec![])
        }
        IrInst::SlotAddr { dst, slot } => {
            assert!((slot.0 as usize) < f.slots.len());
            (Some((*dst, p)), vec![])
        }
        IrInst::PtrOffset { dst, base, .. } => (Some((*dst, p)), vec![(*base, p)]),
        IrInst::Load64 { dst, ty, addr } => (Some((*dst, Some(*ty))), vec![(*addr, p)]),
        IrInst::Store64 { addr, val } => (None, vec![(*addr, p), (*val, None)]),
        IrInst::MemCopy {
            dst_addr, src_addr, ..
        } => (None, vec![(*dst_addr, p), (*src_addr, p)]),
        IrInst::Unary { dst, op, val } => {
            let ty = match op {
                IrUnaryOp::Neg => Some(I64),
                IrUnaryOp::BoolNot => Some(Bool),
                IrUnaryOp::BitNot => None,
            };
            (Some((*dst, ty)), vec![(*val, ty)])
        }
        IrInst::Binary { dst, op, lhs, rhs } => {
            use IrBinOp::*;
            let operand = match op {
                SDiv | SRem | AShr | SLt | SLe | SGt | SGe => Some(I64),
                UDiv | URem | LShr | ULt | ULe | UGt | UGe => Some(U64),
                _ => None,
            };
            let result = match op {
                Eq | Ne | SLt | SLe | SGt | SGe | ULt | ULe | UGt | UGe => Some(Bool),
                _ => operand,
            };
            let count = if matches!(op, Shl | AShr | LShr) { None } else { operand };
            (Some((*dst, result)), vec![(*lhs, operand), (*rhs, count)])
        }
        IrInst::Call { dst, callee, args } => {
            let callee = &module.funcs[callee.0 as usize];
            assert_eq!(dst.is_none(), callee.ret_ty == Unit, "call result");
            assert_eq!(args.len(), callee.params.len(), "call argument count");
            let args = args.iter().zip(&callee.params).map(|(r, t)| (*r, Some(*t)));
            (dst.map(|d| (d, Some(callee.ret_ty))), args.collect())
        }
        IrInst::Effect(e) => match e {
            EffectOp::PrintStr { ptr, len, .. } => (None, vec![(*ptr, p), (*len, Some(U64))]),
            EffectOp::PrintI64 { val, .. } => (None, vec![(*val, Some(I64))]),
            EffectOp::PrintU64 { val, .. } => (None, vec![(*val, Some(U64))]),
            EffectOp::PrintBool { val, .. } => (None, vec![(*val, Some(Bool))]),
            EffectOp::FsExists {
                prefix_ptr,
                prefix_len,
                path_ptr,
                path_len,
                dst,
            } => (
                Some((*dst, Some(Bool))),
                vec![
                    (*prefix_ptr, p),
                    (*prefix_len, Some(U64)),
                    (*path_ptr, p),
                    (*path_len, Some(U64)),
                ],
            ),
            EffectOp::FsWriteStr {
                prefix_ptr,
                prefix_len,
                path_ptr,
                path_len,
                data_ptr,
                data_len,
                dst,
            } => (
                Some((*dst, Some(Bool))),
                vec![
                    (*prefix_ptr, p),
                    (*prefix_len, Some(U64)),
                    (*path_ptr, p),
                    (*path_len, Some(U64)),
                    (*data_ptr, p),
                    (*data_len, Some(U64)),
                ],
            ),
        },
    }
}

fn well_formed(module: &IrModule) -> Result<(), String> {
    macro_rules! ensure {
        ($cond:expr, $($msg:tt)*) => { if !$cond { return Err(format!($($msg)*)); } };
    }
    for (fi, f) in module.funcs.iter().enumerate() {
        let name = &f.name;
        ensure!(f.id.0 as usize == fi, "{name}: function id");
        ensure!(!f.blocks.is_empty(), "{name}: no blocks");
        ensure!(!f.params.contains(&ScalarTy::Unit), "{name}: unit parameter");
        if f.is_test {
            ensure!(f.params.is_empty() && f.ret_ty == ScalarTy::Unit, "{name}: test signature");
        }
        for (i, s) in f.slots.iter().enumerate() {
            ensure!(s.id.0 as usize == i, "{name}: slot id");
            ensure!(s.size_bytes > 0 && s.size_bytes % 8 == 0, "{name}: slot size");
        }
        let regs = f.num_regs as usize;
        let mut types: Vec<Option<ScalarTy>> = vec![None; regs];
        let mut defined = vec![false; regs];
        for (i, p) in f.params.iter().enumerate() {
            types[i] = Some(*p);
            defined[i] = true;
        }
        for (bi, b) in f.blocks.iter().enumerate() {
            ensure!(b.id.0 as usize == bi, "{name}: block id");
            for t in block_targets(b) {
                ensure!((t.0 as usize) < f.blocks.len(), "{name}: jump target");
            }
            for inst in &b.insts {
                match inst {
                    IrInst::ConstInt { ty, value, .. } => match ty {
                        ScalarTy::Bool => ensure!(*value <= 1, "{name}: bool constant"),
                        ScalarTy::Ptr => ensure!(*value == 0, "{name}: pointer constant"),
                        ScalarTy::Unit => return Err(format!("{name}: unit constant")),
                        _ => {}
                    },
                    IrInst::MemCopy { size_bytes, .. } => {
                        ensure!(*size_bytes > 0 && size_bytes % 8 == 0, "{name}: copy size")
                    }
                    _ => {}
                }
                if let (Some((r, ty)), _) = def_use(module, f, inst) {
                    let r = r.0 as usize;
                    ensure!(r < regs, "{name}: r{r} out of range");
                    ensure!(!defined[r], "{name}: r{r} defined twice");
                    defined[r] = true;
                    types[r] = ty;
                }
            }
        }
        // Results whose type follows the operands (`Add`, `BitNot`, ...).
        let mut changed = true;
        while changed {
            changed = false;
            for inst in f.blocks.iter().flat_map(|b| &b.insts) {
                let (IrInst::Binary { dst, lhs: from, .. } | IrInst::Unary { dst, val: from, .. }) =
                    inst
                else {
                    continue;
                };
                if types[dst.0 as usize].is_none() && types[from.0 as usize].is_some() {
                    types[dst.0 as usize] = types[from.0 as usize];
                    changed = true;
                }
            }
        }
        // `avail[b]`: registers defined on every path from the entry to the start of `b`. With a
        // single definition per register this is the same as dominance.
        let mut start = vec![false; regs];
        start[..f.params.len()].fill(true);
        let mut avail: Vec<Option<Vec<bool>>> = vec![None; f.blocks.len()];
        avail[0] = Some(start);
        let mut work = vec![0];
        while let Some(bi) = work.pop() {
            let mut now = avail[bi].clone().unwrap();
            let b = &f.blocks[bi];
            for inst in &b.insts {
                if let (Some((r, _)), _) = def_use(module, f, inst) {
                    now[r.0 as usize] = true;
                }
            }
            for t in block_targets(b) {
                let t = t.0 as usize;
                let next = match &avail[t] {
                    None => now.clone(),
                    Some(old) => old.iter().zip(&now).map(|(a, b)| *a && *b).collect(),
                };
                if avail[t].as_ref() != Some(&next) {
                    avail[t] = Some(next);
                    work.push(t);
                }
            }
        }
        for (bi, b) in f.blocks.iter().enumerate() {
            let mut now = avail[bi].clone().unwrap_or(vec![true; regs]);
            let need = |r: Reg, ty: Option<ScalarTy>, now: &[bool]| {
                let i = r.0 as usize;
                ensure!(i < regs && defined[i], "{name}: r{i} has no definition");
                ensure!(now[i], "{name}: use of r{i} in bb{bi} is not dominated");
                let bad = ty.is_some() && types[i] != ty;
                ensure!(!bad, "{name}: r{i} is {:?}, expected {ty:?}", types[i]);
                Ok(())
            };
            for inst in &b.insts {
                let (def, uses) = def_use(module, f, inst);
                for (r, ty) in uses {
                    need(r, ty, &now)?;
                }
                if let IrInst::Binary { op, lhs, rhs, .. } = inst {
                    let (l, r) = (types[lhs.0 as usize], types[rhs.0 as usize]);
                    let shift = matches!(op, IrBinOp::Shl | IrBinOp::AShr | IrBinOp::LShr);
                    ensure!(shift || l == r, "{name}: {op:?} on {l:?} and {r:?}");
                    ensure!(l != Some(ScalarTy::Ptr), "{name}: {op:?} on a pointer");
                }
                if let Some((r, _)) = def {
                    now[r.0 as usize] = true;
                }
            }
            match &b.term {
                IrTerm::Branch { cond, .. } => need(*cond, Some(ScalarTy::Bool), &now)?,
                IrTerm::Return(Some(r)) => need(*r, Some(f.ret_ty), &now)?,
                IrTerm::Return(None) => {
                    ensure!(f.ret_ty == ScalarTy::Unit, "{name}: missing return value")
                }
                _ => {}
            }
        }
    }
    if let Some(e) = module.entry {
        let f = &module.funcs[e.0 as usize];
        let ok = f.params.is_empty() && matches!(f.ret_ty, ScalarTy::I64 | ScalarTy::Unit);
        ensure!(ok && !f.is_test, "entry signature");
    }
    Ok(())
}

const STACK_BASE: u64 = 0x1_0000;
const STR_BASE: u64 = 1 << 40;

/// Minimal IR evaluator. File effects are only logged and report success.
struct Machine<'a> {
    module: &'a IrModule,
    mem: Vec<Option<u64>>,
    out: String,
    steps: u32,
}

impl Machine<'_> {
    fn index(&self, addr: u64) -> usize {
        assert!(addr >= STACK_BASE && addr.is_multiple_of(8), "bad address {addr:#x}");
        ((addr - STACK_BASE) / 8) as usize
    }

    fn text(&self, ptr: u64, len: u64) -> String {
        if len == 0 {
            return String::new();
        }
        let s = &self.module.strings[((ptr - STR_BASE) >> 20) as usize];
        assert_eq!(s.len() as u64, len, "string length");
        s.clone()
    }

    fn line(&mut self, text: &str, newline: bool) {
        self.out.push_str(text);
        if newline {
            self.out.push('\n');
        }
    }

    fn call(&mut self, func: FuncId, args: &[u64]) -> Result<u64, u32> {
        let module = self.module;
        let f = &module.funcs[func.0 as usize];
        let frame = self.mem.len();
        let mut slots = Vec::new();
        for s in &f.slots {
            slots.push(STACK_BASE + 8 * self.mem.len() as u64);
            self.mem.resize(self.mem.len() + s.size_bytes as usize / 8, None);
        }
        let mut regs = vec![0u64; f.num_regs as usize];
        regs[..args.len()].copy_from_slice(args);
        let mut bb = 0;
        let result = loop {
            self.steps += 1;
            assert!(self.steps < 100_000, "program does not terminate");
            let block = &f.blocks[bb];
            for inst in &block.insts {
                self.step(inst, &mut regs, &slots)?;
            }
            match &block.term {
                IrTerm::Jump(t) => bb = t.0 as usize,
                IrTerm::Branch {
                    cond,
                    then_bb,
                    else_bb,
                } => {
                    let t = if regs[cond.0 as usize] == 1 { then_bb } else { else_bb };
                    bb = t.0 as usize;
                }
                IrTerm::Return(r) => break r.map_or(0, |r| regs[r.0 as usize]),
                IrTerm::Trap { code } => return Err(*code),
            }
        };
        self.mem.truncate(frame);
        Ok(result)
    }

    fn step(&mut self, inst: &IrInst, regs: &mut [u64], slots: &[u64]) -> Result<(), u32> {
        let get = |r: &Reg| regs[r.0 as usize];
        let (dst, value) = match inst {
            IrInst::ConstInt { dst, value, .. } => (dst, *value),
            IrInst::StrAddr { dst, str_id } => (dst, STR_BASE + (u64::from(str_id.0) << 20)),
            IrInst::SlotAddr { dst, slot } => (dst, slots[slot.0 as usize]),
            IrInst::PtrOffset {
                dst,
                base,
                offset_bytes,
            } => (dst, get(base) + u64::from(*offset_bytes)),
            IrInst::Load64 { dst, addr, .. } => {
                let i = self.index(get(addr));
                (dst, self.mem[i].expect("uninitialized read"))
            }
            IrInst::Store64 { addr, val } => {
                let i = self.index(get(addr));
                self.mem[i] = Some(get(val));
                return Ok(());
            }
            IrInst::MemCopy {
                dst_addr,
                src_addr,
                size_bytes,
            } => {
                let (to, from) = (self.index(get(dst_addr)), self.index(get(src_addr)));
                let n = *size_bytes as usize / 8;
                assert!(to == from || to + n <= from || from + n <= to, "overlapping copy");
                for k in 0..n {
                    self.mem[to + k] = Some(self.mem[from + k].expect("uninitialized copy"));
                }
                return Ok(());
            }
            IrInst::Unary { dst, op, val } => {
                let v = get(val);
                let r = match op {
                    IrUnaryOp::Neg => v.wrapping_neg(),
                    IrUnaryOp::BoolNot => v ^ 1,
                    IrUnaryOp::BitNot => !v,
                };
                (dst, r)
            }
            IrInst::Binary { dst, op, lhs, rhs } => (dst, binary(*op, get(lhs), get(rhs))?),
            IrInst::Call { dst, callee, args } => {
                let args: Vec<u64> = args.iter().map(get).collect();
                let v = self.call(*callee, &args)?;
                match dst {
                    Some(dst) => (dst, v),
                    None => return Ok(()),
                }
            }
            IrInst::Effect(e) => match e {
                EffectOp::PrintStr {
                    ptr,
                    len,
                    stderr,
                    newline,
                } => {
                    let text = self.text(get(ptr), get(len));
                    let text = if *stderr { format!("[err]{text}") } else { text };
                    self.line(&text, *newline);
                    return Ok(());
                }
                EffectOp::PrintI64 { val, newline } => {
                    self.line(&(get(val) as i64).to_string(), *newline);
                    return Ok(());
                }
                EffectOp::PrintU64 { val, newline } => {
                    self.line(&get(val).to_string(), *newline);
                    return Ok(());
                }
                EffectOp::PrintBool { val, newline } => {
                    self.line(&(get(val) == 1).to_string(), *newline);
                    return Ok(());
                }
                EffectOp::FsExists {
                    prefix_ptr,
                    prefix_len,
                    path_ptr,
                    path_len,
                    dst,
                } => {
                    let prefix = self.text(get(prefix_ptr), get(prefix_len));
                    let path = self.text(get(path_ptr), get(path_len));
                    self.line(&format!("exists({prefix}|{path})"), true);
                    (dst, 1)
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
                    let prefix = self.text(get(prefix_ptr), get(prefix_len));
                    let path = self.text(get(path_ptr), get(path_len));
                    let data = self.text(get(data_ptr), get(data_len));
                    self.line(&format!("write({prefix}|{path}|{data})"), true);
                    (dst, 1)
                }
            },
        };
        regs[dst.0 as usize] = value;
        Ok(())
    }
}

fn binary(op: IrBinOp, l: u64, r: u64) -> Result<u64, u32> {
    use IrBinOp::*;
    let (a, b) = (l as i64, r as i64);
    let bad = trap::DIV_ERROR;
    Ok(match op {
        Add => l.wrapping_add(r),
        Sub => l.wrapping_sub(r),
        Mul => l.wrapping_mul(r),
        SDiv => a.checked_div(b).ok_or(bad)? as u64,
        SRem => a.checked_rem(b).ok_or(bad)? as u64,
        UDiv => l.checked_div(r).ok_or(bad)?,
        URem => l.checked_rem(r).ok_or(bad)?,
        BitAnd => l & r,
        BitOr => l | r,
        BitXor => l ^ r,
        Shl => l << (r & 63),
        AShr => (a >> (r & 63)) as u64,
        LShr => l >> (r & 63),
        Eq => u64::from(l == r),
        Ne => u64::from(l != r),
        SLt => u64::from(a < b),
        SLe => u64::from(a <= b),
        SGt => u64::from(a > b),
        SGe => u64::from(a >= b),
        ULt => u64::from(l < r),
        ULe => u64::from(l <= r),
        UGt => u64::from(l > r),
        UGe => u64::from(l >= r),
    })
}

/// Declarations shared by the ownership tests. `Box` is move-only, `Pair` is `@copy`.
fn with_types(body: &str) -> String {
    format!(
        "struct Box {{ v: i64 }}\n\
         struct Outer {{ inner: Box, n: i64 }}\n\
         @copy struct Pair {{ a: i64, b: i64 }}\n\
         fn consume(move b: Box) -> i64 {{ b.v }}\n\
         fn peek(b: Box) -> i64 {{ b.v }}\n\
         fn bump(mut x: i64) -> i64 {{ x += 1\n x }}\n\
         fn bump_box(mut b: Box) -> i64 {{ b.v += 1\n b.v }}\n\
         fn add(a: i64, b: i64) -> i64 {{ a * 100 + b }}\n\
         {body}\n"
    )
}

#[track_caller]
fn owned_ok(body: &str, want: i64) {
    returns(&with_types(body), want);
}

#[track_caller]
fn owned_fails(body: &str, codes: &[&str]) {
    fails(&with_types(body), codes);
}

// ---- Ownership: E0201-E0208 ----

#[test]
fn e0201_mutating_a_read_only_parameter() {
    owned_fails("fn f(x: i64) { x = 1 }", &["E0201"]);
    owned_fails("fn f(b: Box) { b.v = 1 }", &["E0201"]);
    owned_fails("fn f(b: Pair) { b.a += 1 }", &["E0201"]);
    owned_ok(
        "fn f(mut b: Box) { b.v = 7 }\n\
         fn main() -> i64 { let mut b = Box { v: 1 }\n f(mut b)\n b.v }",
        7,
    );
}

#[test]
fn e0202_moving_out_of_a_parameter_that_is_not_owned() {
    owned_fails("fn f(b: Box) -> i64 { consume(move b) }", &["E0202"]);
    owned_fails("fn f(b: Box) { let c = b }", &["E0202"]);
    owned_fails("fn f(b: Box) -> Box { b }", &["E0202"]);
    owned_fails("fn f(b: Box) -> Box { return b }", &["E0202"]);
    owned_fails("fn f(mut b: Box) -> Box { b }", &["E0202"]);
    owned_ok(
        "fn f(move b: Box) -> Box { b }\n\
         fn g(p: Pair) -> Pair { p }\n\
         fn main() -> i64 { f(Box { v: 3 }).v + g(Pair { a: 4, b: 5 }).b }",
        8,
    );
}

#[test]
fn e0203_missing_mut_at_the_call() {
    owned_fails("fn f() { let mut x = 1\n bump(x); }", &["E0203"]);
    owned_fails("fn f() { let mut x = 1\n bump(move x); }", &["E0203"]);
    owned_ok("fn main() -> i64 { let mut x = 1\n bump(mut x);\n x }", 2);
}

#[test]
fn e0204_mut_argument_needs_a_mutable_place() {
    owned_fails("fn f() { let x = 1\n bump(mut x); }", &["E0204"]);
    owned_fails("fn f(x: i64) { bump(mut x); }", &["E0204"]);
    owned_fails("fn f(move x: i64) { bump(mut x); }", &["E0204"]);
    owned_fails("fn f() { bump(mut 1); }", &["E0204"]);
    owned_fails("fn f() { for i in 0..3 { bump(mut i); } }", &["E0204"]);
    owned_ok(
        "fn twice(mut x: i64) { bump(mut x);\n bump(mut x); }\n\
         fn main() -> i64 { let mut o = Outer { inner: Box { v: 5 }, n: 1 }\n\
         twice(mut o.inner.v)\n bump(mut o.n);\n add(o.inner.v, o.n) }",
        702,
    );
}

#[test]
fn e0205_aliased_call_arguments() {
    owned_fails(
        "fn two(mut a: i64, mut b: i64) { }\n\
         fn f() { let mut x = 1\n two(mut x, mut x) }",
        &["E0205"],
    );
    // Nested arguments count, in both directions and for every type.
    owned_fails("fn f() { let mut x = 1\n add(x, bump(mut x)); }", &["E0205"]);
    owned_fails("fn f() { let mut x = 1\n add(bump(mut x), x); }", &["E0205"]);
    owned_fails("fn f() { let mut x = 1\n add(1 + x, 2 * (3 + bump(mut x))); }", &["E0205"]);
    owned_fails("fn f() { let mut b = Box { v: 1 }\n add(b.v, bump_box(mut b)); }", &["E0205"]);
    owned_fails(
        "fn s(mut a: str) -> i64 { 1 }\n\
         fn g(a: str, n: i64) { }\n\
         fn f() { let mut a = \"x\"\n g(a, s(mut a)) }",
        &["E0205"],
    );
    // Different fields of one root are still the same root.
    owned_fails(
        "fn two(mut a: i64, mut b: i64) { }\n\
         fn f() { let mut p = Pair { a: 1, b: 2 }\n two(mut p.a, mut p.b) }",
        &["E0205"],
    );
    // An assignment is also an appearance; the inner call reports a problem only once.
    owned_fails("fn f() { let mut x = 1\n add(bump(mut x), { x = 5; 1 }); }", &["E0205"]);
    owned_fails("fn f() { let mut x = 1\n add(add(x, bump(mut x)), x); }", &["E0205"]);
    owned_ok(
        "fn main() -> i64 { let mut x = 1\n let mut y = 10\n\
         let r = add(bump(mut x), bump(mut y))\n r * 100 + x + bump(mut x) }",
        21105,
    );
    // A variable that only exists inside one argument cannot alias another one.
    owned_ok("fn main() -> i64 { add({ let mut t = 1; bump(mut t); t }, 3) }", 203);
}

#[test]
fn e0206_use_after_move() {
    owned_fails(
        "fn f() -> i64 { let b = Box { v: 1 }\n consume(move b);\n b.v }",
        &["E0206"],
    );
    owned_fails("fn f() { let b = Box { v: 1 }\n let c = b\n let d = b }", &["E0206"]);
    owned_fails("fn f() { let b = Box { v: 1 }\n let c = Outer { inner: b, n: b.v } }", &["E0206"]);
    owned_fails(
        "fn g(move a: Box, move b: Box) { }\n\
         fn f() { let b = Box { v: 1 }\n g(move b, move b) }",
        &["E0206"],
    );
    // Assigning one field does not bring the whole struct back.
    owned_fails("fn f() { let mut b = Box { v: 1 }\n consume(b);\n b.v = 2 }", &["E0206"]);
    owned_ok(
        "fn main() -> i64 { let mut b = Box { v: 1 }\n let r = consume(move b)\n\
         b = Box { v: 5 }\n r * 10 + peek(b) + consume(b) }",
        20,
    );
    // Copyable values are never moved.
    owned_ok("fn main() -> i64 { let p = Pair { a: 1, b: 2 }\n let q = p\n p.a + q.b }", 3);
}

#[test]
fn e0206_move_in_one_branch() {
    owned_fails(
        "fn f(c: bool) -> i64 { let b = Box { v: 1 }\n if c { consume(b); }\n b.v }",
        &["E0206"],
    );
    owned_fails(
        "fn f(c: bool) -> i64 { let b = Box { v: 1 }\n if c { 1 } else { consume(b) } + b.v }",
        &["E0206"],
    );
    // The right side of `&&` may or may not run.
    owned_fails(
        "fn f(c: bool) -> i64 { let b = Box { v: 1 }\n\
         let d = c && consume(b) == 1\n b.v }",
        &["E0206"],
    );
    owned_fails(
        "fn f(c: bool) -> i64 { let mut b = Box { v: 1 }\n consume(b);\n\
         c && { b = Box { v: 2 }; true };\n b.v }",
        &["E0206"],
    );
    // The branch that moves does not continue, or both branches move and nothing uses it after.
    owned_ok(
        "fn f(c: bool) -> i64 { let b = Box { v: 1 }\n if c { return consume(b) }\n b.v + 1 }\n\
         fn g(c: bool) -> i64 { let b = Box { v: 7 }\n if c { consume(b) } else { consume(b) } }\n\
         fn main() -> i64 { f(true) * 100 + f(false) * 10 + g(true) }",
        127,
    );
    // Reassigned in the same branch.
    owned_ok(
        "fn main() -> i64 { let mut b = Box { v: 1 }\n\
         if b.v == 1 { consume(b);\n b = Box { v: 4 } }\n b.v }",
        4,
    );
}

#[test]
fn e0206_move_in_a_loop() {
    owned_fails(
        "fn f(c: bool) { let b = Box { v: 1 }\n while c { consume(b); } }",
        &["E0206"],
    );
    owned_fails("fn f() { let b = Box { v: 1 }\n for i in 0..2 { consume(b); } }", &["E0206"]);
    owned_fails("fn f() { let b = Box { v: 1 }\n loop { let c = b } }", &["E0206"]);
    // Read before the move: only the second iteration is wrong.
    owned_fails(
        "fn f() { let b = Box { v: 1 }\n for i in 0..2 { peek(b);\n consume(b); } }",
        &["E0206"],
    );
    // Through `continue`, and in a nested loop.
    owned_fails(
        "fn f(c: bool) { let mut b = Box { v: 1 }\n\
         while c { consume(b);\n if c { continue }\n b = Box { v: 2 } } }",
        &["E0206"],
    );
    owned_fails(
        "fn f(c: bool) { let b = Box { v: 1 }\n while c { while c { consume(b); } } }",
        &["E0206"],
    );
    // The condition runs again after the body.
    owned_fails(
        "fn f() { let b = Box { v: 1 }\n while b.v == 1 { consume(b); } }",
        &["E0206"],
    );
    // Reassigned on only one path of the iteration, or in an earlier loop.
    owned_fails(
        "fn f(c: bool) { let mut b = Box { v: 1 }\n\
         while c { if c { b = Box { v: 2 } }\n consume(b); } }",
        &["E0206"],
    );
    owned_fails(
        "fn f(c: bool) { let mut b = Box { v: 1 }\n loop { b = Box { v: 2 }\n break }\n\
         while c { consume(b); } }",
        &["E0206"],
    );
    // Moved in the first iteration, seen by a `break` in the second.
    owned_fails(
        "fn f(c: bool) -> i64 { let mut b = Box { v: 1 }\n\
         loop { if c { break }\n b = Box { v: 2 }\n consume(b); }\n b.v }",
        &["E0206"],
    );
    owned_fails(
        "fn f(c: bool) -> i64 { let mut b = Box { v: 1 }\n\
         while c { b = Box { v: 2 }\n consume(b); }\n b.v }",
        &["E0206"],
    );
}

#[test]
fn moves_in_a_loop_that_are_fine() {
    // The loop ends after the move.
    owned_ok(
        "fn main() -> i64 { let b = Box { v: 9 }\n let mut r = 0\n\
         loop { r = consume(b)\n break }\n r }",
        9,
    );
    // A new value is assigned before the next iteration, or at its start.
    owned_ok(
        "fn main() -> i64 { let mut b = Box { v: 1 }\n let mut r = 0\n\
         for i in 0..3 { r = r * 10 + consume(b)\n b = Box { v: i + 2 } }\n r * 10 + b.v }",
        1234,
    );
    owned_ok(
        "fn main() -> i64 { let mut b = Box { v: 0 }\n let mut r = 0\n\
         for i in 1..4 { b = Box { v: i }\n for j in 0..2 { b = Box { v: i + j }\n\
         r += consume(b) } }\n r }",
        15,
    );
    // Declared inside the loop.
    owned_ok(
        "fn main() -> i64 { let mut r = 0\n\
         for i in 0..4 { let b = Box { v: i }\n r += consume(b) }\n r }",
        6,
    );
}

#[test]
fn e0207_assigning_to_an_immutable_variable() {
    owned_fails("fn f() { let x = 1\n x = 2 }", &["E0207"]);
    owned_fails("fn f() { let b = Box { v: 1 }\n b.v += 2 }", &["E0207"]);
    owned_fails("fn f() { for i in 0..3 { i = 2 } }", &["E0207"]);
    owned_fails("fn f(move b: Box) { b.v = 2 }", &["E0207"]);
    owned_ok("fn main() -> i64 { let mut x = 1\n x = 2\n x *= 21\n x }", 42);
}

#[test]
fn e0208_moving_a_field_out() {
    owned_fails(
        "fn f() { let o = Outer { inner: Box { v: 1 }, n: 2 }\n let b = o.inner }",
        &["E0208"],
    );
    owned_fails("fn f(o: Outer) -> i64 { consume(move o.inner) }", &["E0208"]);
    owned_fails(
        "fn make() -> Outer { Outer { inner: Box { v: 1 }, n: 2 } }\n\
         fn f() { let b = make().inner }",
        &["E0208"],
    );
    // Reading through the field, borrowing it and replacing it are all fine.
    owned_ok(
        "fn main() -> i64 { let mut o = Outer { inner: Box { v: 1 }, n: 2 }\n\
         let a = peek(o.inner) + o.inner.v\n o.inner = Box { v: 30 }\n a + o.inner.v }",
        32,
    );
}

// ---- Capabilities: E0301-E0304 ----

#[test]
fn e0301_fs_read_cannot_write() {
    fails(
        "fn main(fs: Fs) { let r = fs.read_only(\"d\")\n r.write_text(\"a\", \"b\"); }",
        &["E0301"],
    );
    prints(
        "fn show(r: FsRead) -> bool { r.exists(\"a\") }\n\
         fn main(fs: Fs) { fs.exists(\"x\");\n show(fs.read_only(\"d\"));\n\
         fs.write_text(\"f\", \"data\"); }",
        "exists(|x)\nexists(d|a)\nwrite(|f|data)\n",
    );
}

#[test]
fn e0302_missing_stdio() {
    fails("fn main() { println(\"x\") }", &["E0302"]);
    fails("fn f() needs { Stdio } { }\nfn main() { f() }", &["E0302"]);
    fails("test \"t\" { println(\"x\") }", &["E0302"]);
    fails("fn f() needs { Stdio } { }\ntest \"t\" { f() }", &["E0302"]);
    // A `Stdio` value does not enable the bare functions.
    fails("fn main(io: Stdio) { println(\"x\") }", &["E0302"]);
    prints(
        "fn f() needs { Stdio } { print(\"a\")\n eprintln(\"b\") }\n\
         fn g(io: Stdio) { io.println(\"c\")\n io.print_bool(true) }\n\
         fn main(io: Stdio) needs { Stdio } { f()\n g(io)\n print_i64(-5)\n\
         println_u64(18446744073709551615)\n io.println_i64(7) }",
        "a[err]b\nc\ntrue-518446744073709551615\n7\n",
    );
}

#[test]
fn e0303_reserved_type_names() {
    for name in ["Fs", "FsRead", "Stdio", "str", "i64", "u64", "bool", "unit"] {
        fails(&format!("struct {name} {{ x: i64 }}"), &["E0303"]);
        fails(&format!("fn f() {{ let x = {name} {{ }} }}"), &["E0303"]);
    }
    fails("fn f() { let x = Fs { prefix: \"\" } }", &["E0303"]);
    compile("struct Files { x: i64 }\nfn f() -> Files { Files { x: 1 } }");
}

#[test]
fn e0304_needs_accepts_only_stdio() {
    fails("fn f() needs { Fs } { }", &["E0304"]);
    fails("fn main() needs { Stdio, FsRead } { }", &["E0304"]);
    fails("fn f() needs { Net, Fs } { }", &["E0304", "E0304"]);
    compile("fn f() needs { Stdio, } { }");
}

// ---- Names and types: E01xx ----

#[test]
fn unknown_and_duplicate_names() {
    fails("fn f() { x }", &["E0101"]);
    fails("fn f() { { let x = 1 }\n x = 2 }", &["E0101"]);
    fails("fn f() { g() }", &["E0102"]);
    fails("fn f(x: Foo) { }", &["E0103"]);
    fails("fn f() { let x = Foo { } }", &["E0103"]);
    fails("struct A { }\nstruct A { }", &["E0104"]);
    fails("struct A { x: i64, x: i64 }", &["E0104"]);
    fails("fn f() { }\nfn f() { }", &["E0104"]);
    fails("fn f(a: i64, a: i64) { }", &["E0104"]);
    fails("fn println(s: str) { }", &["E0119"]);
    returns("fn main() -> i64 { let x = 1\n let x = x + 1\n { let x = 10 }\n x }", 2);
}

#[test]
fn type_mismatches() {
    fails("fn f() { let x: bool = 1 }", &["E0105"]);
    fails("fn f() { if 1 { } }", &["E0105"]);
    fails("fn f() { while 1 { } }", &["E0105"]);
    fails("fn f() { assert 1 }", &["E0105"]);
    fails("fn f() -> i64 { return }", &["E0105"]);
    fails("fn f() { return 1 }", &["E0105"]);
    fails("fn f() { 1 }", &["E0105"]);
    fails("test \"t\" { 1 }", &["E0105"]);
    fails("fn f() -> i64 { if true { 1 } else { false } }", &["E0105"]);
    fails("fn f() { if true { 1 } }", &["E0105"]);
    fails("fn f(a: i64, b: u64) -> bool { a == b }", &["E0105"]);
    fails("fn f(a: u64) -> i64 { a + 1 }", &["E0105"]);
    fails("fn f(a: i64, b: u64) { for i in a..b { } }", &["E0105"]);
    fails("fn g(a: i64) { }\nfn f() { g(\"x\") }", &["E0105"]);
    fails("fn g(a: i64) { }\nfn f() { g() }", &["E0106"]);
    fails("fn g(a: i64) { }\nfn f() { let mut x = 1\n g(mut x) }", &["E0116"]);
    fails("fn g(a: i64) { }\nfn f() { g(move 1) }", &["E0116"]);
}

#[test]
fn struct_errors() {
    fails("struct P { a: i64 }\nfn f(p: P) -> i64 { p.b }", &["E0107"]);
    fails("struct P { a: i64 }\nfn f() { let p = P { a: 1, b: 2 } }", &["E0107"]);
    fails("struct P { a: i64 }\nfn f(p: P) { p.run() }", &["E0108"]);
    fails("struct P { a: i64, b: i64 }\nfn f() { let p = P { a: 1 } }", &["E0109"]);
    fails("struct P { a: i64 }\nfn f() { let p = P { a: 1, a: 2 } }", &["E0109"]);
    fails("struct A { }\n@copy struct B { a: A }", &["E0117"]);
    fails("struct A { a: A }", &["E0118"]);
    fails("struct A { b: B }\nstruct B { a: A }", &["E0118"]);
    let mut big = String::from("struct S0 { a: i64 }\n");
    for i in 1..70 {
        big += &format!("struct S{i} {{ a: S{p}, b: S{p} }}\n", p = i - 1);
    }
    let codes: Vec<&str> = check(&big).unwrap_err().iter().map(|d| d.code).collect();
    assert!(!codes.is_empty() && codes.iter().all(|c| *c == "E0120"), "{codes:?}");
}

#[test]
fn unit_is_not_a_parameter_or_field_type() {
    fails("fn f(x: unit) { }", &["E0114"]);
    fails("fn f(x: ()) { }", &["E0114"]);
    fails("struct S { x: () }", &["E0114"]);
    returns("fn f() -> () { () }\nfn main() -> i64 { let mut x = f()\n x = ()\n x\n 3 }", 3);
}

#[test]
fn integer_literal_ranges() {
    fails("fn f() { let x = 9223372036854775808 }", &["E0110"]);
    fails("fn f() { let x = -9223372036854775809 }", &["E0110"]);
    fails("fn f() -> i64 { 0 - 9223372036854775808 }", &["E0110"]);
    fails("fn f() { let x = -(1 + 9223372036854775808) }", &["E0110"]);
    returns("fn main() -> i64 { -9223372036854775808 }", i64::MIN);
    returns("fn main() -> i64 { - -9223372036854775808 }", i64::MIN);
    prints(
        "fn id(x: u64) -> u64 { x }\n\
         fn main() needs { Stdio } { println_u64(9223372036854775808)\n\
         println_u64(id(1) + 9223372036854775808)\n println_u64(9223372036854775808 + id(2))\n\
         let x: u64 = if true { ~0 } else { 1 }\n println_u64(x)\n\
         println_u64(1 << 63 >> 62) }",
        "9223372036854775808\n9223372036854775809\n9223372036854775810\n\
         18446744073709551615\n2\n",
    );
}

#[test]
fn operand_types() {
    fails("fn f(x: u64) -> u64 { -x }", &["E0111"]);
    fails("fn f() { let x: u64 = -1 }", &["E0105"]);
    fails("fn f() { !1; }", &["E0111"]);
    fails("fn f() { ~true; }", &["E0111"]);
    fails("fn f(a: str, b: str) -> bool { a == b }", &["E0111"]);
    fails("struct P { }\nfn f(a: P, b: P) -> bool { a != b }", &["E0111"]);
    fails("fn f() { true < false; }", &["E0111"]);
    fails("fn f() { true + 1; }", &["E0111"]);
    fails("fn f() { 1 << true; }", &["E0111"]);
    fails("fn f() { 1 && true; }", &["E0105"]);
    fails("fn f() { let mut b = true\n b += 1 }", &["E0111", "E0105"]);
    // The shift count may be either integer type; `>>` follows the left operand.
    returns(
        "fn main() -> i64 { let n: u64 = 1\n let m = 65\n let a = -8 >> n\n\
         let b: u64 = 8\n assert b >> m == 4\n assert true != false\n a << m }",
        -8,
    );
}

#[test]
fn main_signature() {
    fails("fn main(x: i64) { }", &["E0115"]);
    fails("fn main(r: FsRead) { }", &["E0115"]);
    fails("fn main() -> u64 { 1 }", &["E0115"]);
    fails("fn main() -> bool { true }", &["E0115"]);
    returns("fn main() { }", 0);
    returns("fn main(io: Stdio, fs: Fs) -> i64 { 4 }", 4);
}

#[test]
fn control_flow_errors() {
    fails("fn f() { break }", &["E0112"]);
    fails("fn f() { if true { continue } }", &["E0112"]);
    fails("fn f() -> i64 { }", &["E0113"]);
    fails("fn f() -> i64 { while true { return 1 } }", &["E0113"]);
    fails("fn f(c: bool) -> i64 { if c { return 1 } }", &["E0105"]);
    fails("fn f(c: bool) -> i64 { loop { if c { break } } }", &["E0113"]);
    returns("fn main() -> i64 { let mut n = 0\n loop { n += 1\n if n == 5 { return n } } }", 5);
    returns("fn main() -> i64 { if false { return 1 } else { return 2 } }", 2);
}

// ---- Lowering: behavior ----

#[test]
fn assigning_a_call_result_to_its_own_argument() {
    // The callee writes the result before it is done reading `p`.
    owned_ok(
        "fn swap(p: Pair) -> Pair { Pair { a: p.b, b: p.a } }\n\
         fn main() -> i64 { let mut x = Pair { a: 1, b: 2 }\n x = swap(x)\n add(x.a, x.b) }",
        201,
    );
    owned_ok(
        "fn main() -> i64 { let mut x = Pair { a: 1, b: 2 }\n\
         x = Pair { a: x.b, b: x.a }\n add(x.a, x.b) }",
        201,
    );
    owned_ok(
        "fn next(move b: Box) -> Box { Box { v: b.v + 1 } }\n\
         fn main() -> i64 { let mut b = Box { v: 1 }\n b = next(b)\n b = next(next(b))\n b.v }",
        4,
    );
}

#[test]
fn hidden_result_pointer_is_the_first_parameter() {
    let m = compile(
        "@copy struct P { a: i64, b: i64 }\n\
         fn f(n: i64, s: str, mut m: i64, io: Stdio) -> P { P { a: n, b: m } }\n\
         fn main() -> i64 { let mut k = 4\n let mut p = f(1, \"\", mut k, io())\n\
         p = f(2, \"\", mut k, io())\n p.a }\n\
         fn io() -> Stdio { io() }",
    );
    let f = &m.funcs[0];
    use ScalarTy::*;
    assert_eq!(f.params, [Ptr, I64, Ptr, Ptr, U64]);
    assert_eq!(f.ret_ty, Unit);
    // Every call gets its own slot, and the result is then copied to its destination.
    let main = &m.funcs[1];
    let insts: Vec<&IrInst> = main.blocks.iter().flat_map(|b| &b.insts).collect();
    let mut result_slots = Vec::new();
    for (i, inst) in insts.iter().enumerate() {
        let IrInst::Call { callee: FuncId(0), args, .. } = inst else { continue };
        let slot = insts.iter().find_map(|x| match x {
            IrInst::SlotAddr { dst, slot } if *dst == args[0] => Some(*slot),
            _ => None,
        });
        result_slots.push(slot.expect("result goes to a slot"));
        assert!(insts[i + 1..].iter().any(
            |x| matches!(x, IrInst::MemCopy { src_addr, size_bytes: 16, .. } if *src_addr == args[0])
        ));
    }
    assert_eq!(result_slots.len(), 2);
    assert_ne!(result_slots[0], result_slots[1]);
    for s in result_slots {
        assert_eq!(main.slots[s.0 as usize].debug_name, "ret");
    }
}

#[test]
fn an_argument_keeps_the_value_it_was_evaluated_with() {
    owned_ok(
        "fn f(p: Pair, n: i64) -> i64 { p.a * 10 + n }\n\
         fn main() -> i64 { let mut x = Pair { a: 1, b: 2 }\n\
         f(x, { x = Pair { a: 7, b: 7 }; 3 }) }",
        13,
    );
    owned_ok(
        "fn f(move p: Box, n: i64) -> i64 { p.v * 10 + n }\n\
         fn main() -> i64 { let mut x = Box { v: 1 }\n f(move x, { x = Box { v: 7 }; 3 }) }",
        13,
    );
    owned_ok("fn main() -> i64 { let mut x = 1\n add(x, { x = 9; 3 }) }", 103);
}

#[test]
fn short_circuit_evaluation() {
    let src = |e: &str| {
        format!(
            "fn t(n: i64) -> bool needs {{ Stdio }} {{ print_i64(n)\n true }}\n\
             fn f(n: i64) -> bool needs {{ Stdio }} {{ print_i64(n)\n false }}\n\
             fn main() needs {{ Stdio }} {{ print_bool({e}) }}"
        )
    };
    prints(&src("t(1) && t(2)"), "12true");
    prints(&src("t(1) && f(2)"), "12false");
    prints(&src("f(1) && t(2)"), "1false");
    prints(&src("t(1) || t(2)"), "1true");
    prints(&src("f(1) || f(2)"), "12false");
    prints(&src("f(1) && t(2) || t(3)"), "13true");
    prints(&src("t(1) || t(2) && f(3)"), "1true");
}

#[test]
fn loops_with_break_and_continue() {
    returns(
        "fn main() -> i64 { let mut s = 0\n\
         for i in 0..10 { if i % 2 == 0 { continue }\n if i == 9 { break }\n s = s * 10 + i }\n\
         s }",
        1357,
    );
    returns(
        "fn main() -> i64 { let mut s = 0\n\
         for i in 0..3 { for j in i..3 { if j == 1 { continue }\n s = s * 10 + j } }\n s }",
        222,
    );
    returns(
        "fn main() -> i64 { let mut n = 0\n let mut s = 0\n\
         while n < 6 { n += 1\n if n == 3 { continue }\n s = s * 10 + n }\n s }",
        12456,
    );
    // Bounds are evaluated once, `a` before `b`; an empty range runs nothing.
    prints(
        "fn n(x: i64) -> i64 needs { Stdio } { print_i64(x)\n x }\n\
         fn main() needs { Stdio } { for i in n(1)..n(3) { print(\".\") }\n\
         for i in 5..2 { print(\"!\") } }",
        "13..",
    );
    // The last value of the range does not overflow, and `u64` ranges compare unsigned.
    returns(
        "fn main() -> i64 { let mut c = 0\n\
         for i in 9223372036854775805..9223372036854775807 { c += 1 }\n\
         let top: u64 = 9223372036854775809\n for i in 9223372036854775807..top { c += 10 }\n\
         c }",
        22,
    );
}

#[test]
fn evaluation_order() {
    let helpers = "@copy struct P { a: i64, b: i64 }\n\
                   fn n(x: i64) -> i64 needs { Stdio } { print_i64(x)\n x }\n\
                   fn sub(a: i64, b: i64) -> i64 { a - b }\n";
    // Struct literal fields run in source order, not declaration order.
    prints(
        &format!(
            "{helpers}fn main() needs {{ Stdio }} {{ let p = P {{ b: n(1), a: n(2) }}\n\
             print_i64(p.a * 10 + p.b) }}"
        ),
        "1221",
    );
    prints(
        &format!("{helpers}fn main() needs {{ Stdio }} {{ print_i64(sub(n(5), n(3)) - n(1)) }}"),
        "5311",
    );
    // `a op= b` reads `a` before it evaluates `b`.
    returns("fn main() -> i64 { let mut x = 1\n x += { x = 10; 5 }\n x }", 6);
    returns(
        "fn set(mut x: i64) -> i64 { x = 50\n 2 }\n\
         fn main() -> i64 { let mut x = 7\n x -= set(mut x)\n x }",
        5,
    );
}

#[test]
fn if_and_block_values() {
    owned_ok(
        "fn pick(c: i64) -> Pair { if c == 0 { Pair { a: 1, b: 2 } }\n\
         else if c == 1 { let p = Pair { a: 3, b: 4 }\n p } else { return Pair { a: 5, b: 6 } } }\n\
         fn main() -> i64 { pick(0).a * 100 + pick(1).b * 10 + pick(2).b }",
        146,
    );
    returns("fn main() -> i64 { let x = { let a = 2; a * a }\n x + if x == 4 { 1 } else { 0 } }", 5);
    // Diverging operands, in reachable and unreachable code.
    returns("fn main() -> i64 { let x: i64 = { return 3 }\n x + 1 }", 3);
    returns("struct S { f: i64 }\nfn main() -> i64 { 1 + { return 8 }.f }", 8);
    returns("fn main() -> i64 { return 4\n let x = 1\n loop { break }\n x }", 4);
}

#[test]
fn nested_structs_strings_and_empty_structs() {
    prints(
        "struct Empty { }\n\
         struct In { s: str, e: Empty, n: u64 }\n\
         struct Out { a: bool, i: In, z: i64 }\n\
         fn make(s: str) -> Out { Out { z: -1, i: In { n: 3, e: Empty { }, s: s }, a: true } }\n\
         fn main() needs { Stdio } { let mut o = make(\"hey\")\n print(o.i.s)\n\
         o.i.s = \"you\"\n o.i.n *= 2\n o.i.e = Empty { }\n let q = o\n\
         print(q.i.s)\n print_u64(q.i.n)\n print_bool(q.a)\n print_i64(q.z)\n print(\"\") }",
        "heyyou6true-1",
    );
    let m = compile("struct Empty { }\nfn f() { let e = Empty { } }");
    assert_eq!(m.funcs[0].slots[0].size_bytes, 8);
    let insts = &m.funcs[0].blocks[0].insts;
    assert!(insts.iter().any(|i| matches!(i, IrInst::Store64 { .. })));
}

#[test]
fn traps() {
    let trap_of = |src: &str| run(src).result.unwrap_err();
    assert_eq!(trap_of("fn main() { assert 1 == 2 }"), trap::ASSERT_FAILED);
    assert_eq!(trap_of("fn main() { let z = 0\n 1 / z; }"), trap::DIV_ERROR);
    assert_eq!(
        trap_of("fn main() { let m = -9223372036854775808\n m % -1; }"),
        trap::DIV_ERROR
    );
    let empty = "fn main(fs: Fs) needs { Stdio } { print(\"a\")\n let r = fs.read_only(\"\")\n\
                 print(\"b\") }";
    assert_eq!(
        run(empty),
        Run {
            result: Err(trap::CAP_SCOPE_VIOLATION),
            out: "a".into()
        }
    );
    let traps = |m: &IrModule| {
        m.funcs
            .iter()
            .flat_map(|f| &f.blocks)
            .any(|b| b.term == IrTerm::Trap { code: 103 })
    };
    assert!(traps(&compile(empty)));
}

// ---- Lowering: module shape ----

#[test]
fn entry_points() {
    // No `main`.
    let m = compile("fn f() { }\ntest \"t\" { }");
    assert_eq!(m.entry, None);
    assert_eq!(m.funcs.len(), 2);
    // `main` without parameters is the entry itself.
    let m = compile("fn f() { }\nfn main() -> i64 { 1 }");
    assert_eq!(m.entry, Some(FuncId(1)));
    assert_eq!(m.funcs.len(), 2);
    // `main` with parameters gets a wrapper that passes the root capabilities.
    let m = compile("fn main(io: Stdio, fs: Fs) -> i64 { 1 }\ntest \"t\" { }");
    assert_eq!(m.entry, Some(FuncId(2)));
    assert_eq!(m.funcs[0].params, [ScalarTy::U64, ScalarTy::Ptr]);
    let wrapper = &m.funcs[2];
    assert!(wrapper.params.is_empty() && !wrapper.is_test);
    assert_eq!(wrapper.ret_ty, ScalarTy::I64);
    // Parameter modes of `main` follow the normal calling convention.
    prints(
        "fn main(mut io: Stdio, mut fs: Fs, move g: Fs) { io.print(\"a\")\n fs.exists(\"b\");\n\
         g.exists(\"c\"); }",
        "aexists(|b)\nexists(|c)\n",
    );
}

#[test]
fn test_blocks() {
    let m = compile(
        "fn double(x: i64) -> i64 { x * 2 }\n\
         test \"passes\" { assert double(2) == 4 }\n\
         test \"fails\" { assert double(2) == 5 }\n\
         test \"passes\" { return }",
    );
    let tests: Vec<&IrFunc> = m.funcs.iter().filter(|f| f.is_test).collect();
    let names: Vec<&str> = tests.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(names, ["passes", "fails", "passes"]);
    let results: Vec<_> = tests.iter().map(|f| run_func(&m, f.id).result).collect();
    assert_eq!(results, [Ok(0), Err(trap::ASSERT_FAILED), Ok(0)]);
}

#[test]
fn needs_adds_no_parameter() {
    let m = compile(include_str!("../examples/hello.whit"));
    assert!(m.funcs[0].params.is_empty());
    assert_eq!(m.entry, Some(FuncId(0)));
    assert_eq!(run_func(&m, FuncId(0)).out, "Hello, Whit!\n");
}
