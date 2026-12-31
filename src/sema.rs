//! Semantic analysis for Whit M1 (v0.1): names, types (`E01xx`), ownership (`E0201`-`E0208`) and
//! capabilities (`E0301`-`E0304`).
//!
//! The result is a separate, fully typed tree. `lower` never looks at spans or names to recover a
//! type: every node carries its own `Ty`, locals are `LocalId`s and fields are byte offsets.
//!
//! | Code | Meaning |
//! |---|---|
//! | `E0101` | unknown variable |
//! | `E0102` | unknown function |
//! | `E0103` | unknown type |
//! | `E0104` | duplicate definition |
//! | `E0105` | type mismatch |
//! | `E0106` | wrong number of arguments |
//! | `E0107` | unknown field |
//! | `E0108` | unknown method |
//! | `E0109` | missing or repeated field in a struct literal |
//! | `E0110` | integer literal out of range |
//! | `E0111` | operator not defined for the operand type |
//! | `E0112` | `break` / `continue` outside a loop |
//! | `E0113` | function can end without returning a value |
//! | `E0114` | `unit` parameter or field |
//! | `E0115` | invalid `main` signature |
//! | `E0116` | `mut` / `move` on an argument whose parameter is not `mut` / `move` |
//! | `E0117` | `@copy` struct with a move-only field |
//! | `E0118` | struct contains itself |
//! | `E0119` | function named like a built-in function |
//! | `E0120` | struct larger than `MAX_STRUCT_SIZE` |
//! | `E0121` | expression nesting depth limit exceeded |

use crate::ast::*;
use crate::span::{Diagnostic, Span};
use std::collections::HashMap;

/// Largest struct, in bytes. Keeps every size and offset far from `u32` overflow (nested structs
/// can double in size at each level).
pub const MAX_STRUCT_SIZE: u64 = 1 << 20;

/// Index into `CheckedProgram::structs`.
pub type StructId = usize;
/// Index into `CheckedProgram::funcs`.
pub type FnIndex = usize;
/// Index into `CheckedFn::locals`.
pub type LocalId = usize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ty {
    Unit,
    I64,
    U64,
    Bool,
    Str,
    Stdio,
    Fs,
    FsRead,
    Struct(StructId),
    /// Type of a block that never reaches its end. Where a value is expected it is wrapped in
    /// `TExprKind::NeverTo`.
    Never,
    /// Follow-up of a reported error; never present in a successful result.
    Error,
}

impl Ty {
    pub fn is_int(self) -> bool {
        matches!(self, Ty::I64 | Ty::U64)
    }

    fn builtin(name: &str) -> Option<Ty> {
        Some(match name {
            "unit" => Ty::Unit,
            "i64" => Ty::I64,
            "u64" => Ty::U64,
            "bool" => Ty::Bool,
            "str" => Ty::Str,
            "Stdio" => Ty::Stdio,
            "Fs" => Ty::Fs,
            "FsRead" => Ty::FsRead,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone)]
pub struct StructInfo {
    pub name: String,
    pub is_copy: bool,
    /// Declaration order.
    pub fields: Vec<FieldInfo>,
    /// Never 0: an empty struct occupies 8 bytes.
    pub size: u32,
}

#[derive(Debug, Clone)]
pub struct FieldInfo {
    pub name: String,
    pub ty: Ty,
    pub offset: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalKind {
    Let,
    LetMut,
    ForVar,
    Param(ParamMode),
}

#[derive(Debug, Clone)]
pub struct LocalInfo {
    pub name: String,
    pub ty: Ty,
    pub kind: LocalKind,
}

/// A checked function or `test` block.
#[derive(Debug, Clone)]
pub struct CheckedFn {
    pub name: String,
    /// The parameters are `locals[0..num_params]`.
    pub num_params: usize,
    pub locals: Vec<LocalInfo>,
    pub ret: Ty,
    /// Has type `ret`.
    pub body: TExpr,
    pub is_test: bool,
}

/// Output of semantic analysis consumed by `lower::lower`.
#[derive(Debug, Clone, Default)]
pub struct CheckedProgram {
    pub structs: Vec<StructInfo>,
    /// Functions and test blocks in source order.
    pub funcs: Vec<CheckedFn>,
    pub main: Option<FnIndex>,
}

impl CheckedProgram {
    /// Size in memory; 0 only for `Unit` (and the `Never` / `Error` pseudo types).
    pub fn size_of(&self, ty: Ty) -> u32 {
        match ty {
            Ty::Unit | Ty::Never | Ty::Error => 0,
            Ty::I64 | Ty::U64 | Ty::Bool | Ty::Stdio => 8,
            Ty::Str | Ty::Fs | Ty::FsRead => 16,
            Ty::Struct(id) => self.structs[id].size,
        }
    }
}

#[derive(Debug, Clone)]
pub struct TExpr {
    pub ty: Ty,
    pub kind: TExprKind,
}

#[derive(Debug, Clone)]
pub struct TBlock {
    pub stmts: Vec<TStmt>,
    pub tail: Option<Box<TExpr>>,
}

#[derive(Debug, Clone)]
pub struct TArg {
    /// Pass the address of the place `expr`.
    pub by_mut: bool,
    /// A later argument contains an assignment, so an argument passed by address must be copied
    /// when it is evaluated.
    pub snapshot: bool,
    pub expr: TExpr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrintOp {
    Str { stderr: bool, newline: bool },
    I64 { newline: bool },
    U64 { newline: bool },
    Bool { newline: bool },
}

#[derive(Debug, Clone)]
pub enum TExprKind {
    /// Bit pattern of an `I64` or `U64`.
    Int(u64),
    Bool(bool),
    Str(String),
    Unit,
    Local(LocalId),
    Field {
        base: Box<TExpr>,
        offset: u32,
    },
    Unary {
        op: UnaryOp,
        expr: Box<TExpr>,
    },
    /// Includes the short-circuiting `And` / `Or`.
    Binary {
        op: BinOp,
        lhs: Box<TExpr>,
        rhs: Box<TExpr>,
    },
    Call {
        func: FnIndex,
        args: Vec<TArg>,
    },
    Print {
        /// The `Stdio` value; `None` for a bare built-in.
        receiver: Option<Box<TExpr>>,
        op: PrintOp,
        arg: Box<TExpr>,
    },
    FsReadOnly {
        fs: Box<TExpr>,
        prefix: Box<TExpr>,
    },
    /// `fs` is an `Fs` or an `FsRead`.
    FsExists {
        fs: Box<TExpr>,
        path: Box<TExpr>,
    },
    FsWriteText {
        fs: Box<TExpr>,
        path: Box<TExpr>,
        data: Box<TExpr>,
    },
    /// `(offset, value)` in source order.
    StructLit(Vec<(u32, TExpr)>),
    /// Without an `else` the type is `Unit`. Each branch has the type of the whole expression, or
    /// `Unit` / `Never` if there is no value.
    If {
        cond: Box<TExpr>,
        then_branch: Box<TExpr>,
        else_branch: Option<Box<TExpr>>,
    },
    Block(TBlock),
    /// A `Never` expression where a value of type `ty` is expected; the value is never used.
    NeverTo(Box<TExpr>),
    /// Placeholder after a reported error; never present in a successful result.
    Error,
}

#[derive(Debug, Clone)]
pub enum TStmt {
    Let {
        local: LocalId,
        value: TExpr,
    },
    /// `target` is a `Local` or a chain of `Field`s ending in one. With `op` it is read first.
    Assign {
        target: TExpr,
        op: Option<BinOp>,
        value: TExpr,
    },
    Return(Option<TExpr>),
    /// `break` and `continue` inside `cond` refer to this loop.
    While {
        cond: TExpr,
        body: TExpr,
    },
    For {
        var: LocalId,
        start: TExpr,
        end: TExpr,
        body: TExpr,
    },
    Loop {
        body: TExpr,
    },
    Break,
    Continue,
    Assert(TExpr),
    Expr(TExpr),
}

pub fn check(program: &Program) -> Result<CheckedProgram, Vec<Diagnostic>> {
    let mut cx = Checker::default();
    cx.collect_structs(program);
    cx.collect_signatures(program);
    let mut next = 0;
    for item in &program.items {
        match item {
            Item::Struct(_) => {}
            Item::Fn(f) => {
                let sig = cx.sigs[next].clone();
                next += 1;
                let checked = FnChecker::new(&mut cx, sig.ret, sig.needs_stdio)
                    .run(&f.name, &f.params, &sig.params, &f.body, false);
                cx.out.funcs.push(checked);
            }
            Item::Test(t) => {
                next += 1;
                let checked =
                    FnChecker::new(&mut cx, Ty::Unit, false).run(&t.name, &[], &[], &t.body, true);
                cx.out.funcs.push(checked);
            }
        }
    }
    if cx.diags.is_empty() {
        Ok(cx.out)
    } else {
        cx.diags.sort_by_key(|d| d.span.start);
        Err(cx.diags)
    }
}

#[derive(Debug, Clone)]
struct Signature {
    params: Vec<(ParamMode, Ty)>,
    ret: Ty,
    needs_stdio: bool,
}

#[derive(Default)]
struct Checker {
    out: CheckedProgram,
    struct_ids: HashMap<String, StructId>,
    fn_ids: HashMap<String, FnIndex>,
    /// One entry per function and test, in source order.
    sigs: Vec<Signature>,
    diags: Vec<Diagnostic>,
}

impl Checker {
    fn error(&mut self, code: &'static str, msg: impl Into<String>, span: Span) {
        self.diags.push(Diagnostic::error(code, msg, span));
    }

    fn error_hint(
        &mut self,
        code: &'static str,
        msg: impl Into<String>,
        span: Span,
        hint: impl Into<String>,
    ) {
        self.diags
            .push(Diagnostic::error(code, msg, span).with_hint(hint));
    }

    fn ty_name(&self, ty: Ty) -> String {
        match ty {
            Ty::Unit => "()".into(),
            Ty::I64 => "i64".into(),
            Ty::U64 => "u64".into(),
            Ty::Bool => "bool".into(),
            Ty::Str => "str".into(),
            Ty::Stdio => "Stdio".into(),
            Ty::Fs => "Fs".into(),
            Ty::FsRead => "FsRead".into(),
            Ty::Struct(id) => self.out.structs[id].name.clone(),
            Ty::Never => "!".into(),
            Ty::Error => "<error>".into(),
        }
    }

    fn is_copy(&self, ty: Ty) -> bool {
        match ty {
            Ty::Struct(id) => self.out.structs[id].is_copy,
            _ => true,
        }
    }

    fn resolve_type(&mut self, te: &TypeExpr) -> Ty {
        if let Some(ty) = Ty::builtin(&te.name) {
            return ty;
        }
        if let Some(&id) = self.struct_ids.get(&te.name) {
            return Ty::Struct(id);
        }
        self.error("E0103", format!("unknown type `{}`", te.name), te.span);
        Ty::Error
    }

    /// Resolve the type of a parameter or field, where `unit` is not allowed.
    fn resolve_value_type(&mut self, te: &TypeExpr, what: &str) -> Ty {
        let ty = self.resolve_type(te);
        if ty == Ty::Unit {
            self.error("E0114", format!("{what} cannot have type `unit`"), te.span);
            return Ty::Error;
        }
        ty
    }

    fn collect_structs(&mut self, program: &Program) {
        let mut decls: Vec<&StructDecl> = Vec::new();
        for item in &program.items {
            let Item::Struct(s) = item else { continue };
            if Ty::builtin(&s.name).is_some() {
                self.error_hint(
                    "E0303",
                    format!("`{}` is a built-in type name", s.name),
                    s.span,
                    "choose another name for this struct",
                );
            } else if self.struct_ids.contains_key(&s.name) {
                self.error("E0104", format!("struct `{}` is already defined", s.name), s.span);
            } else {
                self.struct_ids.insert(s.name.clone(), decls.len());
                self.out.structs.push(StructInfo {
                    name: s.name.clone(),
                    is_copy: s.is_copy,
                    fields: Vec::new(),
                    size: 0,
                });
                decls.push(s);
            }
        }
        for (id, s) in decls.iter().enumerate() {
            let mut fields: Vec<FieldInfo> = Vec::new();
            for f in &s.fields {
                let ty = self.resolve_value_type(&f.ty, "a struct field");
                if fields.iter().any(|g| g.name == f.name) {
                    self.error(
                        "E0104",
                        format!("field `{}` is already defined in `{}`", f.name, s.name),
                        f.span,
                    );
                    continue;
                }
                if s.is_copy && !self.is_copy(ty) {
                    self.error_hint(
                        "E0117",
                        format!(
                            "`@copy` struct `{}` cannot contain move-only field `{}`",
                            s.name, f.name
                        ),
                        f.span,
                        format!("mark `{}` as `@copy` or remove `@copy` here", self.ty_name(ty)),
                    );
                }
                fields.push(FieldInfo {
                    name: f.name.clone(),
                    ty,
                    offset: 0,
                });
            }
            self.out.structs[id].fields = fields;
        }
        let mut state = vec![Layout::Todo; decls.len()];
        for id in 0..decls.len() {
            self.layout(id, &decls, &mut state);
        }
    }

    /// Compute offsets and size of struct `id` after those of the structs it contains.
    fn layout(&mut self, root_id: StructId, decls: &[&StructDecl], state: &mut [Layout]) {
        // Explicit iterative DFS so arbitrarily deep reverse-ordered struct dependency chains
        // never overflow the compiler stack.
        if state[root_id] != Layout::Todo {
            return;
        }
        state[root_id] = Layout::Active;
        let mut stack: Vec<(StructId, usize, u64)> = vec![(root_id, 0, 0)];

        while let Some((id, i, mut size)) = stack.pop() {
            let field_count = self.out.structs[id].fields.len();
            let mut paused = false;
            let mut idx = i;
            while idx < field_count {
                let ty = self.out.structs[id].fields[idx].ty;
                if let Ty::Struct(inner) = ty {
                    match state[inner] {
                        Layout::Active => {
                            self.error(
                                "E0118",
                                format!(
                                    "struct `{}` contains itself",
                                    self.out.structs[inner].name
                                ),
                                decls[id].fields.get(idx).map_or(decls[id].span, |f| f.span),
                            );
                            self.out.structs[id].fields[idx].ty = Ty::Error;
                            idx += 1;
                            continue;
                        }
                        Layout::Todo => {
                            // Resume this struct at `idx` after `inner` completes.
                            stack.push((id, idx, size));
                            state[inner] = Layout::Active;
                            stack.push((inner, 0, 0));
                            paused = true;
                            break;
                        }
                        Layout::Done => {}
                    }
                }
                self.out.structs[id].fields[idx].offset = size as u32;
                size += u64::from(self.out.size_of(ty));
                if size > MAX_STRUCT_SIZE {
                    self.error(
                        "E0120",
                        format!(
                            "struct `{}` is larger than {MAX_STRUCT_SIZE} bytes",
                            decls[id].name
                        ),
                        decls[id].span,
                    );
                    size = 8; // Reported once; keeps structs containing this one quiet.
                    break;
                }
                idx += 1;
            }
            if !paused {
                self.out.structs[id].size = size.max(8) as u32;
                state[id] = Layout::Done;
            }
        }
    }

    fn collect_signatures(&mut self, program: &Program) {
        for item in &program.items {
            let f = match item {
                Item::Struct(_) => continue,
                Item::Test(_) => {
                    self.sigs.push(Signature {
                        params: Vec::new(),
                        ret: Ty::Unit,
                        needs_stdio: false,
                    });
                    continue;
                }
                Item::Fn(f) => f,
            };
            let mut params = Vec::new();
            for (i, p) in f.params.iter().enumerate() {
                let ty = self.resolve_value_type(&p.ty, "a parameter");
                if f.params[..i].iter().any(|q| q.name == p.name) {
                    self.error(
                        "E0104",
                        format!("parameter `{}` is already defined", p.name),
                        p.span,
                    );
                }
                params.push((p.mode, ty));
            }
            let ret = match &f.ret_ty {
                Some(te) => self.resolve_type(te),
                None => Ty::Unit,
            };
            let mut needs_stdio = false;
            for (name, span) in &f.needs {
                if name == "Stdio" {
                    needs_stdio = true;
                } else {
                    self.error_hint(
                        "E0304",
                        format!("`needs` does not support `{name}`"),
                        *span,
                        "only `Stdio` is allowed; pass `Fs` and `FsRead` as parameters",
                    );
                }
            }
            if f.name == "main" {
                self.check_main(f, &params, ret);
            }
            let id = self.sigs.len();
            if builtin_print(&f.name).is_some() {
                self.error(
                    "E0119",
                    format!("`{}` is the name of a built-in function", f.name),
                    f.span,
                );
            } else if self.fn_ids.contains_key(&f.name) {
                self.error("E0104", format!("function `{}` is already defined", f.name), f.span);
            } else {
                self.fn_ids.insert(f.name.clone(), id);
                if f.name == "main" {
                    self.out.main = Some(id);
                }
            }
            self.sigs.push(Signature {
                params,
                ret,
                needs_stdio,
            });
        }
    }

    fn check_main(&mut self, f: &FnDecl, params: &[(ParamMode, Ty)], ret: Ty) {
        for (p, &(_, ty)) in f.params.iter().zip(params) {
            if !matches!(ty, Ty::Stdio | Ty::Fs | Ty::Error) {
                self.error(
                    "E0115",
                    format!(
                        "parameters of `main` can only be `Stdio` or `Fs`, not `{}`",
                        self.ty_name(ty)
                    ),
                    p.span,
                );
            }
        }
        if !matches!(ret, Ty::Unit | Ty::I64 | Ty::Error) {
            self.error(
                "E0115",
                format!("`main` must return nothing or `i64`, not `{}`", self.ty_name(ret)),
                f.ret_ty.as_ref().map_or(f.span, |t| t.span),
            );
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Layout {
    Todo,
    Active,
    Done,
}

fn builtin_print(name: &str) -> Option<(PrintOp, Ty)> {
    let str_op = |stderr, newline| (PrintOp::Str { stderr, newline }, Ty::Str);
    Some(match name {
        "print" => str_op(false, false),
        "println" => str_op(false, true),
        "eprintln" => str_op(true, true),
        "print_i64" => (PrintOp::I64 { newline: false }, Ty::I64),
        "println_i64" => (PrintOp::I64 { newline: true }, Ty::I64),
        "print_u64" => (PrintOp::U64 { newline: false }, Ty::U64),
        "println_u64" => (PrintOp::U64 { newline: true }, Ty::U64),
        "print_bool" => (PrintOp::Bool { newline: false }, Ty::Bool),
        _ => return None,
    })
}

/// What happens to the value of an expression.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Use {
    /// Looked at in place; a move-only variable stays usable.
    Read,
    /// Stored, returned or passed to a `move` parameter; a move-only variable is moved.
    Consume,
}

/// Ownership state at one program point.
///
/// Loops are checked in a single pass. `assigned[v] = d` means that `v` was certainly declared or
/// reassigned since the current iteration of each enclosing loop up to nesting depth `d` began. A
/// variable with `assigned[v] < d` still has, at depth `d`, the state the iteration started with.
#[derive(Clone)]
struct Flow {
    /// If false, the vectors may be too short and must not be read.
    reachable: bool,
    moved: Vec<bool>,
    assigned: Vec<u32>,
}

impl Flow {
    fn unreachable() -> Self {
        Flow {
            reachable: false,
            moved: Vec::new(),
            assigned: Vec::new(),
        }
    }

    fn join(self, other: Flow) -> Flow {
        if !self.reachable {
            return other;
        }
        if !other.reachable {
            return self;
        }
        // Variables known to only one side are out of scope after the join.
        let (mut a, b) = if self.moved.len() >= other.moved.len() {
            (self, other)
        } else {
            (other, self)
        };
        for v in 0..b.moved.len() {
            a.moved[v] |= b.moved[v];
            a.assigned[v] = a.assigned[v].min(b.assigned[v]);
        }
        a
    }
}

struct LoopCtx {
    /// First use of each variable that sees the value from the start of the iteration.
    exposed: HashMap<LocalId, Span>,
    /// Joined state of all jumps out of the loop / back to its head.
    breaks: Flow,
    backs: Flow,
}

/// One mention of a local in the source, for the call aliasing rule.
struct Mention {
    local: LocalId,
    span: Span,
    by_mut: bool,
}

/// State saved at the start of a call's arguments.
struct CallStart {
    mentions: usize,
    locals: usize,
}

const MAX_SEMA_DEPTH: usize = 128;

struct FnChecker<'c> {
    cx: &'c mut Checker,
    ret: Ty,
    needs_stdio: bool,
    locals: Vec<LocalInfo>,
    scopes: Vec<Vec<(String, LocalId)>>,
    flow: Flow,
    loops: Vec<LoopCtx>,
    mentions: Vec<Mention>,
    /// Number of assignments checked so far.
    assignments: usize,
    expr_depth: usize,
}

impl<'c> FnChecker<'c> {
    fn new(cx: &'c mut Checker, ret: Ty, needs_stdio: bool) -> Self {
        FnChecker {
            cx,
            ret,
            needs_stdio,
            locals: Vec::new(),
            scopes: vec![Vec::new()],
            flow: Flow {
                reachable: true,
                moved: Vec::new(),
                assigned: Vec::new(),
            },
            loops: Vec::new(),
            mentions: Vec::new(),
            assignments: 0,
            expr_depth: 0,
        }
    }

    fn run(
        mut self,
        name: &str,
        params: &[Param],
        param_tys: &[(ParamMode, Ty)],
        body: &Block,
        is_test: bool,
    ) -> CheckedFn {
        for (p, &(mode, ty)) in params.iter().zip(param_tys) {
            self.declare(&p.name, ty, LocalKind::Param(mode));
        }
        let ret = self.ret;
        let value = self.check_block(body, Some(ret));
        let no_value = value.ty == Ty::Unit && body.tail_expr.is_none();
        let body = if no_value && !matches!(ret, Ty::Unit | Ty::Error) {
            let msg = format!(
                "`{name}` must return `{}`, but its body can end without a value",
                self.cx.ty_name(ret)
            );
            self.cx.error("E0113", msg, Span::new(body.span.end.saturating_sub(1), body.span.end));
            value
        } else {
            self.coerce(value, ret, value_span(body))
        };
        CheckedFn {
            name: name.to_string(),
            num_params: params.len(),
            locals: self.locals,
            ret,
            body,
            is_test,
        }
    }

    // ---- Locals and ownership state ----

    fn depth(&self) -> u32 {
        self.loops.len() as u32
    }

    fn declare(&mut self, name: &str, ty: Ty, kind: LocalKind) -> LocalId {
        let id = self.locals.len();
        self.locals.push(LocalInfo {
            name: name.to_string(),
            ty,
            kind,
        });
        self.scopes
            .last_mut()
            .expect("scope stack is never empty")
            .push((name.to_string(), id));
        self.flow.moved.resize(id + 1, false);
        self.flow.assigned.resize(id + 1, 0);
        self.flow.moved[id] = false;
        self.flow.assigned[id] = self.depth();
        id
    }

    fn lookup(&mut self, name: &str, span: Span) -> Option<LocalId> {
        let found = self
            .scopes
            .iter()
            .rev()
            .flat_map(|s| s.iter().rev())
            .find(|(n, _)| n == name)
            .map(|&(_, id)| id);
        if found.is_none() {
            let msg = format!("unknown variable `{name}`");
            if self.cx.fn_ids.contains_key(name) || builtin_print(name).is_some() {
                let hint = format!("`{name}` is a function; call it as `{name}(...)`");
                self.cx.error_hint("E0101", msg, span, hint);
            } else {
                self.cx.error("E0101", msg, span);
            }
        }
        found
    }

    fn mention(&mut self, local: LocalId, span: Span, by_mut: bool) {
        self.mentions.push(Mention {
            local,
            span,
            by_mut,
        });
    }

    /// The value of `local` is needed here, so it must not have been moved.
    fn require_live(&mut self, local: LocalId, span: Span) {
        if !self.flow.reachable {
            return;
        }
        if self.flow.moved[local] {
            let name = &self.locals[local].name;
            let msg = format!("`{name}` is used after it was moved");
            self.cx
                .error_hint("E0206", msg, span, "assign a new value before using it again");
            self.flow.moved[local] = false; // Report each move once.
        }
        let from = self.flow.assigned[local] as usize;
        for l in self.loops.iter_mut().skip(from) {
            l.exposed.entry(local).or_insert(span);
        }
    }

    fn move_out(&mut self, local: LocalId, span: Span) {
        let LocalInfo { name, kind, .. } = &self.locals[local];
        match kind {
            LocalKind::Param(ParamMode::Borrow) => {
                let msg = format!("cannot move out of read-only parameter `{name}`");
                let hint = format!("declare it as `move {name}: ...` to take ownership");
                self.cx.error_hint("E0202", msg, span, hint);
            }
            LocalKind::Param(ParamMode::Mut) => {
                let msg = format!("cannot move out of `mut` parameter `{name}`");
                let hint = "the caller still owns this value; take it by `move` and return it";
                self.cx.error_hint("E0202", msg, span, hint);
            }
            _ => {
                if self.flow.reachable {
                    self.flow.moved[local] = true;
                }
            }
        }
    }

    fn enter_loop(&mut self) {
        self.loops.push(LoopCtx {
            exposed: HashMap::new(),
            breaks: Flow::unreachable(),
            backs: Flow::unreachable(),
        });
    }

    /// Close the innermost loop. `exit` is the state in which the loop condition ends the loop.
    fn leave_loop(&mut self, exit: Flow) {
        let depth = self.depth();
        let end = std::mem::replace(&mut self.flow, Flow::unreachable());
        let ctx = self.loops.pop().expect("leave_loop without enter_loop");
        let backs = ctx.backs.join(end);

        // Variables that are moved when a later iteration starts.
        let mut carried = Vec::new();
        if backs.reachable {
            for v in (0..backs.moved.len()).filter(|&v| backs.moved[v]) {
                match ctx.exposed.get(&v) {
                    Some(&span) => {
                        let name = &self.locals[v].name;
                        let msg =
                            format!("`{name}` was moved in a previous iteration of this loop");
                        let hint = "assign a new value before the next iteration";
                        self.cx.error_hint("E0206", msg, span, hint);
                    }
                    None => carried.push(v),
                }
            }
        }
        let finish = |mut f: Flow| {
            for &v in &carried {
                if v < f.moved.len() && f.assigned[v] < depth {
                    f.moved[v] = true;
                }
            }
            for a in &mut f.assigned {
                *a = (*a).min(depth - 1);
            }
            f
        };
        self.flow = finish(exit).join(finish(ctx.breaks));
    }

    fn jump(&mut self, is_break: bool, span: Span) {
        let state = std::mem::replace(&mut self.flow, Flow::unreachable());
        let Some(l) = self.loops.last_mut() else {
            let word = if is_break { "break" } else { "continue" };
            self.cx.error("E0112", format!("`{word}` outside of a loop"), span);
            return;
        };
        let target = if is_break { &mut l.breaks } else { &mut l.backs };
        let old = std::mem::replace(target, Flow::unreachable());
        *target = old.join(state);
    }

    // ---- Types ----

    /// Require `e` to have type `want`.
    fn coerce(&mut self, e: TExpr, want: Ty, span: Span) -> TExpr {
        if e.ty == want || e.ty == Ty::Error || want == Ty::Error {
            return e;
        }
        if e.ty == Ty::Never {
            return TExpr {
                ty: want,
                kind: TExprKind::NeverTo(Box::new(e)),
            };
        }
        let msg = format!(
            "expected `{}`, found `{}`",
            self.cx.ty_name(want),
            self.cx.ty_name(e.ty)
        );
        if want == Ty::Unit {
            self.cx
                .error_hint("E0105", msg, span, "end the expression with `;` to discard its value");
        } else {
            self.cx.error("E0105", msg, span);
        }
        error_expr()
    }

    fn check_value(&mut self, e: &Expr, want: Ty, how: Use) -> TExpr {
        let t = self.check_expr(e, Some(want), how);
        self.coerce(t, want, e.span)
    }

    /// Check two operands that must have the same type. A side made only of integer literals takes
    /// the type of the other one.
    fn check_pair(&mut self, lhs: &Expr, rhs: &Expr, hint: Option<Ty>) -> (TExpr, TExpr) {
        let known = |t: &TExpr| match t.ty {
            Ty::Never | Ty::Error => hint,
            ty => Some(ty),
        };
        if is_literal(lhs) && !is_literal(rhs) {
            // Literals have no effects, so the order of checking does not matter here.
            let r = self.check_expr(rhs, hint, Use::Read);
            let l = self.check_expr(lhs, known(&r), Use::Read);
            (l, r)
        } else {
            let l = self.check_expr(lhs, hint, Use::Read);
            let r = self.check_expr(rhs, known(&l), Use::Read);
            (l, r)
        }
    }

    /// Check two operands of an integer operator; `None` after an error.
    fn check_int_pair(
        &mut self,
        lhs: &Expr,
        rhs: &Expr,
        hint: Option<Ty>,
        what: &str,
    ) -> Option<(TExpr, TExpr)> {
        let (l, r) = self.check_pair(lhs, rhs, hint);
        self.same_operands(l, r, lhs.span, rhs.span, what, Ty::is_int)
    }

    fn same_operands(
        &mut self,
        l: TExpr,
        r: TExpr,
        lspan: Span,
        rspan: Span,
        what: &str,
        allowed: fn(Ty) -> bool,
    ) -> Option<(TExpr, TExpr)> {
        let ty = match (l.ty, r.ty) {
            (Ty::Never, Ty::Never) => Ty::I64,
            (Ty::Never, t) | (t, _) => t,
        };
        for (t, span) in [(l.ty, lspan), (r.ty, rspan)] {
            if !matches!(t, Ty::Never | Ty::Error) && !allowed(t) {
                let msg = format!("{what} is not defined for `{}`", self.cx.ty_name(t));
                self.cx.error("E0111", msg, span);
                return None;
            }
        }
        let l = self.coerce(l, ty, lspan);
        let r = self.coerce(r, ty, rspan);
        (l.ty != Ty::Error && r.ty != Ty::Error).then_some((l, r))
    }

    // ---- Blocks and statements ----

    fn check_block(&mut self, b: &Block, hint: Option<Ty>) -> TExpr {
        self.scopes.push(Vec::new());
        let stmts = b.stmts.iter().map(|s| self.check_stmt(s)).collect();
        let tail = b
            .tail_expr
            .as_ref()
            .map(|e| Box::new(self.check_expr(e, hint, Use::Consume)));
        self.scopes.pop();
        let ty = match &tail {
            Some(t) => t.ty,
            None if self.flow.reachable => Ty::Unit,
            None => Ty::Never,
        };
        TExpr {
            ty,
            kind: TExprKind::Block(TBlock { stmts, tail }),
        }
    }

    /// Check a loop body or an `if` without `else`: a block with no value.
    fn check_unit_block(&mut self, b: &Block) -> TExpr {
        let t = self.check_block(b, Some(Ty::Unit));
        self.coerce(t, Ty::Unit, value_span(b))
    }

    fn check_stmt(&mut self, s: &Stmt) -> TStmt {
        match s {
            Stmt::Let {
                name,
                mutable,
                ty,
                value,
                ..
            } => {
                let value = match ty {
                    Some(te) => {
                        let want = self.cx.resolve_type(te);
                        let mut v = self.check_value(value, want, Use::Consume);
                        v.ty = want;
                        v
                    }
                    None => {
                        let v = self.check_expr(value, None, Use::Consume);
                        if v.ty == Ty::Never {
                            self.coerce(v, Ty::Unit, value.span)
                        } else {
                            v
                        }
                    }
                };
                let kind = if *mutable {
                    LocalKind::LetMut
                } else {
                    LocalKind::Let
                };
                let local = self.declare(name, value.ty, kind);
                TStmt::Let { local, value }
            }
            Stmt::Assign {
                target, op, value, ..
            } => self.check_assign(target, *op, value),
            Stmt::Return { value, span } => {
                let ret = self.ret;
                let value = match value {
                    Some(e) => Some(self.check_value(e, ret, Use::Consume)),
                    None => {
                        if !matches!(ret, Ty::Unit | Ty::Error) {
                            let msg = format!("expected a value of type `{}`", self.cx.ty_name(ret));
                            self.cx.error("E0105", msg, *span);
                        }
                        None
                    }
                };
                self.flow.reachable = false;
                TStmt::Return(value)
            }
            Stmt::While { cond, body, .. } => {
                self.enter_loop();
                let cond = self.check_value(cond, Ty::Bool, Use::Read);
                let exit = self.flow.clone();
                let body = self.check_unit_block(body);
                self.leave_loop(exit);
                TStmt::While { cond, body }
            }
            Stmt::For {
                var,
                start,
                end,
                body,
                ..
            } => {
                let range = self.check_int_pair(start, end, None, "a `for` range");
                let (start, end) = range.unwrap_or_else(|| (error_expr(), error_expr()));
                let exit = self.flow.clone();
                self.enter_loop();
                self.scopes.push(Vec::new());
                let var = self.declare(var, start.ty, LocalKind::ForVar);
                let body = self.check_unit_block(body);
                self.scopes.pop();
                self.leave_loop(exit);
                TStmt::For {
                    var,
                    start,
                    end,
                    body,
                }
            }
            Stmt::Loop { body, .. } => {
                self.enter_loop();
                let body = self.check_unit_block(body);
                self.leave_loop(Flow::unreachable());
                TStmt::Loop { body }
            }
            Stmt::Break { span } => {
                self.jump(true, *span);
                TStmt::Break
            }
            Stmt::Continue { span } => {
                self.jump(false, *span);
                TStmt::Continue
            }
            Stmt::Assert { cond, .. } => TStmt::Assert(self.check_value(cond, Ty::Bool, Use::Read)),
            Stmt::Expr { expr, .. } => TStmt::Expr(self.check_expr(expr, None, Use::Read)),
        }
    }

    fn check_assign(&mut self, target: &LValue, op: AssignOp, value: &Expr) -> TStmt {
        let op = match op {
            AssignOp::Assign => None,
            AssignOp::AddAssign => Some(BinOp::Add),
            AssignOp::SubAssign => Some(BinOp::Sub),
            AssignOp::MulAssign => Some(BinOp::Mul),
            AssignOp::DivAssign => Some(BinOp::Div),
            AssignOp::ModAssign => Some(BinOp::Mod),
        };
        let fields: Vec<&str> = target.fields.iter().map(String::as_str).collect();
        let Some((local, place)) = self.check_place(&target.root, &fields, target.span) else {
            self.check_expr(value, None, Use::Consume);
            return TStmt::Expr(error_expr());
        };
        self.mention(local, target.span, false);
        let LocalInfo { name, kind, .. } = &self.locals[local];
        match kind {
            LocalKind::LetMut | LocalKind::Param(ParamMode::Mut) => {}
            LocalKind::Param(ParamMode::Borrow) => {
                let msg = format!("cannot assign to read-only parameter `{name}`");
                let hint = format!("declare it as `mut {name}: ...` to change the caller's value");
                self.cx.error_hint("E0201", msg, target.span, hint);
            }
            LocalKind::Let => {
                let msg = format!("cannot assign to immutable variable `{name}`");
                let hint = format!("declare it with `let mut {name}`");
                self.cx.error_hint("E0207", msg, target.span, hint);
            }
            LocalKind::ForVar => {
                let msg = format!("cannot assign to loop variable `{name}`");
                self.cx.error("E0207", msg, target.span);
            }
            LocalKind::Param(ParamMode::Move) => {
                let msg = format!("cannot assign to immutable parameter `{name}`");
                let hint = format!("copy it first: `let mut {name} = {name}`");
                self.cx.error_hint("E0207", msg, target.span, hint);
            }
        }
        if op.is_some() {
            self.require_live(local, target.span);
            if !place.ty.is_int() && place.ty != Ty::Error {
                let msg = format!(
                    "compound assignment is not defined for `{}`",
                    self.cx.ty_name(place.ty)
                );
                self.cx.error("E0111", msg, target.span);
            }
        }
        let value = self.check_value(value, place.ty, Use::Consume);
        if fields.is_empty() {
            if self.flow.reachable {
                self.flow.moved[local] = false;
                self.flow.assigned[local] = self.depth();
            }
        } else {
            self.require_live(local, target.span);
        }
        self.assignments += 1;
        TStmt::Assign {
            target: place,
            op,
            value,
        }
    }

    /// Resolve `root.field.field...` without treating it as a use.
    fn check_place(&mut self, root: &str, fields: &[&str], span: Span) -> Option<(LocalId, TExpr)> {
        let local = self.lookup(root, span)?;
        let mut place = TExpr {
            ty: self.locals[local].ty,
            kind: TExprKind::Local(local),
        };
        for f in fields {
            place = self.field(place, f, span);
        }
        Some((local, place))
    }

    fn field(&mut self, base: TExpr, name: &str, span: Span) -> TExpr {
        let found = match base.ty {
            Ty::Struct(id) => self.cx.out.structs[id]
                .fields
                .iter()
                .find(|f| f.name == name)
                .map(|f| (f.ty, f.offset)),
            Ty::Error => return error_expr(),
            Ty::Never => return base, // Never gets as far as reading the field.
            _ => None,
        };
        let Some((ty, offset)) = found else {
            let msg = format!("`{}` has no field `{name}`", self.cx.ty_name(base.ty));
            self.cx.error("E0107", msg, span);
            return error_expr();
        };
        TExpr {
            ty,
            kind: TExprKind::Field {
                base: Box::new(base),
                offset,
            },
        }
    }

    // ---- Expressions ----

    /// `hint` is the type the context would like; it only decides the type of integer literals.
    fn check_expr(&mut self, e: &Expr, hint: Option<Ty>, how: Use) -> TExpr {
        if self.expr_depth >= MAX_SEMA_DEPTH {
            self.cx.error(
                "E0121",
                format!("expression nesting depth limit ({MAX_SEMA_DEPTH}) exceeded"),
                e.span,
            );
            return error_expr();
        }
        self.expr_depth += 1;
        let res = self.check_expr_inner(e, hint, how);
        self.expr_depth -= 1;
        res
    }

    fn check_expr_inner(&mut self, e: &Expr, hint: Option<Ty>, how: Use) -> TExpr {
        let (ty, kind) = match &e.kind {
            ExprKind::IntLit(v) => {
                let ty = if hint == Some(Ty::U64) { Ty::U64 } else { Ty::I64 };
                if ty == Ty::I64 && *v > i64::MAX as u64 {
                    let msg = format!("integer literal `{v}` does not fit in `i64`");
                    let hint = "use it as a `u64`, for example `let x: u64 = ...`";
                    self.cx.error_hint("E0110", msg, e.span, hint);
                    return error_expr();
                }
                (ty, TExprKind::Int(*v))
            }
            ExprKind::BoolLit(b) => (Ty::Bool, TExprKind::Bool(*b)),
            ExprKind::StrLit(s) => (Ty::Str, TExprKind::Str(s.clone())),
            ExprKind::UnitLit => (Ty::Unit, TExprKind::Unit),
            ExprKind::Ident(name) => {
                let Some(local) = self.lookup(name, e.span) else {
                    return error_expr();
                };
                let ty = self.locals[local].ty;
                self.mention(local, e.span, false);
                self.require_live(local, e.span);
                if how == Use::Consume && !self.cx.is_copy(ty) {
                    self.move_out(local, e.span);
                }
                (ty, TExprKind::Local(local))
            }
            ExprKind::FieldAccess { .. } | ExprKind::MethodCall { .. } => {
                return self.check_postfix_chain(e, how);
            }
            ExprKind::Unary { op, expr } => return self.check_unary(*op, expr, hint),
            ExprKind::Binary { op, lhs, rhs } => return self.check_binary(*op, lhs, rhs, hint),
            ExprKind::Call { callee, args } => return self.check_call(callee, args, e.span),
            ExprKind::StructLit { name, fields } => {
                return self.check_struct_lit(name, fields, e.span);
            }
            ExprKind::If {
                cond,
                then_branch,
                else_branch,
            } => return self.check_if(cond, then_branch, else_branch.as_ref(), hint),
            ExprKind::Block(b) => return self.check_block(b, hint),
        };
        TExpr { ty, kind }
    }

    fn check_unary(&mut self, op: UnaryOp, expr: &Expr, hint: Option<Ty>) -> TExpr {
        if let (UnaryOp::Neg, ExprKind::IntLit(v)) = (op, &expr.kind) {
            // The only place where the literal 2^63 is an `i64`.
            if *v <= 1 << 63 {
                return TExpr {
                    ty: Ty::I64,
                    kind: TExprKind::Int(v.wrapping_neg()),
                };
            }
        }
        let want = match op {
            UnaryOp::Neg => Some(Ty::I64),
            UnaryOp::Not => Some(Ty::Bool),
            UnaryOp::BitNot => hint,
        };
        let inner = self.check_expr(expr, want, Use::Read);
        let inner = match (op, inner.ty) {
            (_, Ty::Error) => return error_expr(),
            (_, Ty::Never) => {
                let ty = want.filter(|t| t.is_int() || op == UnaryOp::Not).unwrap_or(Ty::I64);
                self.coerce(inner, ty, expr.span)
            }
            (UnaryOp::Neg, Ty::I64) | (UnaryOp::Not, Ty::Bool) => inner,
            (UnaryOp::BitNot, t) if t.is_int() => inner,
            (_, t) => {
                let sym = match op {
                    UnaryOp::Neg => "-",
                    UnaryOp::Not => "!",
                    UnaryOp::BitNot => "~",
                };
                let msg = format!("unary `{sym}` is not defined for `{}`", self.cx.ty_name(t));
                self.cx.error("E0111", msg, expr.span);
                return error_expr();
            }
        };
        TExpr {
            ty: inner.ty,
            kind: TExprKind::Unary {
                op,
                expr: Box::new(inner),
            },
        }
    }

    fn check_binary(&mut self, op: BinOp, lhs: &Expr, rhs: &Expr, hint: Option<Ty>) -> TExpr {
        // Unwind any left-leaning binary spine iteratively so arbitrarily long expressions
        // like `1 + 1 + ... + 1` run in O(N) time and O(1) call-stack depth.
        struct Link<'a> {
            op: BinOp,
            lhs_span: Span,
            rhs: &'a Expr,
        }

        let mut links = vec![Link {
            op,
            lhs_span: lhs.span,
            rhs,
        }];
        let mut cur = lhs;
        while let ExprKind::Binary {
            op: op2,
            lhs: l2,
            rhs: r2,
        } = &cur.kind
        {
            links.push(Link {
                op: *op2,
                lhs_span: l2.span,
                rhs: r2,
            });
            cur = l2;
        }
        links.reverse();

        let n = links.len();
        let cur_lit = is_literal(cur);
        let mut rhs_lit = Vec::with_capacity(n);
        for l in &links {
            rhs_lit.push(is_literal(l.rhs));
        }

        // `prefix_lit[i]` is true iff the sub-expression strictly left of `links[i]` is an
        // integer-literal-only expression (matches `is_literal`).
        let mut prefix_lit = Vec::with_capacity(n);
        let mut pl = cur_lit;
        for i in 0..n {
            prefix_lit.push(pl);
            pl = pl && is_arith_literal_op(links[i].op) && rhs_lit[i];
        }

        // Top-down hint propagation for the left spine (before any pivot override).
        let mut link_hint = vec![None; n];
        link_hint[n - 1] = hint;
        for i in (1..n).rev() {
            link_hint[i - 1] = match links[i].op {
                BinOp::And | BinOp::Or => Some(Ty::Bool),
                BinOp::Eq | BinOp::Ne | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => None,
                BinOp::Shl | BinOp::Shr => link_hint[i].filter(|t| t.is_int()),
                _ => link_hint[i].filter(|t| t.is_int()),
            };
        }

        // Check if there is a unique pivot `k` where `check_pair` evaluates `rhs` before a
        // literal-only `lhs` so `lhs` inherits `rhs`'s type.
        let mut pivot: Option<(usize, TExpr)> = None;
        for i in 0..n {
            if !prefix_lit[i] {
                break;
            }
            if !rhs_lit[i]
                && !matches!(
                    links[i].op,
                    BinOp::And | BinOp::Or | BinOp::Shl | BinOp::Shr
                )
            {
                let rhs_hint = match links[i].op {
                    BinOp::Eq | BinOp::Ne | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => None,
                    _ => link_hint[i].filter(|t| t.is_int()),
                };
                let r_eval = self.check_expr(links[i].rhs, rhs_hint, Use::Read);
                let inferred = match r_eval.ty {
                    Ty::Never | Ty::Error => rhs_hint,
                    ty => Some(ty),
                };
                for h in link_hint.iter_mut().take(i) {
                    *h = inferred;
                }
                pivot = Some((i, r_eval));
                break;
            }
        }

        let cur_hint = match links[0].op {
            BinOp::And | BinOp::Or => Some(Ty::Bool),
            BinOp::Eq | BinOp::Ne | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
                if let Some((0, ref r_eval)) = pivot {
                    match r_eval.ty {
                        Ty::Never | Ty::Error => None,
                        ty => Some(ty),
                    }
                } else {
                    None
                }
            }
            BinOp::Shl | BinOp::Shr => link_hint[0].filter(|t| t.is_int()),
            _ => {
                if let Some((0, ref r_eval)) = pivot {
                    match r_eval.ty {
                        Ty::Never | Ty::Error => link_hint[0].filter(|t| t.is_int()),
                        ty => Some(ty),
                    }
                } else {
                    link_hint[0].filter(|t| t.is_int())
                }
            }
        };

        let mut acc = if matches!(links[0].op, BinOp::And | BinOp::Or) {
            self.check_value(cur, Ty::Bool, Use::Read)
        } else {
            self.check_expr(cur, cur_hint, Use::Read)
        };

        let mut pivot_idx = pivot.as_ref().map(|(i, _)| *i);
        let mut pivot_val = pivot.map(|(_, v)| v);

        for (i, link) in links.iter().enumerate() {
            let what = format!("`{}`", op_symbol(link.op));
            let int_hint = link_hint[i].filter(|t| t.is_int());

            let operands = match link.op {
                BinOp::And | BinOp::Or => {
                    let l = if i == 0 {
                        acc
                    } else {
                        self.coerce(acc, Ty::Bool, link.lhs_span)
                    };
                    let skipped = self.flow.clone();
                    let r = self.check_value(link.rhs, Ty::Bool, Use::Read);
                    self.join_flow(skipped);
                    (l.ty != Ty::Error && r.ty != Ty::Error).then_some((l, r))
                }
                BinOp::Shl | BinOp::Shr => {
                    let l = self.int_operand(acc, link.lhs_span, &what);
                    let r = self.check_expr(link.rhs, None, Use::Read);
                    let r = self.int_operand(r, link.rhs.span, &what);
                    l.zip(r)
                }
                BinOp::Eq | BinOp::Ne => {
                    let r = if pivot_idx == Some(i) {
                        pivot_idx = None;
                        pivot_val.take().expect("pivot value present")
                    } else {
                        let r_hint = match acc.ty {
                            Ty::Never | Ty::Error => None,
                            ty => Some(ty),
                        };
                        self.check_expr(link.rhs, r_hint, Use::Read)
                    };
                    self.same_operands(acc, r, link.lhs_span, link.rhs.span, &what, |t| {
                        t.is_int() || t == Ty::Bool
                    })
                }
                BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
                    let r = if pivot_idx == Some(i) {
                        pivot_idx = None;
                        pivot_val.take().expect("pivot value present")
                    } else {
                        let r_hint = match acc.ty {
                            Ty::Never | Ty::Error => None,
                            ty => Some(ty),
                        };
                        self.check_expr(link.rhs, r_hint, Use::Read)
                    };
                    self.same_operands(acc, r, link.lhs_span, link.rhs.span, &what, Ty::is_int)
                }
                _ => {
                    let r = if pivot_idx == Some(i) {
                        pivot_idx = None;
                        pivot_val.take().expect("pivot value present")
                    } else {
                        let r_hint = match acc.ty {
                            Ty::Never | Ty::Error => int_hint,
                            ty => Some(ty),
                        };
                        self.check_expr(link.rhs, r_hint, Use::Read)
                    };
                    self.same_operands(acc, r, link.lhs_span, link.rhs.span, &what, Ty::is_int)
                }
            };

            let Some((l, r)) = operands else {
                acc = error_expr();
                continue;
            };
            let ty = match link.op {
                BinOp::And
                | BinOp::Or
                | BinOp::Eq
                | BinOp::Ne
                | BinOp::Lt
                | BinOp::Le
                | BinOp::Gt
                | BinOp::Ge => Ty::Bool,
                _ => l.ty,
            };
            acc = TExpr {
                ty,
                kind: TExprKind::Binary {
                    op: link.op,
                    lhs: Box::new(l),
                    rhs: Box::new(r),
                },
            };
        }

        acc
    }

    fn int_operand(&mut self, t: TExpr, span: Span, what: &str) -> Option<TExpr> {
        match t.ty {
            Ty::I64 | Ty::U64 => Some(t),
            Ty::Never => Some(self.coerce(t, Ty::I64, span)),
            Ty::Error => None,
            ty => {
                let msg = format!("{what} is not defined for `{}`", self.cx.ty_name(ty));
                self.cx.error("E0111", msg, span);
                None
            }
        }
    }

    fn join_flow(&mut self, other: Flow) {
        let mine = std::mem::replace(&mut self.flow, Flow::unreachable());
        self.flow = mine.join(other);
    }

    fn check_if(
        &mut self,
        cond: &Expr,
        then_block: &Block,
        else_branch: Option<&ElseBranch>,
        hint: Option<Ty>,
    ) -> TExpr {
        let cond = Box::new(self.check_value(cond, Ty::Bool, Use::Read));
        let before = self.flow.clone();
        let Some(else_branch) = else_branch else {
            let then_branch = Box::new(self.check_unit_block(then_block));
            self.join_flow(before);
            return TExpr {
                ty: Ty::Unit,
                kind: TExprKind::If {
                    cond,
                    then_branch,
                    else_branch: None,
                },
            };
        };
        let then_t = self.check_block(then_block, hint);
        let after_then = std::mem::replace(&mut self.flow, before);
        let else_hint = match then_t.ty {
            Ty::Never | Ty::Error => hint,
            ty => Some(ty),
        };
        let (else_t, else_span) = match else_branch {
            ElseBranch::Block(b) => (self.check_block(b, else_hint), value_span(b)),
            ElseBranch::ElseIf(e) => (self.check_expr(e, else_hint, Use::Consume), e.span),
        };
        self.join_flow(after_then);
        let ty = match (then_t.ty, else_t.ty) {
            (Ty::Error, _) | (_, Ty::Error) => return error_expr(),
            (Ty::Never, t) | (t, _) => t,
        };
        let then_branch = Box::new(self.coerce(then_t, ty, value_span(then_block)));
        let else_t = self.coerce(else_t, ty, else_span);
        if else_t.ty == Ty::Error {
            return error_expr();
        }
        TExpr {
            ty,
            kind: TExprKind::If {
                cond,
                then_branch,
                else_branch: Some(Box::new(else_t)),
            },
        }
    }

    fn check_struct_lit(
        &mut self,
        name: &str,
        fields: &[(String, Expr, Span)],
        span: Span,
    ) -> TExpr {
        let id = self.cx.struct_ids.get(name).copied();
        if Ty::builtin(name).is_some() {
            self.cx.error_hint(
                "E0303",
                format!("built-in type `{name}` cannot be constructed"),
                span,
                "capabilities come from the parameters of `main`",
            );
        } else if id.is_none() {
            self.cx.error("E0103", format!("unknown struct `{name}`"), span);
        }
        let Some(id) = id else {
            for (_, value, _) in fields {
                self.check_expr(value, None, Use::Consume);
            }
            return error_expr();
        };
        let mut seen = vec![false; self.cx.out.structs[id].fields.len()];
        let mut values = Vec::new();
        for (fname, value, fspan) in fields {
            let decl = &self.cx.out.structs[id].fields;
            let Some(i) = decl.iter().position(|f| f.name == *fname) else {
                self.cx
                    .error("E0107", format!("`{name}` has no field `{fname}`"), *fspan);
                self.check_expr(value, None, Use::Consume);
                continue;
            };
            let (ty, offset) = (decl[i].ty, decl[i].offset);
            if std::mem::replace(&mut seen[i], true) {
                self.cx
                    .error("E0109", format!("field `{fname}` is set more than once"), *fspan);
            }
            values.push((offset, self.check_value(value, ty, Use::Consume)));
        }
        let missing: Vec<String> = self.cx.out.structs[id]
            .fields
            .iter()
            .zip(&seen)
            .filter(|&(_, &s)| !s)
            .map(|(f, _)| format!("`{}`", f.name))
            .collect();
        if !missing.is_empty() {
            let msg = format!("missing in `{name}` literal: {}", missing.join(", "));
            self.cx.error("E0109", msg, span);
        }
        TExpr {
            ty: Ty::Struct(id),
            kind: TExprKind::StructLit(values),
        }
    }

    // ---- Calls ----

    fn begin_call(&self) -> CallStart {
        CallStart {
            mentions: self.mentions.len(),
            locals: self.locals.len(),
        }
    }

    /// Reject a root that is passed `mut` somewhere in this call and also appears elsewhere in it.
    /// Variables declared inside the arguments are not visible to the rest of the call.
    fn end_call(&mut self, start: CallStart) {
        let mentions = &mut self.mentions[start.mentions..];
        let mut aliased: Vec<(LocalId, Span)> = Vec::new();
        for m in mentions.iter().filter(|m| m.by_mut && m.local < start.locals) {
            let count = mentions.iter().filter(|n| n.local == m.local).count();
            if count > 1 && !aliased.iter().any(|&(l, _)| l == m.local) {
                aliased.push((m.local, m.span));
            }
        }
        for (local, span) in aliased {
            // Enclosing calls see the same mentions; report the problem once.
            for m in mentions.iter_mut().filter(|m| m.local == local) {
                m.by_mut = false;
            }
            let name = &self.locals[local].name;
            let msg = format!("`{name}` is passed as `mut` and used again in the same call");
            let hint = format!("store the other use of `{name}` in a variable before the call");
            self.cx.error_hint("E0205", msg, span, hint);
        }
    }

    fn check_call(&mut self, callee: &str, args: &[CallArg], span: Span) -> TExpr {
        if let Some((op, ty)) = builtin_print(callee) {
            self.require_stdio(callee, span);
            let start = self.begin_call();
            let args = self.check_builtin_args(callee, args, &[ty], span);
            self.end_call(start);
            return print_expr(None, op, args);
        }
        let Some(&func) = self.cx.fn_ids.get(callee) else {
            let msg = format!("unknown function `{callee}`");
            if self.cx.struct_ids.contains_key(callee) {
                let hint = format!("`{callee}` is a struct; write `{callee} {{ ... }}`");
                self.cx.error_hint("E0102", msg, span, hint);
            } else {
                self.cx.error("E0102", msg, span);
            }
            self.check_stray_args(args);
            return error_expr();
        };
        let sig = self.cx.sigs[func].clone();
        if sig.needs_stdio {
            self.require_stdio(callee, span);
        }
        let start = self.begin_call();
        let mut targs = Vec::new();
        let mut assignments = Vec::new();
        if self.check_arg_count(callee, args.len(), sig.params.len(), span) {
            for (a, &(mode, ty)) in args.iter().zip(&sig.params) {
                let by_mut = mode == ParamMode::Mut && a.mode == ParamMode::Mut;
                let expr = if by_mut {
                    self.check_mut_arg(a, ty)
                } else {
                    self.check_arg_mode(a, mode);
                    let how = if mode == ParamMode::Move {
                        Use::Consume
                    } else {
                        Use::Read
                    };
                    self.check_value(&a.expr, ty, how)
                };
                assignments.push(self.assignments);
                targs.push(TArg {
                    by_mut,
                    snapshot: false,
                    expr,
                });
            }
        } else {
            self.check_stray_args(args);
        }
        for (a, &seen) in targs.iter_mut().zip(&assignments) {
            a.snapshot = seen < self.assignments;
        }
        self.end_call(start);
        TExpr {
            ty: sig.ret,
            kind: TExprKind::Call { func, args: targs },
        }
    }

    fn require_stdio(&mut self, callee: &str, span: Span) {
        if !self.needs_stdio {
            self.cx.error_hint(
                "E0302",
                format!("`{callee}` needs the `Stdio` capability"),
                span,
                "add `needs { Stdio }` to the enclosing function, or use an `io: Stdio` parameter",
            );
        }
    }

    fn check_arg_count(&mut self, callee: &str, got: usize, want: usize, span: Span) -> bool {
        if got != want {
            let msg = format!("`{callee}` takes {want} argument(s), found {got}");
            self.cx.error("E0106", msg, span);
        }
        got == want
    }

    /// Check arguments that have no matching parameter, only for errors inside them.
    fn check_stray_args(&mut self, args: &[CallArg]) {
        for a in args {
            self.check_expr(&a.expr, None, Use::Read);
        }
    }

    fn check_arg_mode(&mut self, a: &CallArg, param: ParamMode) {
        match (param, a.mode) {
            (ParamMode::Mut, _) => self.cx.error_hint(
                "E0203",
                "this argument is changed by the call and must be marked `mut`",
                a.span,
                "write `mut` before the argument",
            ),
            (_, ParamMode::Mut) => self.cx.error(
                "E0116",
                "`mut` argument, but the parameter is not declared `mut`",
                a.span,
            ),
            (ParamMode::Borrow, ParamMode::Move) => self.cx.error(
                "E0116",
                "`move` argument, but the parameter is not declared `move`",
                a.span,
            ),
            _ => {}
        }
    }

    fn check_mut_arg(&mut self, a: &CallArg, want: Ty) -> TExpr {
        let Some((root, fields)) = as_place(&a.expr) else {
            self.cx.error_hint(
                "E0204",
                "a `mut` argument must be a variable or a field",
                a.span,
                "store the value in a `let mut` variable first",
            );
            self.check_expr(&a.expr, Some(want), Use::Read);
            return error_expr();
        };
        let Some((local, place)) = self.check_place(root, &fields, a.expr.span) else {
            return error_expr();
        };
        self.mention(local, a.span, true);
        self.require_live(local, a.expr.span);
        let LocalInfo { name, kind, .. } = &self.locals[local];
        if !matches!(kind, LocalKind::LetMut | LocalKind::Param(ParamMode::Mut)) {
            let msg = format!("`{name}` is immutable and cannot be passed as `mut`");
            let hint = match kind {
                LocalKind::Param(ParamMode::Borrow) => format!("declare it as `mut {name}: ...`"),
                _ => format!("use a variable declared with `let mut`, for example `let mut {name}`"),
            };
            self.cx.error_hint("E0204", msg, a.span, hint);
        }
        self.coerce(place, want, a.expr.span)
    }

    fn check_builtin_args(
        &mut self,
        callee: &str,
        args: &[CallArg],
        params: &[Ty],
        span: Span,
    ) -> Option<Vec<TExpr>> {
        if !self.check_arg_count(callee, args.len(), params.len(), span) {
            self.check_stray_args(args);
            return None;
        }
        let mut out = Vec::new();
        for (a, &ty) in args.iter().zip(params) {
            self.check_arg_mode(a, ParamMode::Borrow);
            out.push(self.check_value(&a.expr, ty, Use::Read));
        }
        Some(out)
    }

    fn check_postfix_chain(&mut self, root_expr: &Expr, how: Use) -> TExpr {
        // Iteratively unwind any chain of `.field` and `.method(...)` expressions so 5,000+ deep
        // field or method chains run in O(1) call-stack depth.
        enum Step<'a> {
            Field(&'a str, Span),
            Method(&'a str, &'a [CallArg], Span),
        }

        let mut steps = Vec::new();
        let mut cur = root_expr;
        loop {
            match &cur.kind {
                ExprKind::FieldAccess { base, field } => {
                    steps.push(Step::Field(field.as_str(), cur.span));
                    cur = base;
                }
                ExprKind::MethodCall {
                    receiver,
                    method,
                    args,
                } => {
                    steps.push(Step::Method(method.as_str(), args.as_slice(), cur.span));
                    cur = receiver;
                }
                _ => break,
            }
        }
        // `steps` is outermost-first; start call scopes outermost-first so `begin_call`/`end_call`
        // nesting matches the exact call tree.
        let mut call_starts = Vec::new();
        for s in &steps {
            if matches!(s, Step::Method(..)) {
                call_starts.push(self.begin_call());
            }
        }

        let mut acc = self.check_expr(cur, None, Use::Read);
        let mut last_field: Option<(&str, Span)> = None;
        for step in steps.into_iter().rev() {
            match step {
                Step::Field(name, span) => {
                    acc = self.field(acc, name, span);
                    last_field = Some((name, span));
                }
                Step::Method(method, args, span) => {
                    acc = self.check_method_args(acc, method, args, span);
                    let start = call_starts.pop().expect("matched begin_call");
                    self.end_call(start);
                    last_field = None;
                }
            }
        }

        if let Some((field, span)) = last_field
            && how == Use::Consume
            && !self.cx.is_copy(acc.ty)
        {
            let msg = format!("cannot move field `{field}` out of its struct");
            let hint = "move the whole struct, or make the field's type `@copy`";
            self.cx.error_hint("E0208", msg, span, hint);
        }
        acc
    }

    fn check_method_args(
        &mut self,
        recv: TExpr,
        method: &str,
        args: &[CallArg],
        span: Span,
    ) -> TExpr {
        let mut call = |params: &[Ty]| self.check_builtin_args(method, args, params, span);
        match (recv.ty, method) {
            (Ty::Stdio, _) if builtin_print(method).is_some() => {
                let (op, ty) = builtin_print(method).expect("checked by the guard");
                let args = call(&[ty]);
                print_expr(Some(Box::new(recv)), op, args)
            }
            (Ty::Fs, "read_only") => {
                let Some([prefix]) = call(&[Ty::Str]).and_then(boxed) else {
                    return error_expr();
                };
                TExpr {
                    ty: Ty::FsRead,
                    kind: TExprKind::FsReadOnly {
                        fs: Box::new(recv),
                        prefix,
                    },
                }
            }
            (Ty::Fs | Ty::FsRead, "exists") => {
                let Some([path]) = call(&[Ty::Str]).and_then(boxed) else {
                    return error_expr();
                };
                TExpr {
                    ty: Ty::Bool,
                    kind: TExprKind::FsExists {
                        fs: Box::new(recv),
                        path,
                    },
                }
            }
            (Ty::Fs, "write_text") => {
                let Some([path, data]) = call(&[Ty::Str, Ty::Str]).and_then(boxed) else {
                    return error_expr();
                };
                TExpr {
                    ty: Ty::Bool,
                    kind: TExprKind::FsWriteText {
                        fs: Box::new(recv),
                        path,
                        data,
                    },
                }
            }
            (Ty::FsRead, "write_text") => {
                self.check_stray_args(args);
                self.cx.error_hint(
                    "E0301",
                    "`FsRead` does not allow `write_text`",
                    span,
                    "writing needs an `Fs` capability",
                );
                error_expr()
            }
            (Ty::Never, _) => {
                self.check_stray_args(args);
                recv // Never gets as far as the call.
            }
            (ty, _) => {
                self.check_stray_args(args);
                if ty != Ty::Error {
                    let msg = format!("`{}` has no method `{method}`", self.cx.ty_name(ty));
                    self.cx.error("E0108", msg, span);
                }
                error_expr()
            }
        }
    }
}

fn error_expr() -> TExpr {
    TExpr {
        ty: Ty::Error,
        kind: TExprKind::Error,
    }
}

fn print_expr(receiver: Option<Box<TExpr>>, op: PrintOp, args: Option<Vec<TExpr>>) -> TExpr {
    let Some([arg]) = args.and_then(boxed) else {
        return error_expr();
    };
    TExpr {
        ty: Ty::Unit,
        kind: TExprKind::Print { receiver, op, arg },
    }
}

fn boxed<const N: usize>(args: Vec<TExpr>) -> Option<[Box<TExpr>; N]> {
    let args: Vec<Box<TExpr>> = args.into_iter().map(Box::new).collect();
    args.try_into().ok()
}

/// Where to point when the value of a block has the wrong type.
fn value_span(b: &Block) -> Span {
    b.tail_expr.as_ref().map_or(b.span, |e| e.span)
}

fn is_arith_literal_op(op: BinOp) -> bool {
    matches!(
        op,
        BinOp::Add
            | BinOp::Sub
            | BinOp::Mul
            | BinOp::Div
            | BinOp::Mod
            | BinOp::BitAnd
            | BinOp::BitOr
            | BinOp::BitXor
            | BinOp::Shl
            | BinOp::Shr
    )
}

/// True for an expression built only from integer literals, whose type is free to follow its
/// context. Strictly iterative so deeply chained binary expressions never overflow the stack.
fn is_literal(e: &Expr) -> bool {
    let mut stack = vec![e];
    while let Some(node) = stack.pop() {
        match &node.kind {
            ExprKind::IntLit(_) => {}
            ExprKind::Unary {
                op: UnaryOp::Neg | UnaryOp::BitNot,
                expr,
            } => stack.push(expr),
            ExprKind::Binary { op, lhs, rhs } if is_arith_literal_op(*op) => {
                stack.push(lhs);
                stack.push(rhs);
            }
            _ => return false,
        }
    }
    true
}

/// `root.field.field...` as `(root, fields)`. Strictly iterative.
fn as_place(mut e: &Expr) -> Option<(&str, Vec<&str>)> {
    let mut fields = Vec::new();
    loop {
        match &e.kind {
            ExprKind::Ident(name) => {
                fields.reverse();
                return Some((name, fields));
            }
            ExprKind::FieldAccess { base, field } => {
                fields.push(field.as_str());
                e = base;
            }
            _ => return None,
        }
    }
}

impl Drop for TExpr {
    fn drop(&mut self) {
        let mut stack: Vec<TExprKind> = Vec::new();
        let root = std::mem::replace(&mut self.kind, TExprKind::Error);
        stack.push(root);
        while let Some(kind) = stack.pop() {
            match kind {
                TExprKind::Field { mut base, .. }
                | TExprKind::Unary { expr: mut base, .. }
                | TExprKind::NeverTo(mut base) => {
                    stack.push(std::mem::replace(&mut base.kind, TExprKind::Error));
                }
                TExprKind::Binary { mut lhs, mut rhs, .. } => {
                    stack.push(std::mem::replace(&mut lhs.kind, TExprKind::Error));
                    stack.push(std::mem::replace(&mut rhs.kind, TExprKind::Error));
                }
                TExprKind::Call { mut args, .. } => {
                    for a in &mut args {
                        stack.push(std::mem::replace(&mut a.expr.kind, TExprKind::Error));
                    }
                }
                TExprKind::Print {
                    mut receiver,
                    mut arg,
                    ..
                } => {
                    if let Some(mut r) = receiver.take() {
                        stack.push(std::mem::replace(&mut r.kind, TExprKind::Error));
                    }
                    stack.push(std::mem::replace(&mut arg.kind, TExprKind::Error));
                }
                TExprKind::FsReadOnly { mut fs, mut prefix } => {
                    stack.push(std::mem::replace(&mut fs.kind, TExprKind::Error));
                    stack.push(std::mem::replace(&mut prefix.kind, TExprKind::Error));
                }
                TExprKind::FsExists { mut fs, mut path } => {
                    stack.push(std::mem::replace(&mut fs.kind, TExprKind::Error));
                    stack.push(std::mem::replace(&mut path.kind, TExprKind::Error));
                }
                TExprKind::FsWriteText {
                    mut fs,
                    mut path,
                    mut data,
                } => {
                    stack.push(std::mem::replace(&mut fs.kind, TExprKind::Error));
                    stack.push(std::mem::replace(&mut path.kind, TExprKind::Error));
                    stack.push(std::mem::replace(&mut data.kind, TExprKind::Error));
                }
                TExprKind::StructLit(mut fields) => {
                    for (_, e) in &mut fields {
                        stack.push(std::mem::replace(&mut e.kind, TExprKind::Error));
                    }
                }
                TExprKind::If {
                    mut cond,
                    mut then_branch,
                    mut else_branch,
                } => {
                    stack.push(std::mem::replace(&mut cond.kind, TExprKind::Error));
                    stack.push(std::mem::replace(&mut then_branch.kind, TExprKind::Error));
                    if let Some(mut e) = else_branch.take() {
                        stack.push(std::mem::replace(&mut e.kind, TExprKind::Error));
                    }
                }
                TExprKind::Block(mut b) => {
                    drain_tblock_exprs(&mut b, &mut stack);
                }
                TExprKind::Int(_)
                | TExprKind::Bool(_)
                | TExprKind::Str(_)
                | TExprKind::Unit
                | TExprKind::Local(_)
                | TExprKind::Error => {}
            }
        }
    }
}

fn drain_tblock_exprs(block: &mut TBlock, stack: &mut Vec<TExprKind>) {
    if let Some(mut tail) = block.tail.take() {
        stack.push(std::mem::replace(&mut tail.kind, TExprKind::Error));
    }
    for stmt in block.stmts.drain(..) {
        match stmt {
            TStmt::Let { mut value, .. }
            | TStmt::Assert(mut value)
            | TStmt::Expr(mut value) => {
                stack.push(std::mem::replace(&mut value.kind, TExprKind::Error));
            }
            TStmt::Assign {
                mut target,
                mut value,
                ..
            } => {
                stack.push(std::mem::replace(&mut target.kind, TExprKind::Error));
                stack.push(std::mem::replace(&mut value.kind, TExprKind::Error));
            }
            TStmt::Return(Some(mut value)) => {
                stack.push(std::mem::replace(&mut value.kind, TExprKind::Error));
            }
            TStmt::While { mut cond, mut body } => {
                stack.push(std::mem::replace(&mut cond.kind, TExprKind::Error));
                stack.push(std::mem::replace(&mut body.kind, TExprKind::Error));
            }
            TStmt::For {
                mut start,
                mut end,
                mut body,
                ..
            } => {
                stack.push(std::mem::replace(&mut start.kind, TExprKind::Error));
                stack.push(std::mem::replace(&mut end.kind, TExprKind::Error));
                stack.push(std::mem::replace(&mut body.kind, TExprKind::Error));
            }
            TStmt::Loop { mut body } => {
                stack.push(std::mem::replace(&mut body.kind, TExprKind::Error));
            }
            TStmt::Return(None) | TStmt::Break | TStmt::Continue => {}
        }
    }
}

fn op_symbol(op: BinOp) -> &'static str {
    match op {
        BinOp::Add => "+",
        BinOp::Sub => "-",
        BinOp::Mul => "*",
        BinOp::Div => "/",
        BinOp::Mod => "%",
        BinOp::Eq => "==",
        BinOp::Ne => "!=",
        BinOp::Lt => "<",
        BinOp::Le => "<=",
        BinOp::Gt => ">",
        BinOp::Ge => ">=",
        BinOp::And => "&&",
        BinOp::Or => "||",
        BinOp::BitAnd => "&",
        BinOp::BitOr => "|",
        BinOp::BitXor => "^",
        BinOp::Shl => "<<",
        BinOp::Shr => ">>",
    }
}
