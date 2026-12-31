//! Abstract Syntax Tree for Whit M1 (v0.1).

use crate::span::Span;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Program {
    pub items: Vec<Item>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Item {
    Struct(StructDecl),
    Fn(FnDecl),
    Test(TestDecl),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StructDecl {
    pub name: String,
    pub is_copy: bool,
    pub fields: Vec<FieldDecl>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldDecl {
    pub name: String,
    pub ty: TypeExpr,
    pub span: Span,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParamMode {
    Borrow,
    Mut,
    Move,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Param {
    pub name: String,
    pub mode: ParamMode,
    pub ty: TypeExpr,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FnDecl {
    pub name: String,
    pub params: Vec<Param>,
    pub ret_ty: Option<TypeExpr>,
    pub needs: Vec<(String, Span)>,
    pub body: Block,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestDecl {
    pub name: String,
    pub body: Block,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypeExpr {
    /// Type name as written, except that `()` is stored as `unit`.
    pub name: String,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    pub stmts: Vec<Stmt>,
    /// Final expression not followed by `;`: the block's value.
    pub tail_expr: Option<Box<Expr>>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stmt {
    Let {
        name: String,
        mutable: bool,
        ty: Option<TypeExpr>,
        value: Expr,
        span: Span,
    },
    Assign {
        target: LValue,
        op: AssignOp,
        value: Expr,
        span: Span,
    },
    Return {
        value: Option<Expr>,
        span: Span,
    },
    While {
        cond: Expr,
        body: Block,
        span: Span,
    },
    For {
        var: String,
        start: Expr,
        end: Expr,
        body: Block,
        span: Span,
    },
    Loop {
        body: Block,
        span: Span,
    },
    Break {
        span: Span,
    },
    Continue {
        span: Span,
    },
    Assert {
        cond: Expr,
        span: Span,
    },
    Expr {
        expr: Expr,
        span: Span,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LValue {
    pub root: String,
    pub fields: Vec<String>,
    pub span: Span,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssignOp {
    Assign,
    AddAssign,
    SubAssign,
    MulAssign,
    DivAssign,
    ModAssign,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    And,
    Or,
    BitAnd,
    BitOr,
    BitXor,
    Shl,
    Shr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnaryOp {
    Neg,
    Not,
    BitNot,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallArg {
    pub mode: ParamMode,
    pub expr: Expr,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expr {
    pub kind: ExprKind,
    pub span: Span,
}

impl Expr {
    pub const fn new(kind: ExprKind, span: Span) -> Self {
        Self { kind, span }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExprKind {
    /// Unsigned magnitude. For `i64`, `2^63` is only valid as the direct operand of `UnaryOp::Neg`;
    /// `sema` checks this.
    IntLit(u64),
    BoolLit(bool),
    StrLit(String),
    UnitLit,
    Ident(String),
    Unary {
        op: UnaryOp,
        expr: Box<Expr>,
    },
    Binary {
        op: BinOp,
        lhs: Box<Expr>,
        rhs: Box<Expr>,
    },
    Call {
        callee: String,
        args: Vec<CallArg>,
    },
    MethodCall {
        receiver: Box<Expr>,
        method: String,
        args: Vec<CallArg>,
    },
    FieldAccess {
        base: Box<Expr>,
        field: String,
    },
    StructLit {
        name: String,
        fields: Vec<(String, Expr, Span)>,
    },
    If {
        cond: Box<Expr>,
        then_branch: Block,
        else_branch: Option<ElseBranch>,
    },
    Block(Block),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ElseBranch {
    Block(Block),
    ElseIf(Box<Expr>),
}

impl Drop for Expr {
    fn drop(&mut self) {
        // Iteratively drain deep expression trees (e.g., 5,000-term binary chains)
        // so dropping an AST never overflows the thread stack.
        let mut stack: Vec<ExprKind> = Vec::new();
        let root = std::mem::replace(&mut self.kind, ExprKind::UnitLit);
        stack.push(root);
        while let Some(kind) = stack.pop() {
            match kind {
                ExprKind::Unary { mut expr, .. } => {
                    stack.push(std::mem::replace(&mut expr.kind, ExprKind::UnitLit));
                }
                ExprKind::Binary { mut lhs, mut rhs, .. } => {
                    stack.push(std::mem::replace(&mut lhs.kind, ExprKind::UnitLit));
                    stack.push(std::mem::replace(&mut rhs.kind, ExprKind::UnitLit));
                }
                ExprKind::Call { mut args, .. } => {
                    for arg in &mut args {
                        stack.push(std::mem::replace(&mut arg.expr.kind, ExprKind::UnitLit));
                    }
                }
                ExprKind::MethodCall { mut receiver, mut args, .. } => {
                    stack.push(std::mem::replace(&mut receiver.kind, ExprKind::UnitLit));
                    for arg in &mut args {
                        stack.push(std::mem::replace(&mut arg.expr.kind, ExprKind::UnitLit));
                    }
                }
                ExprKind::FieldAccess { mut base, .. } => {
                    stack.push(std::mem::replace(&mut base.kind, ExprKind::UnitLit));
                }
                ExprKind::StructLit { mut fields, .. } => {
                    for (_, expr, _) in &mut fields {
                        stack.push(std::mem::replace(&mut expr.kind, ExprKind::UnitLit));
                    }
                }
                ExprKind::If {
                    mut cond,
                    mut then_branch,
                    mut else_branch,
                } => {
                    stack.push(std::mem::replace(&mut cond.kind, ExprKind::UnitLit));
                    drain_block_exprs(&mut then_branch, &mut stack);
                    if let Some(eb) = else_branch.take() {
                        match eb {
                            ElseBranch::Block(mut b) => drain_block_exprs(&mut b, &mut stack),
                            ElseBranch::ElseIf(mut e) => {
                                stack.push(std::mem::replace(&mut e.kind, ExprKind::UnitLit));
                            }
                        }
                    }
                }
                ExprKind::Block(mut b) => {
                    drain_block_exprs(&mut b, &mut stack);
                }
                ExprKind::IntLit(_)
                | ExprKind::BoolLit(_)
                | ExprKind::StrLit(_)
                | ExprKind::UnitLit
                | ExprKind::Ident(_) => {}
            }
        }
    }
}

fn drain_block_exprs(block: &mut Block, stack: &mut Vec<ExprKind>) {
    if let Some(mut tail) = block.tail_expr.take() {
        stack.push(std::mem::replace(&mut tail.kind, ExprKind::UnitLit));
    }
    for stmt in block.stmts.drain(..) {
        match stmt {
            Stmt::Let { mut value, .. } | Stmt::Assert { cond: mut value, .. } | Stmt::Expr { expr: mut value, .. } => {
                stack.push(std::mem::replace(&mut value.kind, ExprKind::UnitLit));
            }
            Stmt::Assign { mut value, .. } => {
                stack.push(std::mem::replace(&mut value.kind, ExprKind::UnitLit));
            }
            Stmt::Return { value: Some(mut value), .. } => {
                stack.push(std::mem::replace(&mut value.kind, ExprKind::UnitLit));
            }
            Stmt::While { mut cond, mut body, .. } => {
                stack.push(std::mem::replace(&mut cond.kind, ExprKind::UnitLit));
                drain_block_exprs(&mut body, stack);
            }
            Stmt::For { mut start, mut end, mut body, .. } => {
                stack.push(std::mem::replace(&mut start.kind, ExprKind::UnitLit));
                stack.push(std::mem::replace(&mut end.kind, ExprKind::UnitLit));
                drain_block_exprs(&mut body, stack);
            }
            Stmt::Loop { mut body, .. } => {
                drain_block_exprs(&mut body, stack);
            }
            Stmt::Return { value: None, .. } | Stmt::Break { .. } | Stmt::Continue { .. } => {}
        }
    }
}
