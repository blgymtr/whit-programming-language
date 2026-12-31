# Whit Language Specification — M1 (v0.1)

This specification is the single source of truth for the Whit v0.1 compiler (`lexer`, `parser`, `sema`, `lower`, `verify`, `interp`, `x64`, `pe`, `cli`). The IR-level contract lives in `src/ir.rs`. The M1 host and target is Windows x64.

---

## 1. Lexical & Syntactic Rules

- UTF-8 source files with extension `.whit`. A leading BOM is ignored; `\r\n` counts as one newline.
- Comments: `// line comment` and `/* block comment */` (not nested).
- Identifiers: `[A-Za-z_][A-Za-z0-9_]*`.
- Integer literals: decimal (`0`, `42`, `1_000`) or hex (`0xff`, `0x10_00`), at most `2^64 - 1`. Default type `i64`; coerces to `u64` when typed.
  - An `i64` literal is at most `2^63 - 1`. The literal `2^63` is an `i64` only as the direct operand of unary `-` (this is how `i64::MIN` is written).
- Boolean literals: `true`, `false`.
- String literals: `"..."` with escapes `\n`, `\r`, `\t`, `\\`, `\"`, `\0`.
- Keywords: `fn`, `struct`, `let`, `mut`, `move`, `if`, `else`, `while`, `for`, `in`, `loop`, `break`, `continue`, `return`, `true`, `false`, `needs`, `test`, `assert`.
- Attributes: `@copy` (allowed before `struct`).

### Grammar

```text
Program     := Item*
Item        := StructDecl | FnDecl | TestDecl
StructDecl  := ("@copy")? "struct" Ident "{" (Field ("," Field)* ","?)? "}"
Field       := Ident ":" TypeExpr
FnDecl      := "fn" Ident "(" ParamList? ")" ("->" TypeExpr)? NeedsClause? Block
ParamList   := Param ("," Param)* ","?
Param       := ("mut" | "move")? Ident ":" TypeExpr
NeedsClause := "needs" "{" Ident ("," Ident)* ","? "}"
TestDecl    := "test" StringLit Block

TypeExpr    := "i64" | "u64" | "bool" | "str" | "unit" | "()" | "Stdio" | "Fs" | "FsRead" | Ident
Block       := "{" Stmt* Expr? "}"
Stmt        := LetStmt | ReturnStmt | WhileStmt | ForStmt | LoopStmt | BreakStmt
             | ContinueStmt | AssertStmt | AssignStmt | ExprStmt
LetStmt     := "let" "mut"? Ident (":" TypeExpr)? "=" Expr
ReturnStmt  := "return" Expr?
WhileStmt   := "while" Expr Block
ForStmt     := "for" Ident "in" Expr ".." Expr Block
LoopStmt    := "loop" Block
BreakStmt   := "break"
ContinueStmt:= "continue"
AssertStmt  := "assert" Expr
AssignStmt  := LValue ("=" | "+=" | "-=" | "*=" | "/=" | "%=") Expr
LValue      := Ident ("." Ident)*
```

### Grammar Rules

- **Block value:** a final `Expr` with no `;` after it is the block's value (newlines before `}` do not matter). With a trailing `;` it is a statement and the block's value is `()`.
- **Unit:** `()` is a primary expression. The type `()` is recorded in the AST as `unit`.
- **Struct literals in headers:** an unparenthesized `Name { ... }` is not allowed in the header of `if`, `while` or `for`, so `if x { }` always reads `x` as the condition. Write `if (P { a: 1 }).a == 1 { }`.
- **`assert`:** always parsed as `assert Expr`. `assert(a) == b` therefore means `assert ((a) == b)`.
- **Newlines:** a newline or `;` ends a statement; the last statement before `}` needs neither. Newlines are skipped:
  - after a binary or assignment operator, after `,` and after `(`;
  - anywhere between the brackets of a parenthesized expression, an argument or parameter list, a struct declaration, a struct literal or a `needs` list (a block nested inside one uses the normal rules again);
  - between a `}` and a following `else`.
  - Otherwise a line starting with an operator or `.` does not continue the previous line. A block's `{` is on the same line as its header.

### Expressions (Precedence Low → High)

1. `||` (short-circuit logical OR)
2. `&&` (short-circuit logical AND)
3. `==`, `!=`, `<`, `<=`, `>`, `>=` (non-associative: `a < b < c` is an error)
4. `|` (bitwise OR)
5. `^` (bitwise XOR)
6. `&` (bitwise AND)
7. `<<`, `>>` (shifts; shift count masked with `& 63`)
8. `+`, `-` (wrapping 64-bit)
9. `*`, `/`, `%` (`*` wrapping 64-bit; `/` and `%` trap on `0` or signed `i64::MIN / -1`)
10. Unary: `-`, `!`, `~`
11. Postfix: `expr.field`, `expr.method(args...)`, `fn_name(args...)`
12. Primary: literals, `()`, `Ident`, `StructName { f: e, ... }`, `(expr)`, `if cond { ... } else { ... }` (expression or statement)

Call arguments may be prefixed with `mut` or `move`: `bump(mut x)`, `consume(move box_val)`.

Operand types: arithmetic, bitwise and ordering operators take two operands of the same integer type (a shift count may be either integer type). `==` and `!=` also accept `bool`. `!`, `&&`, `||` take `bool`; unary `-` takes `i64`; `~` takes either integer type. `str` and structs are not comparable in M1.

---

## 2. Type System, Ownership & Capabilities

### Types & Sizes
- `i64`, `u64`, `bool`: 8 bytes (copyable).
- `unit` / `()`: 0 bytes (copyable). Not allowed as a parameter or field type.
- `str`: 16 bytes `(ptr: u64, len: u64)` (static immutable UTF-8 slice in M1; copyable).
- `Stdio`: 8 bytes opaque capability handle (copyable).
- `Fs`, `FsRead`: 16 bytes `(prefix_ptr: u64, prefix_len: u64)` capability handles (copyable; authority can only be narrowed, never widened).
- `struct S`: flat 8-byte-aligned sum of its fields in declaration order. An empty struct occupies 8 bytes. Move-only (affine) by default; `@copy` opts into implicit copying.
- Built-in type names are reserved. Declaring a struct with one of these names, or writing a literal such as `Fs { ... }`, is `E0303`.

### Conservative Value-Semantics Ownership (V0.1)
1. `let x = ...` is immutable (`E0207 assign_to_immutable`); `let mut x = ...` is mutable.
2. Parameters default to read-only borrow (`x: T`): cannot mutate (`E0201 cannot_mutate_immutable_borrow`) or move out (`E0202 moved_read_param`).
3. `mut x: T` requires `mut` at the call site (`E0203 missing_mut_at_call`) and a mutable lvalue (`E0204 immutable_mut_arg`).
4. If a local root is passed `mut` anywhere in a call's arguments, that root may not appear anywhere else in the same call (`E0205 aliased_call_arguments`). Nested arguments count: `f(x, g(mut x))` is rejected for every type.
5. Passing a non-`@copy` struct to a `move` param or assigning it to another variable moves it; subsequent use before reassignment is rejected (`E0206 use_after_move`).
6. Moving a non-`@copy` field out of a struct is rejected (`E0208 partial_move`).
7. No references stored inside structs and no borrows returned from functions (eliminates all escaping lifetimes in V0.1).

### Capabilities (First-Class & Attenuable)
- `main` returns nothing or `i64`. Its parameters may only be `Stdio` and/or `Fs`, and it may declare `needs { Stdio }`: `fn main()`, `fn main() needs { Stdio }`, `fn main(io: Stdio, fs: Fs) -> i64`.
- **`needs` accepts only `Stdio` in M1**; any other name is `E0304`. `Fs` and `FsRead` are always explicit parameters.
- `needs { Stdio }` is a compile-time check with no hidden argument. Bare built-ins, and functions that declare `needs { Stdio }`, can only be called from a function that also declares it (`E0302 missing_capability`).
- Builtin methods on `Stdio` (or bare functions under `needs { Stdio }`):
  - `print(s: str)`, `println(s: str)`, `eprintln(s: str)`
  - `print_i64(n: i64)`, `println_i64(n: i64)`, `print_u64(n: u64)`, `println_u64(n: u64)`, `print_bool(b: bool)`
- Builtin methods on `Fs`:
  - `read_only(prefix: str) -> FsRead` (narrows authority to read-only under `prefix`; an empty prefix traps `103`)
  - `exists(path: str) -> bool`
  - `write_text(path: str, data: str) -> bool`
- Builtin methods on `FsRead`:
  - `exists(path: str) -> bool`
  - (`write_text` is a **compile error** `E0301 capability_denied`!)

### File System Rule
`Fs` received by `main` is the root authority and has an empty prefix; every `FsRead` has a non-empty one. `interp` and native code apply these steps in this order, on UTF-8 bytes:

1. **Scope:** if the prefix is non-empty and `path` contains the substring `..`, starts with `\` or `/`, or contains `:`, trap `103` (`capability_scope_violation`).
2. **Full path:** `prefix + "\" + path` if the prefix is non-empty, otherwise `path`.
3. **Representable:** if the full path contains a NUL byte, or needs more than 260 UTF-16 units including the terminating NUL, the result is `false`.
4. **`exists`:** `GetFileAttributesW` succeeds. Files and directories both count.
5. **`write_text`:** `CreateFileW` (`GENERIC_WRITE`, `FILE_SHARE_READ`, `CREATE_ALWAYS`, `FILE_ATTRIBUTE_NORMAL`), then `WriteFile` until all bytes are written. Any failure gives `false`.

Relative paths resolve against the process working directory. **M1 limitation:** the scope check is textual. It does not stop an escape through a symlink or junction located under the prefix.

---

## 3. Defined Semantics & Trap Codes (IR Contract)

Every backend (`interp`, `x64/PE`, future `WASM32`/`C11`) MUST match these exact rules:
- Evaluation order: strictly left-to-right. Struct literal fields are evaluated in source order.
- `a op= b` reads `a` first, then evaluates `b`, then stores.
- `for i in a..b` evaluates `a` then `b` once and covers `a <= i < b`; `i` is immutable. `continue` still advances `i`.
- Integer `+`, `-`, `*`: 64-bit two's-complement wrapping.
- Shifts `<<`, `>>`: shift count masked by `63`; `>>` is arithmetic for `i64`, logical for `u64`.
- Division `/` and remainder `%`:
  - Trap code `101` on divisor `== 0`.
  - Trap code `101` on signed `i64::MIN / -1` and `i64::MIN % -1`.
- `assert false`: trap code `102`.
- Capability scope violation or empty `read_only` prefix: trap code `103`.
- A trap ends the process with the trap code as exit code. Output written before it is kept; the trap itself prints nothing.
- Printing emits the exact raw bytes in chronological order across stdout and stderr; the newline is a single `\n`.

### Exit Codes
- `main` returning `unit` exits with `0`. Returning `i64` exits with the **low 32 bits** of the value, in both engines.
- Call-stack exhaustion exits with `0xC00000FD`. The depth at which it happens is not part of the engine equivalence contract.
- `whit run` returns the program's exit code unchanged. Otherwise `whit` returns `0` on success, `1` on a compile error or failed test, and `2` on a usage error.

### Test Blocks
- `test "name" { ... }` lowers to an IR function with `is_test = true`, no parameters and return type `Unit`. It has no capabilities, so bare built-ins inside it are `E0302`.
- A test passes if it finishes without a trap. Each test runs in isolation.
- Native tests are built by setting the module's `entry` to the test's `FuncId`. Test code never reaches `whit build` output.

---

## 4. Diagnostic Codes

| Range | Owner |
|---|---|
| `E0001`–`E0049` | lexer |
| `E0050`–`E0099` | parser |
| `E01xx` | names and types |
| `E0201`–`E0208` | ownership |
| `E0301`–`E0304` | capabilities |
| `E04xx` | CLI (files, missing `main`) |
| `E0900` | internal error (IR rejected by `verify`) |

| Code | Name |
|---|---|
| `E0095` | `nesting_depth_exceeded` |
| `E0101` | `unknown_variable` |
| `E0102` | `unknown_function` |
| `E0103` | `unknown_type` |
| `E0104` | `duplicate_definition` |
| `E0105` | `type_mismatch` |
| `E0106` | `wrong_arity` |
| `E0107` | `unknown_field` |
| `E0108` | `unknown_method` |
| `E0109` | `invalid_struct_fields` |
| `E0110` | `integer_literal_out_of_range` |
| `E0111` | `invalid_operand_type` |
| `E0112` | `loop_control_outside_loop` |
| `E0113` | `missing_return_value` |
| `E0114` | `unit_param_or_field` |
| `E0115` | `invalid_main_signature` |
| `E0116` | `unexpected_arg_mode` |
| `E0117` | `copy_struct_with_non_copy_field` |
| `E0118` | `recursive_struct` |
| `E0119` | `reserved_builtin_fn_name` |
| `E0120` | `struct_too_large` |
| `E0121` | `expression_nesting_depth_exceeded` |
| `E0201` | `cannot_mutate_immutable_borrow` |
| `E0202` | `moved_read_param` |
| `E0203` | `missing_mut_at_call` |
| `E0204` | `immutable_mut_arg` |
| `E0205` | `aliased_call_arguments` |
| `E0206` | `use_after_move` |
| `E0207` | `assign_to_immutable` |
| `E0208` | `partial_move` |
| `E0301` | `capability_denied` |
| `E0302` | `missing_capability` |
| `E0303` | `reserved_type_name` |
| `E0304` | `unsupported_needs` |
| `E0401` | `missing_main` |
| `E0402` | `io_read_error` |
| `E0403` | `io_write_error` |
| `E0404` | `process_exec_error` |
| `E0405` | `output_overwrites_input` |
