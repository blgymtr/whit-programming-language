# Whit (v0.1 — M1)

A zero-install, single-binary systems programming language focused on tiny native output, memory safety without GC or lifetime annotations, attenuable capabilities, and deterministic verification.

## M1 (V0.1) Capabilities

- **Zero external toolchain on Windows x64:** `whit build` directly emits standards-compliant Windows PE32+ `.exe` binaries (`kernel32.dll` IAT, ASLR/DEP, `.pdata`, UTF-8 manifest) with no Clang, GCC, Visual Studio, or Windows SDK required.
- **Tiny footprint:** Compiler `< 5 MB` (zero external Rust crates, `+crt-static`), Hello World `.exe` `< 10 KB`.
- **Shared Typed SSA/CFG IR + Reference Interpreter:** `whit run --engine interp` and `whit run --engine native` execute the exact same IR semantics and are differentially tested against each other.
- **Conservative Value-Semantics Ownership:** Immutable-by-default bindings (`let` / `let mut`), explicit call-site `mut` / `move`, move-only structs by default (`@copy` opt-in), zero GC, zero `'a` lifetime annotations.
- **Attenuable Capabilities (Day 1):** `Stdio`, `Fs`, and narrowed `FsRead` via `fs.read_only("prefix")` enforced both at compile time and runtime. In M1, `needs { ... }` accepts only `Stdio`; `Fs` is always an explicit parameter.
- **Structured Diagnostics:** Human-readable and `--json` diagnostics with fix suggestions.

## Quick Start

```sh
cargo build --release
.\target\release\whit.exe build examples\hello.whit -o hello.exe
.\hello.exe
.\target\release\whit.exe run examples\hello.whit
.\target\release\whit.exe test examples\hello.whit
```

## M1 Limitations

- Windows x64 is the only host and target.
- `FsRead` scope checks are textual: they reject `..`, `:`, a leading `\` or `/`, and an empty prefix (exit code `103`), but do not stop an escape through a symlink or junction under the prefix.
- Paths longer than 260 UTF-16 units (including the terminating NUL) or containing a NUL byte are not supported: `exists` and `write_text` return `false`.
- The process exit code is the low 32 bits of the `i64` returned by `main`.

See [SPEC.md](SPEC.md) for the complete M1 language specification.
