//! Command-line interface for the Whit M1 (v0.1) compiler.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::ir::{
    BlockId, EffectOp, FuncId, IrBlock, IrFunc, IrInst, IrModule, IrTerm, Reg, ScalarTy,
};
use crate::span::{Diagnostic, SourceFile, Span, json_escape};

const VERSION: &str = env!("CARGO_PKG_VERSION");

const HELP_TEXT: &str = "\
whit 0.1.0 — Whit programming language compiler

Usage:
  whit check <file> [--json]
  whit build <file> [-o <out.exe>] [--json]
  whit run <file> [--engine interp|native] [--json]
  whit test <file> [--engine interp|native] [--json]
  whit ir <file> [--json]
  whit --version | -V
  whit --help | -h
";

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Engine {
    Interp,
    Native,
}

impl Engine {
    fn parse(s: &str) -> Option<Self> {
        match s {
            "interp" => Some(Self::Interp),
            "native" => Some(Self::Native),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Interp => "interp",
            Self::Native => "native",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Subcmd {
    Check,
    Build,
    Run,
    Test,
    Ir,
}

/// Resolve a short-path-friendly temporary root shared by `TempExe` and `TempFlag`.
fn resolve_run_temp_root() -> PathBuf {
    let raw_dir = std::env::temp_dir();
    let s = raw_dir.to_string_lossy();
    if s.encode_utf16().count() > 180 || s.starts_with(r"\\?\") {
        #[cfg(windows)]
        {
            if let Some(short) = try_short_windows_path(&raw_dir) {
                let ps = short.to_string_lossy();
                if !ps.starts_with(r"\\?\") && ps.encode_utf16().count() <= 180 {
                    return short;
                }
            }
        }
    }
    raw_dir
}

/// RAII guard for a unique temporary `.exe` file in `resolve_run_temp_root()`.
/// Guarantees deletion on drop across all normal and early-return paths.
struct TempExe {
    path: PathBuf,
}

impl TempExe {
    fn create(bytes: &[u8]) -> io::Result<Self> {
        let pid = std::process::id();
        let dir = resolve_run_temp_root();
        loop {
            let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = dir.join(format!("whit_run_{pid}_{seq}.exe"));
            match OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(mut file) => {
                    let guard = Self { path };
                    let write_res = (|| {
                        file.write_all(bytes)?;
                        file.flush()
                    })();
                    // Close file handle before returning or unlinking on Windows.
                    drop(file);
                    write_res?;
                    return Ok(guard);
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
    }
}

impl Drop for TempExe {
    fn drop(&mut self) {
        for attempt in 0..5 {
            match fs::remove_file(&self.path) {
                Ok(()) => break,
                Err(e) if e.kind() == io::ErrorKind::NotFound => break,
                Err(_) if attempt < 4 => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    }
}

/// Run the command line. `args[0]` is the program name, as in `std::env::args`.
///
/// Returns the process exit code (SPEC "Exit Codes"); a `u32` program exit code is cast to `i32`
/// bit for bit.
pub fn run_cli(args: &[String]) -> i32 {
    if args.len() < 2 {
        return usage_error("missing command", args);
    }

    match args[1].as_str() {
        "--version" | "-V" => {
            if args.len() != 2 {
                return usage_error("unexpected arguments after --version", args);
            }
            println!("whit {VERSION}");
            return 0;
        }
        "--help" | "-h" => {
            if args.len() != 2 {
                return usage_error("unexpected arguments after --help", args);
            }
            print!("{HELP_TEXT}");
            return 0;
        }
        _ => {}
    }

    let subcmd = match args[1].as_str() {
        "check" => Subcmd::Check,
        "build" => Subcmd::Build,
        "run" => Subcmd::Run,
        "test" => Subcmd::Test,
        "ir" => Subcmd::Ir,
        other if other.starts_with('-') => {
            return usage_error(&format!("unknown option `{other}`"), args);
        }
        other => {
            return usage_error(&format!("unknown command `{other}`"), args);
        }
    };

    let mut file: Option<String> = None;
    let mut json = false;
    let mut output: Option<String> = None;
    let mut engine = Engine::Interp;

    let mut i = 2;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "--help" | "-h" => {
                print!("{HELP_TEXT}");
                return 0;
            }
            "--json" => {
                json = true;
                i += 1;
            }
            "-o" if subcmd == Subcmd::Build => {
                if i + 1 >= args.len() {
                    return usage_error("missing output path after `-o`", args);
                }
                let val = &args[i + 1];
                if val.is_empty() {
                    return usage_error("output path after `-o` cannot be empty", args);
                }
                output = Some(val.clone());
                i += 2;
            }
            _ if subcmd == Subcmd::Build && arg.starts_with("-o=") => {
                let val = &arg["-o=".len()..];
                if val.is_empty() {
                    return usage_error("output path after `-o=` cannot be empty", args);
                }
                output = Some(val.to_string());
                i += 1;
            }
            "--engine" if matches!(subcmd, Subcmd::Run | Subcmd::Test) => {
                if i + 1 >= args.len() {
                    return usage_error("missing engine name after `--engine` (expected `interp` or `native`)", args);
                }
                let val = &args[i + 1];
                let Some(parsed) = Engine::parse(val) else {
                    return usage_error(
                        &format!("invalid engine `{val}` (expected `interp` or `native`)"),
                        args,
                    );
                };
                engine = parsed;
                i += 2;
            }
            _ if matches!(subcmd, Subcmd::Run | Subcmd::Test) && arg.starts_with("--engine=") => {
                let val = &arg["--engine=".len()..];
                let Some(parsed) = Engine::parse(val) else {
                    return usage_error(
                        &format!("invalid engine `{val}` (expected `interp` or `native`)"),
                        args,
                    );
                };
                engine = parsed;
                i += 1;
            }
            _ if arg.starts_with('-') => {
                return usage_error(&format!("unknown or unsupported option `{arg}`"), args);
            }
            _ => {
                if file.is_some() {
                    return usage_error(&format!("unexpected extra argument `{arg}`"), args);
                }
                file = Some(arg.to_string());
                i += 1;
            }
        }
    }

    let Some(file_path) = file else {
        return usage_error("missing `<file>` argument", args);
    };

    let source = match fs::read_to_string(&file_path) {
        Ok(s) => s,
        Err(err) => {
            let sf = SourceFile::new(&file_path, "");
            let diag = Diagnostic::error(
                "E0402",
                format!("failed to read `{file_path}`: {err}"),
                Span::dummy(),
            );
            emit_diagnostics(&sf, &[diag], json);
            return 1;
        }
    };

    let sf = SourceFile::new(&file_path, source);
    let module = match crate::compile_to_ir(&sf.src) {
        Ok(m) => m,
        Err(diags) => {
            emit_diagnostics(&sf, &diags, json);
            return 1;
        }
    };

    match subcmd {
        Subcmd::Check => cmd_check(json),
        Subcmd::Ir => cmd_ir(&module, json),
        Subcmd::Build => cmd_build(&sf, &file_path, output.as_deref(), &module, json),
        Subcmd::Run => cmd_run(&sf, &module, engine, json),
        Subcmd::Test => cmd_test(&sf, &module, engine, json),
    }
}

fn usage_error(msg: &str, raw_args: &[String]) -> i32 {
    let wants_json = raw_args.iter().skip(1).any(|a| a == "--json");
    if wants_json {
        println!(
            "{{\"ok\":false,\"diagnostics\":[{{\"code\":\"E0400\",\"severity\":\"error\",\"message\":\"{}\",\"file\":\"\",\"line\":0,\"col\":0,\"end_line\":0,\"end_col\":0}}]}}",
            json_escape(msg)
        );
    } else {
        eprintln!("error: {msg}\n\n{HELP_TEXT}");
    }
    2
}

fn emit_diagnostics(sf: &SourceFile, diags: &[Diagnostic], json: bool) {
    if json {
        println!("{}", sf.format_json_list(diags));
    } else {
        for d in diags {
            eprint!("{}", sf.format_human(d));
        }
    }
}

fn emit_single_error(sf: &SourceFile, code: &'static str, message: impl Into<String>, json: bool) -> i32 {
    let diag = Diagnostic::error(code, message, Span::dummy());
    emit_diagnostics(sf, &[diag], json);
    1
}

fn cmd_check(json: bool) -> i32 {
    if json {
        println!("{{\"ok\":true,\"diagnostics\":[]}}");
    }
    0
}

fn cmd_ir(module: &IrModule, json: bool) -> i32 {
    let ir_text = module.to_string();
    if json {
        println!("{{\"ok\":true,\"ir\":\"{}\"}}", json_escape(&ir_text));
    } else {
        print!("{ir_text}");
    }
    0
}

fn default_exe_path(input_file: &str) -> PathBuf {
    let p = Path::new(input_file);
    p.with_extension("exe")
}

fn same_file_path(input: &Path, output: &Path) -> bool {
    // 1. If both paths already exist, compare their canonicalized OS identities.
    if let (Ok(ca), Ok(cb)) = (fs::canonicalize(input), fs::canonicalize(output)) {
        #[cfg(windows)]
        {
            if ca.to_string_lossy().eq_ignore_ascii_case(&cb.to_string_lossy()) {
                return true;
            }
        }
        #[cfg(not(windows))]
        {
            if ca == cb {
                return true;
            }
        }
    }
    // 2. Fallback: compare normalized absolute path strings (handles non-existent output or
    // relative variants pointing at the exact same filename).
    let norm = |p: &Path| -> String {
        let abs = if p.is_absolute() {
            p.to_path_buf()
        } else {
            std::env::current_dir()
                .map(|cwd| cwd.join(p))
                .unwrap_or_else(|_| p.to_path_buf())
        };
        let s = abs.to_string_lossy().replace('/', "\\");
        #[cfg(windows)]
        {
            s.to_ascii_lowercase()
        }
        #[cfg(not(windows))]
        {
            s
        }
    };
    norm(input) == norm(output)
}

#[cfg(windows)]
fn atomic_write_file(out_path: &Path, bytes: &[u8]) -> io::Result<()> {
    unsafe extern "system" {
        fn MoveFileExW(existing: *const u16, new_name: *const u16, flags: u32) -> i32;
    }
    const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;

    let parent = out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let pid = std::process::id();
    let (mut file, tmp_path) = loop {
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let p = parent.join(format!(".whit_build_{pid}_{seq}.tmp"));
        match OpenOptions::new().write(true).create_new(true).open(&p) {
            Ok(f) => break (f, p),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    };
    let write_res = (|| {
        file.write_all(bytes)?;
        file.flush()
    })();
    drop(file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    let to_wide = |p: &Path| -> Vec<u16> {
        use std::os::windows::ffi::OsStrExt;
        let mut w: Vec<u16> = p.as_os_str().encode_wide().collect();
        w.push(0);
        w
    };
    let src_w = to_wide(&tmp_path);
    let dst_w = to_wide(out_path);
    let ok = unsafe { MoveFileExW(src_w.as_ptr(), dst_w.as_ptr(), MOVEFILE_REPLACE_EXISTING) };
    if ok == 0 {
        let err = io::Error::last_os_error();
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

#[cfg(not(windows))]
fn atomic_write_file(out_path: &Path, bytes: &[u8]) -> io::Result<()> {
    fs::write(out_path, bytes)
}

fn cmd_build(
    sf: &SourceFile,
    file_path: &str,
    output: Option<&str>,
    module: &IrModule,
    json: bool,
) -> i32 {
    if module.entry.is_none() {
        return emit_single_error(sf, "E0401", "no main function found", json);
    }

    let out_path = match output {
        Some(o) => PathBuf::from(o),
        None => default_exe_path(file_path),
    };

    if same_file_path(Path::new(file_path), &out_path) {
        return emit_single_error(
            sf,
            "E0405",
            format!(
                "output path `{}` would overwrite the input source file",
                out_path.display()
            ),
            json,
        );
    }

    let bytes = match crate::pe::emit_windows_exe(module) {
        Ok(b) => b,
        Err(msg) => {
            return emit_single_error(
                sf,
                "E0900",
                format!("internal codegen error: {msg}"),
                json,
            );
        }
    };

    if let Err(err) = atomic_write_file(&out_path, &bytes) {
        return emit_single_error(
            sf,
            "E0403",
            format!("failed to write `{}`: {err}", out_path.display()),
            json,
        );
    }

    if json {
        let out_str = out_path.to_string_lossy();
        println!(
            "{{\"ok\":true,\"output\":\"{}\",\"bytes\":{}}}",
            json_escape(&out_str),
            bytes.len()
        );
    }
    0
}

#[cfg(windows)]
fn try_short_windows_path(path: &Path) -> Option<PathBuf> {
    use std::ffi::OsString;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    unsafe extern "system" {
        fn GetShortPathNameW(long_path: *const u16, short_path: *mut u16, buf_len: u32) -> u32;
    }
    fn query(wide_in: &[u16]) -> Option<String> {
        let needed = unsafe { GetShortPathNameW(wide_in.as_ptr(), std::ptr::null_mut(), 0) };
        if needed == 0 {
            return None;
        }
        let mut buf = vec![0u16; needed as usize];
        let written = unsafe { GetShortPathNameW(wide_in.as_ptr(), buf.as_mut_ptr(), needed) };
        if written == 0 || written >= needed {
            return None;
        }
        buf.truncate(written as usize);
        OsString::from_wide(&buf).into_string().ok()
    }

    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    wide.push(0);
    let mut short = query(&wide);
    if short.is_none() {
        let raw = path.to_string_lossy();
        if !raw.starts_with(r"\\") && raw.len() >= 3 && raw.as_bytes()[1] == b':' {
            let prefixed = format!(r"\\?\{raw}");
            let mut wide_ext: Vec<u16> = prefixed.encode_utf16().collect();
            wide_ext.push(0);
            short = query(&wide_ext);
        }
    }
    let s = short?;
    let stripped = if let Some(rest) = s.strip_prefix(r"\\?\") {
        if rest.starts_with("UNC\\") {
            s.as_str()
        } else {
            rest
        }
    } else {
        s.as_str()
    };
    Some(PathBuf::from(stripped))
}

/// Dedicated trap code emitted ONLY if both primary and fallback sentinel writes fail inside
/// `whit run --engine native --json` wrapper (never emitted for standalone `whit build`).
const NATIVE_PROBE_WRITE_ERR: u32 = 0xE040_0403;

/// RAII guard for a private, exclusively created temporary directory holding primary (`ok.flag`)
/// and fallback (`alt.flag`) sentinels written with a unique nonce ONLY on normal return from
/// an `I64`-returning entry during `whit run --engine native --json`.
/// Never deletes pre-existing files or directories.
struct TempFlag {
    dir: PathBuf,
    path: PathBuf,
    alt_path: PathBuf,
    path_str: String,
    alt_path_str: String,
    nonce: String,
}

/// Three-state verification outcome for `whit run --engine native --json` sentinel probes.
enum SentinelState {
    /// Primary or fallback sentinel contained the exact unique run nonce.
    NormalReturn,
    /// Primary reservation remained readable and empty, and fallback sentinel was absent.
    ConfirmedTrap,
    /// Sentinel files could not be reliably read or contained unexpected state.
    Indeterminate(String),
}

impl TempFlag {
    fn create() -> Result<Self, String> {
        let pid = std::process::id();
        let root = resolve_run_temp_root();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);

        for _ in 0..1024 {
            let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let tag = nanos.wrapping_mul(0x9E37_79B9_7F4A_7C15).wrapping_add(seq);
            let dir = root.join(format!("wp_{pid}_{seq}_{:x}", tag & 0xFFFF_FFFF));
            match fs::create_dir(&dir) {
                Ok(()) => {}
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::AlreadyExists | io::ErrorKind::PermissionDenied
                    ) =>
                {
                    continue;
                }
                Err(e) => {
                    return Err(format!(
                        "failed to create sentinel directory `{}`: {e}",
                        dir.display()
                    ));
                }
            }

            let path = dir.join("ok.flag");
            let alt_path = dir.join("alt.flag");
            let (Some(path_str), Some(alt_path_str)) = (
                path.to_str().map(str::to_string),
                alt_path.to_str().map(str::to_string),
            ) else {
                let _ = fs::remove_dir_all(&dir);
                return Err("temporary sentinel directory path is not valid UTF-8".to_string());
            };
            if path_str.contains('\0')
                || alt_path_str.contains('\0')
                || path_str.encode_utf16().count() + 1 > 260
                || alt_path_str.encode_utf16().count() + 1 > 260
            {
                let _ = fs::remove_dir_all(&dir);
                return Err(format!(
                    "temporary sentinel path exceeds 260 UTF-16 unit limit (`{path_str}`)"
                ));
            }
            if let Err(e) = OpenOptions::new().write(true).create_new(true).open(&path) {
                let _ = fs::remove_dir_all(&dir);
                return Err(format!(
                    "failed to reserve sentinel file `{}`: {e}",
                    path.display()
                ));
            }
            let nonce = format!("WHIT_OK_{pid}_{seq}_{tag:016x}");
            return Ok(Self {
                dir,
                path,
                alt_path,
                path_str,
                alt_path_str,
                nonce,
            });
        }
        Err("exhausted unique sentinel directory attempts in temporary directory".to_string())
    }

    fn verify_state(&self) -> SentinelState {
        let want = self.nonce.as_bytes();
        let primary = fs::read(&self.path);
        if matches!(&primary, Ok(b) if b == want) {
            return SentinelState::NormalReturn;
        }
        let fallback = fs::read(&self.alt_path);
        if matches!(&fallback, Ok(b) if b == want) {
            return SentinelState::NormalReturn;
        }

        // A genuine trap in `old_entry` never reaches either sentinel write, so the primary
        // reservation must remain readable and empty AND the fallback sentinel must be absent.
        match (&primary, &fallback) {
            (Ok(b), Err(e)) if b.is_empty() && e.kind() == io::ErrorKind::NotFound => {
                SentinelState::ConfirmedTrap
            }
            (Err(e), _) => SentinelState::Indeterminate(format!(
                "failed to read primary native run sentinel `{}`: {e}",
                self.path.display()
            )),
            (_, Err(e)) if e.kind() != io::ErrorKind::NotFound => {
                SentinelState::Indeterminate(format!(
                    "failed to read fallback native run sentinel `{}`: {e}",
                    self.alt_path.display()
                ))
            }
            (Ok(b), _) if !b.is_empty() => SentinelState::Indeterminate(format!(
                "primary native run sentinel `{}` contained unexpected data",
                self.path.display()
            )),
            (_, Ok(_)) => SentinelState::Indeterminate(format!(
                "fallback native run sentinel `{}` contained unexpected data",
                self.alt_path.display()
            )),
            _ => SentinelState::Indeterminate(
                "native run trap sentinel could not be verified".to_string(),
            ),
        }
    }
}

impl Drop for TempFlag {
    fn drop(&mut self) {
        for attempt in 0..5 {
            let _ = fs::remove_file(&self.path);
            let _ = fs::remove_file(&self.alt_path);
            match fs::remove_dir_all(&self.dir) {
                Ok(()) => break,
                Err(e) if e.kind() == io::ErrorKind::NotFound => break,
                Err(_) if attempt < 4 => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    }
}

/// Wrap an `I64`-returning entry in a cloned `IrModule` so normal return writes `nonce` into the
/// primary sentinel file (falling back to `alt_path` if primary is locked; trapping with
/// `NATIVE_PROBE_WRITE_ERR` if both fail so sentinel write errors are never misclassified as
/// program traps). Standalone `whit build` is completely unaffected.
fn wrap_i64_entry_with_sentinel(
    module: &IrModule,
    sentinel_path: &str,
    alt_path: &str,
    nonce: &str,
) -> Option<IrModule> {
    let old_entry = module.entry?;
    let entry_fn = module.funcs.get(old_entry.0 as usize)?;
    if entry_fn.ret_ty != ScalarTy::I64 || !entry_fn.params.is_empty() {
        return None;
    }
    let mut wrapped = module.clone();
    let path_str = wrapped.intern_str(sentinel_path);
    let alt_str = wrapped.intern_str(alt_path);
    let ok_str = wrapped.intern_str(nonce);
    let new_id = FuncId(wrapped.funcs.len() as u32);
    let wrapper = IrFunc {
        id: new_id,
        name: "__whit_native_run_probe".to_string(),
        params: Vec::new(),
        ret_ty: ScalarTy::I64,
        slots: Vec::new(),
        num_regs: 11,
        blocks: vec![
            // bb0: call real entry, attempt primary sentinel write
            IrBlock {
                id: BlockId(0),
                insts: vec![
                    IrInst::Call {
                        dst: Some(Reg(0)),
                        callee: old_entry,
                        args: Vec::new(),
                    },
                    IrInst::ConstInt {
                        dst: Reg(1),
                        ty: ScalarTy::Ptr,
                        value: 0,
                    },
                    IrInst::ConstInt {
                        dst: Reg(2),
                        ty: ScalarTy::U64,
                        value: 0,
                    },
                    IrInst::StrAddr {
                        dst: Reg(3),
                        str_id: path_str,
                    },
                    IrInst::ConstInt {
                        dst: Reg(4),
                        ty: ScalarTy::U64,
                        value: sentinel_path.len() as u64,
                    },
                    IrInst::StrAddr {
                        dst: Reg(5),
                        str_id: ok_str,
                    },
                    IrInst::ConstInt {
                        dst: Reg(6),
                        ty: ScalarTy::U64,
                        value: nonce.len() as u64,
                    },
                    IrInst::Effect(EffectOp::FsWriteStr {
                        prefix_ptr: Reg(1),
                        prefix_len: Reg(2),
                        path_ptr: Reg(3),
                        path_len: Reg(4),
                        data_ptr: Reg(5),
                        data_len: Reg(6),
                        dst: Reg(7),
                    }),
                ],
                term: IrTerm::Branch {
                    cond: Reg(7),
                    then_bb: BlockId(1),
                    else_bb: BlockId(2),
                },
            },
            // bb1: sentinel succeeded -> return real entry's I64 unchanged
            IrBlock {
                id: BlockId(1),
                insts: Vec::new(),
                term: IrTerm::Return(Some(Reg(0))),
            },
            // bb2: primary sentinel write failed -> try fallback sentinel in private dir
            IrBlock {
                id: BlockId(2),
                insts: vec![
                    IrInst::StrAddr {
                        dst: Reg(8),
                        str_id: alt_str,
                    },
                    IrInst::ConstInt {
                        dst: Reg(9),
                        ty: ScalarTy::U64,
                        value: alt_path.len() as u64,
                    },
                    IrInst::Effect(EffectOp::FsWriteStr {
                        prefix_ptr: Reg(1),
                        prefix_len: Reg(2),
                        path_ptr: Reg(8),
                        path_len: Reg(9),
                        data_ptr: Reg(5),
                        data_len: Reg(6),
                        dst: Reg(10),
                    }),
                ],
                term: IrTerm::Branch {
                    cond: Reg(10),
                    then_bb: BlockId(1),
                    else_bb: BlockId(3),
                },
            },
            // bb3: both sentinel writes failed -> signal probe write failure explicitly
            IrBlock {
                id: BlockId(3),
                insts: Vec::new(),
                term: IrTerm::Trap {
                    code: NATIVE_PROBE_WRITE_ERR,
                },
            },
        ],
        is_test: false,
    };
    wrapped.funcs.push(wrapper);
    wrapped.entry = Some(new_id);
    if crate::verify::verify(&wrapped).is_err() {
        return None;
    }
    Some(wrapped)
}

fn format_opt_u32(v: Option<u32>) -> String {
    match v {
        Some(n) => n.to_string(),
        None => "null".to_string(),
    }
}

fn cmd_run(sf: &SourceFile, module: &IrModule, engine: Engine, json: bool) -> i32 {
    if module.entry.is_none() {
        return emit_single_error(sf, "E0401", "no main function found", json);
    }

    match engine {
        Engine::Interp => {
            let outcome = crate::interp::run_entry(module);
            if let Some(err) = &outcome.internal_error {
                return emit_single_error(
                    sf,
                    "E0900",
                    format!("internal interpreter error: {err}"),
                    json,
                );
            }

            if json {
                println!(
                    "{{\"ok\":true,\"engine\":\"interp\",\"exit_code\":{},\"stdout\":\"{}\",\"stderr\":\"{}\",\"trapped\":{}}}",
                    outcome.exit_code,
                    json_escape(&outcome.stdout),
                    json_escape(&outcome.stderr),
                    format_opt_u32(outcome.trapped),
                );
            } else {
                // Replay exact raw bytes in chronological order so interleaved stdout/stderr
                // matches native execution byte-for-byte.
                let mut out = io::stdout();
                let mut err = io::stderr();
                for (is_stderr, chunk) in &outcome.output_events {
                    if *is_stderr {
                        let _ = err.write_all(chunk);
                        let _ = err.flush();
                    } else {
                        let _ = out.write_all(chunk);
                        let _ = out.flush();
                    }
                }
            }
            outcome.exit_code as i32
        }
        Engine::Native => {
            let entry_ret = module
                .entry
                .and_then(|id| module.funcs.get(id.0 as usize))
                .map(|f| f.ret_ty);

            let (flag, run_module_owned) = if json && entry_ret == Some(ScalarTy::I64) {
                match TempFlag::create() {
                    Ok(f) => {
                        let wrapped = wrap_i64_entry_with_sentinel(
                            module,
                            &f.path_str,
                            &f.alt_path_str,
                            &f.nonce,
                        );
                        match wrapped {
                            Some(w) => (Some(f), Some(w)),
                            None => {
                                return emit_single_error(
                                    sf,
                                    "E0900",
                                    "internal error: failed to build native run trap probe",
                                    true,
                                );
                            }
                        }
                    }
                    Err(msg) => {
                        return emit_single_error(sf, "E0403", msg, true);
                    }
                }
            } else {
                (None, None)
            };

            let target_module = run_module_owned.as_ref().unwrap_or(module);
            let bytes = match crate::pe::emit_windows_exe(target_module) {
                Ok(b) => b,
                Err(msg) => {
                    return emit_single_error(
                        sf,
                        "E0900",
                        format!("internal codegen error: {msg}"),
                        json,
                    );
                }
            };

            let temp = match TempExe::create(&bytes) {
                Ok(t) => t,
                Err(err) => {
                    return emit_single_error(
                        sf,
                        "E0403",
                        format!("failed to create temporary executable: {err}"),
                        json,
                    );
                }
            };

            if json {
                let output = match Command::new(&temp.path).output() {
                    Ok(o) => o,
                    Err(err) => {
                        let path_disp = temp.path.display().to_string();
                        drop(temp);
                        return emit_single_error(
                            sf,
                            "E0404",
                            format!("failed to execute `{path_disp}`: {err}"),
                            true,
                        );
                    }
                };
                drop(temp);

                let exit_code = output.status.code().map(|c| c as u32).unwrap_or(1);
                let stdout = String::from_utf8_lossy(&output.stdout);
                let stderr = String::from_utf8_lossy(&output.stderr);
                let trapped = if entry_ret == Some(ScalarTy::Unit) {
                    if exit_code != 0 { Some(exit_code) } else { None }
                } else if let Some(ref f) = flag {
                    match f.verify_state() {
                        SentinelState::NormalReturn => None,
                        SentinelState::ConfirmedTrap => {
                            if exit_code == 0 || exit_code == NATIVE_PROBE_WRITE_ERR {
                                drop(flag);
                                return emit_single_error(
                                    sf,
                                    "E0403",
                                    "native run trap sentinel could not be written or verified",
                                    true,
                                );
                            }
                            Some(exit_code)
                        }
                        SentinelState::Indeterminate(reason) => {
                            drop(flag);
                            return emit_single_error(sf, "E0403", reason, true);
                        }
                    }
                } else {
                    None
                };
                drop(flag);

                println!(
                    "{{\"ok\":true,\"engine\":\"native\",\"exit_code\":{},\"stdout\":\"{}\",\"stderr\":\"{}\",\"trapped\":{}}}",
                    exit_code,
                    json_escape(&stdout),
                    json_escape(&stderr),
                    format_opt_u32(trapped),
                );
                exit_code as i32
            } else {
                let status = match Command::new(&temp.path).status() {
                    Ok(s) => s,
                    Err(err) => {
                        let path_disp = temp.path.display().to_string();
                        drop(temp);
                        return emit_single_error(
                            sf,
                            "E0404",
                            format!("failed to execute `{path_disp}`: {err}"),
                            false,
                        );
                    }
                };
                drop(temp);

                let exit_code = status.code().map(|c| c as u32).unwrap_or(1);
                exit_code as i32
            }
        }
    }
}

struct SingleTestResult {
    name: String,
    ok: bool,
    exit_code: u32,
    trapped: Option<u32>,
    internal_error: Option<String>,
}

fn cmd_test(sf: &SourceFile, module: &IrModule, engine: Engine, json: bool) -> i32 {
    let mut results: Vec<SingleTestResult> = Vec::new();
    let mut passed = 0usize;
    let mut failed = 0usize;

    for func in &module.funcs {
        if !func.is_test {
            continue;
        }

        let res = match engine {
            Engine::Interp => {
                let outcome = crate::interp::run_func(module, func.id, &[]);
                let ok = outcome.trapped.is_none()
                    && outcome.internal_error.is_none()
                    && outcome.exit_code == 0;
                SingleTestResult {
                    name: func.name.clone(),
                    ok,
                    exit_code: outcome.exit_code,
                    trapped: outcome.trapped,
                    internal_error: outcome.internal_error,
                }
            }
            Engine::Native => {
                let mut test_mod = module.clone();
                test_mod.entry = Some(func.id);

                let bytes = match crate::pe::emit_windows_exe(&test_mod) {
                    Ok(b) => b,
                    Err(msg) => {
                        return emit_single_error(
                            sf,
                            "E0900",
                            format!("internal codegen error in test `{}`: {msg}", func.name),
                            json,
                        );
                    }
                };

                let temp = match TempExe::create(&bytes) {
                    Ok(t) => t,
                    Err(err) => {
                        return emit_single_error(
                            sf,
                            "E0403",
                            format!("failed to create temporary test executable: {err}"),
                            json,
                        );
                    }
                };

                let output = match Command::new(&temp.path).output() {
                    Ok(o) => o,
                    Err(err) => {
                        let path_disp = temp.path.display().to_string();
                        drop(temp);
                        return emit_single_error(
                            sf,
                            "E0404",
                            format!("failed to execute `{path_disp}`: {err}"),
                            json,
                        );
                    }
                };
                drop(temp);

                let exit_code = output.status.code().map(|c| c as u32).unwrap_or(1);
                let trapped = if exit_code != 0 {
                    Some(exit_code)
                } else {
                    None
                };
                let ok = trapped.is_none() && exit_code == 0;

                SingleTestResult {
                    name: func.name.clone(),
                    ok,
                    exit_code,
                    trapped,
                    internal_error: None,
                }
            }
        };

        if res.ok {
            passed += 1;
        } else {
            failed += 1;
        }
        results.push(res);
    }

    let all_ok = failed == 0;

    if json {
        let mut out = format!(
            "{{\"ok\":{},\"engine\":\"{}\",\"passed\":{},\"failed\":{},\"tests\":[",
            if all_ok { "true" } else { "false" },
            engine.as_str(),
            passed,
            failed
        );
        for (idx, r) in results.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            out.push_str(&format!(
                "{{\"name\":\"{}\",\"ok\":{},\"exit_code\":{},\"trapped\":{}",
                json_escape(&r.name),
                if r.ok { "true" } else { "false" },
                r.exit_code,
                format_opt_u32(r.trapped)
            ));
            if let Some(err) = &r.internal_error {
                out.push_str(&format!(",\"internal_error\":\"{}\"", json_escape(err)));
            }
            out.push('}');
        }
        out.push_str("]}");
        println!("{out}");
    } else {
        for r in &results {
            if r.ok {
                println!("test {} ... ok", r.name);
            } else if let Some(err) = &r.internal_error {
                println!("test {} ... FAILED (internal error: {})", r.name, err);
            } else if let Some(code) = r.trapped {
                println!("test {} ... FAILED (trap {})", r.name, code);
            } else {
                println!("test {} ... FAILED (exit code {})", r.name, r.exit_code);
            }
        }
        println!(
            "\ntest result: {}. {} passed; {} failed",
            if all_ok { "ok" } else { "FAILED" },
            passed,
            failed
        );
    }

    if all_ok { 0 } else { 1 }
}
