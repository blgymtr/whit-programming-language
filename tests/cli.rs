//! CLI integration and end-to-end tests for Whit M1 (v0.1).
//! Zero external crates: includes a strict RFC 8259 JSON parser for `--json` validation.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

// ---------------------------------------------------------------------------
// Minimal strict RFC 8259 JSON parser (zero external dependencies)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
enum JsonVal {
    Null,
    Bool(bool),
    Int(i128),
    Str(String),
    Array(Vec<JsonVal>),
    Object(Vec<(String, JsonVal)>),
}

impl JsonVal {
    fn get(&self, key: &str) -> Option<&JsonVal> {
        let JsonVal::Object(entries) = self else {
            return None;
        };
        entries.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    fn as_bool(&self) -> Option<bool> {
        match self {
            JsonVal::Bool(b) => Some(*b),
            _ => None,
        }
    }

    fn as_i128(&self) -> Option<i128> {
        match self {
            JsonVal::Int(n) => Some(*n),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            JsonVal::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_array(&self) -> Option<&[JsonVal]> {
        match self {
            JsonVal::Array(a) => Some(a.as_slice()),
            _ => None,
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    src: &'a str,
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn parse_doc(src: &'a str) -> Result<JsonVal, String> {
        let mut p = Self {
            bytes: src.as_bytes(),
            src,
            pos: 0,
        };
        p.skip_ws();
        let val = p.parse_value()?;
        p.skip_ws();
        if p.pos != p.bytes.len() {
            return Err(format!(
                "trailing characters after JSON document at byte {}: {:?}",
                p.pos,
                &p.src[p.pos..]
            ));
        }
        Ok(val)
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Result<JsonVal, String> {
        self.skip_ws();
        let Some(b) = self.peek() else {
            return Err("unexpected EOF while parsing JSON value".into());
        };
        match b {
            b'n' => self.expect_kw("null", JsonVal::Null),
            b't' => self.expect_kw("true", JsonVal::Bool(true)),
            b'f' => self.expect_kw("false", JsonVal::Bool(false)),
            b'"' => self.parse_string().map(JsonVal::Str),
            b'[' => self.parse_array(),
            b'{' => self.parse_object(),
            b'-' | b'0'..=b'9' => self.parse_int(),
            other => Err(format!(
                "unexpected byte {:?} at offset {}",
                other as char, self.pos
            )),
        }
    }

    fn expect_kw(&mut self, kw: &str, val: JsonVal) -> Result<JsonVal, String> {
        if self.src[self.pos..].starts_with(kw) {
            self.pos += kw.len();
            Ok(val)
        } else {
            Err(format!("expected `{kw}` at offset {}", self.pos))
        }
    }

    fn parse_int(&mut self) -> Result<JsonVal, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let digit_start = self.pos;
        while let Some(b'0'..=b'9') = self.peek() {
            self.pos += 1;
        }
        if self.pos == digit_start {
            return Err(format!("invalid number at offset {start}"));
        }
        if self.bytes[digit_start] == b'0' && self.pos - digit_start > 1 {
            return Err(format!("leading zero in JSON number at offset {start}"));
        }
        let s = &self.src[start..self.pos];
        let n: i128 = s
            .parse()
            .map_err(|e| format!("number parse error `{s}`: {e}"))?;
        Ok(JsonVal::Int(n))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err(format!("expected `\"` at offset {}", self.pos));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let rest = &self.src[self.pos..];
            let ch = rest.chars().next().unwrap();
            self.pos += ch.len_utf8();
            match ch {
                '"' => return Ok(out),
                '\\' => {
                    if self.pos >= self.bytes.len() {
                        return Err("unterminated escape in JSON string".into());
                    }
                    let esc = self.bytes[self.pos];
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            if self.pos + 4 > self.bytes.len() {
                                return Err("truncated \\uXXXX escape".into());
                            }
                            let hex = &self.src[self.pos..self.pos + 4];
                            self.pos += 4;
                            let code = u32::from_str_radix(hex, 16)
                                .map_err(|_| format!("invalid \\u{hex} escape"))?;
                            let decoded = char::from_u32(code)
                                .ok_or_else(|| format!("invalid unicode scalar \\u{hex}"))?;
                            out.push(decoded);
                        }
                        other => {
                            return Err(format!("invalid JSON escape `\\{}`", other as char));
                        }
                    }
                }
                c if (c as u32) < 0x20 => {
                    return Err(format!(
                        "unescaped control character U+{:04X} in JSON string",
                        c as u32
                    ));
                }
                c => out.push(c),
            }
        }
        Err("unterminated JSON string".into())
    }

    fn parse_array(&mut self) -> Result<JsonVal, String> {
        self.pos += 1; // '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonVal::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_ws();
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonVal::Array(items));
                }
                _ => return Err(format!("expected `,` or `]` at offset {}", self.pos)),
            }
        }
    }

    fn parse_object(&mut self) -> Result<JsonVal, String> {
        self.pos += 1; // '{'
        self.skip_ws();
        let mut entries = Vec::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonVal::Object(entries));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!("expected `:` after key `{key}` at offset {}", self.pos));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            entries.push((key, val));
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_ws();
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonVal::Object(entries));
                }
                _ => return Err(format!("expected `,` or `}}` at offset {}", self.pos)),
            }
        }
    }
}

fn must_parse_json(raw: &str) -> JsonVal {
    JsonParser::parse_doc(raw)
        .unwrap_or_else(|err| panic!("invalid JSON output: {err}\nraw output:\n{raw}"))
}

// ---------------------------------------------------------------------------
// Test helpers (RAII temp directory + subprocess runner)
// ---------------------------------------------------------------------------

struct TestDir {
    path: PathBuf,
}

impl TestDir {
    fn new() -> Self {
        let pid = std::process::id();
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("whit_cli_test_{pid}_{seq}"));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("failed to create test temp dir");
        Self { path }
    }

    fn write_file(&self, name: &str, contents: &str) -> PathBuf {
        let p = self.path.join(name);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&p, contents).expect("failed to write test file");
        p
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct CmdOut {
    code: i32,
    stdout: String,
    stderr: String,
}

fn run_whit(args: &[&str]) -> CmdOut {
    let exe = env!("CARGO_BIN_EXE_whit");
    let out = Command::new(exe)
        .args(args)
        .output()
        .expect("failed to spawn whit binary");
    CmdOut {
        code: out.status.code().expect("whit process had no exit code"),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

// ---------------------------------------------------------------------------
// 1. Examples lex + parse verification
// ---------------------------------------------------------------------------

#[test]
fn examples_all_lex_and_parse_with_zero_errors() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples");
    let required = ["hello.whit", "fib.whit", "structs.whit", "caps.whit"];

    for name in required {
        let path = root.join(name);
        let src = fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("missing example `{}`: {e}", path.display()));
        let tokens = whit::lexer::lex(&src)
            .unwrap_or_else(|e| panic!("lex failed on `{name}`: {e:?}"));
        let prog = whit::parser::parse(&tokens)
            .unwrap_or_else(|e| panic!("parse failed on `{name}`: {e:?}"));
        assert!(
            !prog.items.is_empty(),
            "example `{name}` parsed to empty program"
        );
    }

    // Also verify any additional `.whit` files under `examples/`.
    for entry in fs::read_dir(&root).expect("failed to read examples dir") {
        let entry = entry.unwrap();
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) == Some("whit") {
            let src = fs::read_to_string(&path).unwrap();
            let tokens = whit::lexer::lex(&src)
                .unwrap_or_else(|e| panic!("lex failed on `{}`: {e:?}", path.display()));
            whit::parser::parse(&tokens)
                .unwrap_or_else(|e| panic!("parse failed on `{}`: {e:?}", path.display()));
        }
    }
}

// ---------------------------------------------------------------------------
// 2. Version, Help & Usage Error Tests (exit 0 and exit 2)
// ---------------------------------------------------------------------------

#[test]
fn cli_version_and_help_exit_zero() {
    for flag in ["--version", "-V"] {
        let res = run_whit(&[flag]);
        assert_eq!(res.code, 0, "flag {flag} stderr: {}", res.stderr);
        assert_eq!(res.stdout.trim(), "whit 0.1.0");
        assert!(res.stderr.is_empty());
    }

    for flag in ["--help", "-h"] {
        let res = run_whit(&[flag]);
        assert_eq!(res.code, 0, "flag {flag} stderr: {}", res.stderr);
        assert!(res.stdout.contains("Usage:"));
        assert!(res.stdout.contains("whit check"));
        assert!(res.stdout.contains("whit build"));
        assert!(res.stdout.contains("whit run"));
        assert!(res.stdout.contains("whit test"));
        assert!(res.stdout.contains("whit ir"));
        assert!(res.stderr.is_empty());
    }

    // Direct library entrypoint sanity check.
    assert_eq!(whit::cli::run_cli(&[]), 2);
    assert_eq!(whit::cli::run_cli(&["whit".to_string()]), 2);
    assert_eq!(
        whit::cli::run_cli(&["whit".to_string(), "--version".to_string()]),
        0
    );
}

#[test]
fn cli_usage_errors_exit_two() {
    let cases: &[&[&str]] = &[
        &[],
        &["unknown_cmd", "foo.whit"],
        &["--unknown-top-flag"],
        &["--version", "extra"],
        &["-V", "extra"],
        &["--help", "extra"],
        &["check"],
        &["build"],
        &["run"],
        &["test"],
        &["ir"],
        &["check", "a.whit", "b.whit"],
        &["check", "a.whit", "--unknown"],
        &["check", "a.whit", "-o", "out.exe"],
        &["check", "a.whit", "--engine", "interp"],
        &["build", "a.whit", "-o"],
        &["build", "a.whit", "--engine", "native"],
        &["run", "a.whit", "--engine"],
        &["run", "a.whit", "--engine", "wasm"],
        &["run", "a.whit", "--engine=jit"],
        &["run", "a.whit", "-o", "out.exe"],
        &["test", "a.whit", "--engine", "invalid"],
        &["test", "a.whit", "-o", "out.exe"],
        &["ir", "a.whit", "--engine", "interp"],
        &["ir", "a.whit", "-o", "out.exe"],
    ];

    for args in cases {
        let res = run_whit(args);
        assert_eq!(
            res.code, 2,
            "expected exit code 2 for args {args:?}, got {} (stdout={:?}, stderr={:?})",
            res.code, res.stdout, res.stderr
        );
    }

    // Usage error combined with `--json` still exits 2 and emits valid JSON.
    let json_usage = run_whit(&["check", "--json"]);
    assert_eq!(json_usage.code, 2);
    let doc = must_parse_json(&json_usage.stdout);
    assert_eq!(doc.get("ok").and_then(JsonVal::as_bool), Some(false));
}

// ---------------------------------------------------------------------------
// 3. Missing File (E0402) & Syntax Error + `--json` Validation (exit 1)
// ---------------------------------------------------------------------------

#[test]
fn cli_missing_file_reports_e0402_and_exits_one() {
    let dir = TestDir::new();
    let missing = dir.path.join("does_not_exist.whit");
    let missing_str = missing.to_str().unwrap();

    // Human mode
    let res = run_whit(&["check", missing_str]);
    assert_eq!(res.code, 1);
    assert!(
        res.stderr.contains("E0402"),
        "expected E0402 in stderr, got: {}",
        res.stderr
    );

    // JSON mode across every subcommand
    for subcmd in ["check", "build", "run", "test", "ir"] {
        let res = run_whit(&[subcmd, missing_str, "--json"]);
        assert_eq!(res.code, 1, "subcmd `{subcmd}` exit code mismatch");
        let doc = must_parse_json(&res.stdout);
        assert_eq!(doc.get("ok").and_then(JsonVal::as_bool), Some(false));
        let diags = doc
            .get("diagnostics")
            .and_then(JsonVal::as_array)
            .expect("expected diagnostics array");
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].get("code").and_then(JsonVal::as_str), Some("E0402"));
        assert_eq!(
            diags[0].get("severity").and_then(JsonVal::as_str),
            Some("error")
        );
    }
}

#[test]
fn cli_syntax_and_lexer_errors_produce_valid_json_and_exit_one() {
    let dir = TestDir::new();
    let bad_parse = dir.write_file("bad_parse.whit", "fn main( {\n    let x =\n}\n");
    let bad_lex = dir.write_file("bad_lex.whit", "fn main() {\n    let s = \"unterminated\n}\n");

    // Human mode syntax error
    let human = run_whit(&["check", bad_parse.to_str().unwrap()]);
    assert_eq!(human.code, 1);
    assert!(
        human.stderr.contains("error[E00"),
        "expected parser error code E00xx in stderr, got: {}",
        human.stderr
    );

    // `--json` mode across all commands and flag positions (before and after `<file>`)
    for bad_path in [&bad_parse, &bad_lex] {
        let p = bad_path.to_str().unwrap();
        for args in [
            vec!["check", p, "--json"],
            vec!["check", "--json", p],
            vec!["build", p, "--json"],
            vec!["run", p, "--json"],
            vec!["test", p, "--json"],
            vec!["ir", p, "--json"],
        ] {
            let res = run_whit(&args);
            assert_eq!(res.code, 1, "expected exit 1 for {args:?}");
            assert!(
                res.stderr.is_empty(),
                "expected clean stderr in --json mode, got: {}",
                res.stderr
            );
            let doc = must_parse_json(&res.stdout);
            assert_eq!(doc.get("ok").and_then(JsonVal::as_bool), Some(false));
            let diags = doc
                .get("diagnostics")
                .and_then(JsonVal::as_array)
                .expect("expected diagnostics array");
            assert!(!diags.is_empty(), "expected at least one diagnostic");
            let first = &diags[0];
            let code = first
                .get("code")
                .and_then(JsonVal::as_str)
                .expect("diagnostic missing code");
            assert!(
                code.starts_with("E00"),
                "expected frontend diagnostic code E00xx, got `{code}`"
            );
            assert_eq!(
                first.get("severity").and_then(JsonVal::as_str),
                Some("error")
            );
            assert_eq!(first.get("file").and_then(JsonVal::as_str), Some(p));
            assert!(first.get("line").and_then(JsonVal::as_i128).unwrap_or(0) >= 1);
            assert!(first.get("col").and_then(JsonVal::as_i128).unwrap_or(0) >= 1);
        }
    }
}

// ---------------------------------------------------------------------------
// 4. End-to-End CLI Tests (`check`, `ir`, `build`, `run`, `test`, `E0401`)
// ---------------------------------------------------------------------------

#[test]
fn e2e_cli_check_and_ir_human_and_json() {
    let dir = TestDir::new();
    let src = dir.write_file(
        "prog.whit",
        "fn add(a: i64, b: i64) -> i64 {\n    a + b\n}\n\nfn main() -> i64 {\n    add(20, 22)\n}\n",
    );
    let p = src.to_str().unwrap();

    let chk = run_whit(&["check", p]);
    assert_eq!(chk.code, 0, "stderr: {}", chk.stderr);

    let chk_json = run_whit(&["check", p, "--json"]);
    assert_eq!(chk_json.code, 0, "stderr: {}", chk_json.stderr);
    let doc = must_parse_json(&chk_json.stdout);
    assert_eq!(doc.get("ok").and_then(JsonVal::as_bool), Some(true));
    assert_eq!(
        doc.get("diagnostics")
            .and_then(JsonVal::as_array)
            .map(|a| a.len()),
        Some(0)
    );

    let ir_human = run_whit(&["ir", p]);
    assert_eq!(ir_human.code, 0, "stderr: {}", ir_human.stderr);
    assert!(
        ir_human.stdout.contains("fn #"),
        "expected printed IR, got: {}",
        ir_human.stdout
    );

    let ir_json = run_whit(&["ir", p, "--json"]);
    assert_eq!(ir_json.code, 0, "stderr: {}", ir_json.stderr);
    let ir_doc = must_parse_json(&ir_json.stdout);
    assert_eq!(ir_doc.get("ok").and_then(JsonVal::as_bool), Some(true));
    let ir_str = ir_doc
        .get("ir")
        .and_then(JsonVal::as_str)
        .expect("missing `ir` field");
    assert!(ir_str.contains("fn #"));
}

#[test]
fn e2e_cli_missing_main_reports_e0401_on_build_and_run() {
    let dir = TestDir::new();
    let lib_src = dir.write_file(
        "no_main.whit",
        "fn square(x: i64) -> i64 {\n    x * x\n}\n",
    );
    let p = lib_src.to_str().unwrap();

    // `check` and `ir` succeed without `main`.
    assert_eq!(run_whit(&["check", p]).code, 0);
    assert_eq!(run_whit(&["ir", p]).code, 0);

    // `build` and `run` require `main` -> E0401 (exit 1).
    for subcmd in ["build", "run"] {
        let human = run_whit(&[subcmd, p]);
        assert_eq!(human.code, 1);
        assert!(
            human.stderr.contains("E0401"),
            "expected E0401 for `{subcmd}`, got: {}",
            human.stderr
        );

        let js = run_whit(&[subcmd, p, "--json"]);
        assert_eq!(js.code, 1);
        let doc = must_parse_json(&js.stdout);
        assert_eq!(doc.get("ok").and_then(JsonVal::as_bool), Some(false));
        let diags = doc.get("diagnostics").and_then(JsonVal::as_array).unwrap();
        assert_eq!(diags[0].get("code").and_then(JsonVal::as_str), Some("E0401"));
    }
}

#[test]
fn e2e_cli_build_default_and_custom_output() {
    let dir = TestDir::new();
    let src = dir.write_file(
        "greet.whit",
        "fn main() -> i64 needs { Stdio } {\n    println(\"built ok\")\n    7\n}\n",
    );
    let p = src.to_str().unwrap();

    // Default output `<stem>.exe`
    let b1 = run_whit(&["build", p]);
    assert_eq!(b1.code, 0, "stderr: {}", b1.stderr);
    let default_exe = src.with_extension("exe");
    assert!(
        default_exe.exists(),
        "expected default output `{}` to exist",
        default_exe.display()
    );
    let run1 = Command::new(&default_exe)
        .output()
        .expect("failed to execute built binary");
    assert_eq!(run1.status.code(), Some(7));
    assert_eq!(String::from_utf8_lossy(&run1.stdout), "built ok\n");

    // Custom `-o` with `--json`
    let custom_exe = dir.path.join("custom_out.exe");
    let custom_str = custom_exe.to_str().unwrap();
    let b2 = run_whit(&["build", p, "-o", custom_str, "--json"]);
    assert_eq!(b2.code, 0, "stderr: {}", b2.stderr);
    let doc = must_parse_json(&b2.stdout);
    assert_eq!(doc.get("ok").and_then(JsonVal::as_bool), Some(true));
    assert_eq!(
        doc.get("output").and_then(JsonVal::as_str),
        Some(custom_str)
    );
    let bytes = doc
        .get("bytes")
        .and_then(JsonVal::as_i128)
        .expect("missing bytes");
    assert!(bytes > 0 && bytes < 10_240, "unexpected PE size: {bytes}");
    assert!(custom_exe.exists());
}

#[test]
fn e2e_cli_run_interp_and_native_forwards_exit_code_and_output() {
    let dir = TestDir::new();
    let src = dir.write_file(
        "runner.whit",
        "fn main() -> i64 needs { Stdio } {\n    println(\"out line\")\n    eprintln(\"err line\")\n    42\n}\n",
    );
    let p = src.to_str().unwrap();

    for engine in ["interp", "native"] {
        let res = run_whit(&["run", p, "--engine", engine]);
        assert_eq!(res.code, 42, "engine={engine} stderr={}", res.stderr);
        assert_eq!(res.stdout, "out line\n", "engine={engine}");
        assert_eq!(res.stderr, "err line\n", "engine={engine}");

        let js = run_whit(&["run", p, "--engine", engine, "--json"]);
        assert_eq!(js.code, 42, "engine={engine} json mode exit code");
        let doc = must_parse_json(&js.stdout);
        assert_eq!(doc.get("ok").and_then(JsonVal::as_bool), Some(true));
        assert_eq!(doc.get("engine").and_then(JsonVal::as_str), Some(engine));
        assert_eq!(doc.get("exit_code").and_then(JsonVal::as_i128), Some(42));
        assert_eq!(
            doc.get("stdout").and_then(JsonVal::as_str),
            Some("out line\n")
        );
        assert_eq!(
            doc.get("stderr").and_then(JsonVal::as_str),
            Some("err line\n")
        );
        assert_eq!(doc.get("trapped"), Some(&JsonVal::Null));
    }

    // Verify in-process `run_cli` cleans up its temporary `whit_run_<pid>_*.exe` files.
    let pid_prefix = format!("whit_run_{}_", std::process::id());
    let code = whit::cli::run_cli(&[
        "whit".to_string(),
        "run".to_string(),
        p.to_string(),
        "--engine".to_string(),
        "native".to_string(),
    ]);
    assert_eq!(code, 42);
    for entry in fs::read_dir(std::env::temp_dir()).unwrap().flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        assert!(
            !(name.starts_with(&pid_prefix) && name.ends_with(".exe")),
            "leaked temporary executable in temp_dir: {name}"
        );
    }
}

#[test]
fn e2e_cli_test_interp_and_native_passing_and_failing() {
    let dir = TestDir::new();
    let pass_file = dir.write_file(
        "pass_tests.whit",
        "fn double(x: i64) -> i64 {\n    x * 2\n}\n\ntest \"math one\" {\n    assert double(3) == 6\n}\n\ntest \"math two\" {\n    assert 10 - 3 == 7\n}\n",
    );
    let fail_file = dir.write_file(
        "fail_tests.whit",
        "test \"passes first\" {\n    assert 2 + 2 == 4\n}\n\ntest \"fails second\" {\n    assert 1 == 2\n}\n\ntest \"passes third\" {\n    assert true\n}\n",
    );

    for engine in ["interp", "native"] {
        // All tests pass -> exit 0
        let ok_human = run_whit(&["test", pass_file.to_str().unwrap(), "--engine", engine]);
        assert_eq!(ok_human.code, 0, "engine={engine} stderr={}", ok_human.stderr);
        assert!(ok_human.stdout.contains("2 passed; 0 failed"));

        let ok_json = run_whit(&[
            "test",
            pass_file.to_str().unwrap(),
            "--engine",
            engine,
            "--json",
        ]);
        assert_eq!(ok_json.code, 0, "engine={engine}");
        let doc = must_parse_json(&ok_json.stdout);
        assert_eq!(doc.get("ok").and_then(JsonVal::as_bool), Some(true));
        assert_eq!(doc.get("engine").and_then(JsonVal::as_str), Some(engine));
        assert_eq!(doc.get("passed").and_then(JsonVal::as_i128), Some(2));
        assert_eq!(doc.get("failed").and_then(JsonVal::as_i128), Some(0));
        assert_eq!(
            doc.get("tests").and_then(JsonVal::as_array).map(|a| a.len()),
            Some(2)
        );

        // One test fails -> all 3 still run in isolation, exit 1
        let bad_json = run_whit(&[
            "test",
            fail_file.to_str().unwrap(),
            "--engine",
            engine,
            "--json",
        ]);
        assert_eq!(bad_json.code, 1, "engine={engine}");
        let fdoc = must_parse_json(&bad_json.stdout);
        assert_eq!(fdoc.get("ok").and_then(JsonVal::as_bool), Some(false));
        assert_eq!(fdoc.get("engine").and_then(JsonVal::as_str), Some(engine));
        assert_eq!(fdoc.get("passed").and_then(JsonVal::as_i128), Some(2));
        assert_eq!(fdoc.get("failed").and_then(JsonVal::as_i128), Some(1));
        let tests = fdoc.get("tests").and_then(JsonVal::as_array).unwrap();
        assert_eq!(tests.len(), 3);
        assert_eq!(tests[0].get("ok").and_then(JsonVal::as_bool), Some(true));
        assert_eq!(tests[1].get("ok").and_then(JsonVal::as_bool), Some(false));
        assert_eq!(tests[1].get("trapped").and_then(JsonVal::as_i128), Some(102));
        assert_eq!(tests[2].get("ok").and_then(JsonVal::as_bool), Some(true));
    }
}

// ============================================================================
// Audit Regression Tests (H1, H3, M1, M2)
// ============================================================================

#[test]
fn e2e_cli_audit_h3_build_refuses_to_overwrite_source() {
    let dir = TestDir::new();
    let original = "fn main() -> i64 {\n    0\n}\n";
    let src = dir.write_file("keepme.whit", original);
    let p = src.to_str().unwrap();

    // Direct same path
    let r1 = run_whit(&["build", p, "-o", p, "--json"]);
    assert_eq!(r1.code, 1);
    let d1 = must_parse_json(&r1.stdout);
    assert_eq!(d1.get("ok").and_then(JsonVal::as_bool), Some(false));
    let diags = d1.get("diagnostics").and_then(JsonVal::as_array).unwrap();
    assert_eq!(diags[0].get("code").and_then(JsonVal::as_str), Some("E0405"));
    assert_eq!(fs::read_to_string(&src).unwrap(), original);

    // Case-variant path on Windows
    let upper = dir.path.join("KEEPME.WHIT");
    let r2 = run_whit(&["build", p, "-o", upper.to_str().unwrap(), "--json"]);
    assert_eq!(r2.code, 1);
    assert_eq!(fs::read_to_string(&src).unwrap(), original);
}

#[test]
fn e2e_cli_audit_m1_native_json_normal_exit_101_not_misclassified_as_trap() {
    let dir = TestDir::new();
    for code in [101u32, 102, 103, 0xC000_00FD] {
        let src = dir.write_file(
            &format!("ret_{code}.whit"),
            &format!("fn main() -> i64 {{\n    {code}\n}}\n"),
        );
        let p = src.to_str().unwrap();
        for engine in ["interp", "native"] {
            let js = run_whit(&["run", p, "--engine", engine, "--json"]);
            assert_eq!(js.code as u32, code, "engine={engine} code={code}");
            let doc = must_parse_json(&js.stdout);
            assert_eq!(
                doc.get("exit_code").and_then(JsonVal::as_i128),
                Some(code as i128),
                "engine={engine}"
            );
            assert_eq!(
                doc.get("trapped"),
                Some(&JsonVal::Null),
                "normal return {code} must NOT be marked trapped (engine={engine})"
            );
        }
    }

    // Whereas an actual trap MUST still report trapped = 101 in BOTH engines!
    let trap_src = dir.write_file(
        "real_trap.whit",
        "fn main() -> i64 {\n    let z = 0\n    1 / z\n}\n",
    );
    let tp = trap_src.to_str().unwrap();
    for engine in ["interp", "native"] {
        let js = run_whit(&["run", tp, "--engine", engine, "--json"]);
        assert_eq!(js.code, 101, "engine={engine}");
        let doc = must_parse_json(&js.stdout);
        assert_eq!(
            doc.get("trapped").and_then(JsonVal::as_i128),
            Some(101),
            "real div-by-zero trap must report trapped=101 (engine={engine})"
        );
    }
}

#[test]
fn e2e_cli_audit_m2_interleaved_stdout_stderr_order() {
    let dir = TestDir::new();
    let src = dir.write_file(
        "order.whit",
        "fn main() needs { Stdio } {\n    println(\"A\")\n    eprintln(\"B\")\n    println(\"C\")\n}\n",
    );
    let p = src.to_str().unwrap();
    let exe = env!("CARGO_BIN_EXE_whit");

    for engine in ["interp", "native"] {
        // Point both stdout and stderr at the exact same OS file handle to verify true interleaved order.
        let combined = dir.path.join(format!("combined_{engine}.txt"));
        let f_out = fs::File::create(&combined).expect("failed to create combined log");
        let f_err = f_out.try_clone().expect("failed to clone file handle");
        let status = Command::new(exe)
            .args(["run", p, "--engine", engine])
            .stdout(std::process::Stdio::from(f_out))
            .stderr(std::process::Stdio::from(f_err))
            .status()
            .expect("failed to spawn whit");
        assert_eq!(status.code(), Some(0));
        let got = fs::read_to_string(&combined).unwrap();
        assert_eq!(
            got, "A\nB\nC\n",
            "interleaved stream order mismatch for engine={engine}"
        );
    }
}

#[test]
fn e2e_cli_audit_h1_deep_nesting_returns_json_e0095_without_crash() {
    let dir = TestDir::new();
    let mut expr = String::new();
    for _ in 0..400 {
        expr.push('(');
    }
    expr.push('1');
    for _ in 0..400 {
        expr.push(')');
    }
    let src = dir.write_file(
        "deep_parens.whit",
        &format!("fn main() -> i64 {{\n    {expr}\n}}\n"),
    );
    let js = run_whit(&["check", src.to_str().unwrap(), "--json"]);
    assert_eq!(js.code, 1, "expected clean diagnostic exit 1, not crash");
    let doc = must_parse_json(&js.stdout);
    assert_eq!(doc.get("ok").and_then(JsonVal::as_bool), Some(false));
    let diags = doc.get("diagnostics").and_then(JsonVal::as_array).unwrap();
    assert!(diags
        .iter()
        .any(|d| d.get("code").and_then(JsonVal::as_str) == Some("E0095")));
}

#[test]
fn e2e_cli_audit_h1_r_nested_structs_fields_methods_and_mixed_unary() {
    let dir = TestDir::new();

    // 1. Mixed unary + parens -> clean JSON E0095, no crash!
    let mut expr = String::new();
    for _ in 0..24 {
        for _ in 0..64 {
            expr.push('-');
        }
        expr.push('(');
    }
    expr.push('1');
    for _ in 0..24 {
        expr.push(')');
    }
    let f1 = dir.write_file("mixed_unary.whit", &format!("fn main() -> i64 {{ {expr} }}\n"));
    let r1 = run_whit(&["check", f1.to_str().unwrap(), "--json"]);
    assert_eq!(r1.code, 1);
    let d1 = must_parse_json(&r1.stdout);
    assert_eq!(d1.get("ok").and_then(JsonVal::as_bool), Some(false));

    // 2. 5,000 reverse-declared dependent structs -> compiles cleanly without stack overflow!
    let mut ssrc = String::new();
    for i in 0..5000 {
        if i + 1 < 5000 {
            ssrc.push_str(&format!("@copy struct S{i} {{ f: S{} }}\n", i + 1));
        } else {
            ssrc.push_str(&format!("@copy struct S{i} {{ f: i64 }}\n"));
        }
    }
    // 5,000-deep valid field projection chain on S0!
    let mut chain = String::from("x");
    for _ in 0..5000 {
        chain.push_str(".f");
    }
    ssrc.push_str(&format!("fn get_leaf(x: S0) -> i64 {{ {chain} }}\nfn main() -> i64 {{ 0 }}\n"));
    let f2 = dir.write_file("deep_structs.whit", &ssrc);
    let r2 = run_whit(&["check", f2.to_str().unwrap(), "--json"]);
    assert_eq!(r2.code, 0, "stderr: {} stdout: {}", r2.stderr, r2.stdout);
    let d2 = must_parse_json(&r2.stdout);
    assert_eq!(d2.get("ok").and_then(JsonVal::as_bool), Some(true));

    // 3. 5,000-deep invalid method chain -> clean JSON diagnostic, no crash!
    let mut mchain = String::from("x");
    for _ in 0..5000 {
        mchain.push_str(".bad()");
    }
    let f3 = dir.write_file(
        "deep_methods.whit",
        &format!("fn main() {{ let x = 1; {mchain}; }}\n"),
    );
    let r3 = run_whit(&["check", f3.to_str().unwrap(), "--json"]);
    assert_eq!(r3.code, 1);
    let d3 = must_parse_json(&r3.stdout);
    assert_eq!(d3.get("ok").and_then(JsonVal::as_bool), Some(false));
}

#[test]
fn e2e_cli_audit_h4_m1_r_sentinel_collision_and_long_temp_safety() {
    let dir = TestDir::new();
    let trap_src = dir.write_file("div0.whit", "fn main() -> i64 { let z = 0; 1 / z }\n");
    let exe = env!("CARGO_BIN_EXE_whit");

    // Pre-create a sentinel directory and file inside an isolated TEMP dir to ensure whit
    // never deletes foreign files and never misclassifies a real trap as normal return.
    let fake_tmp = dir.path.join("isolated_temp");
    fs::create_dir_all(&fake_tmp).unwrap();
    let bystander = fake_tmp.join("bystander.txt");
    fs::write(&bystander, "do not delete").unwrap();

    let out = Command::new(exe)
        .args(["run", trap_src.to_str().unwrap(), "--engine", "native", "--json"])
        .env("TEMP", &fake_tmp)
        .env("TMP", &fake_tmp)
        .output()
        .expect("failed to spawn whit");
    assert_eq!(out.status.code(), Some(101));
    let doc = must_parse_json(&String::from_utf8_lossy(&out.stdout));
    assert_eq!(doc.get("trapped").and_then(JsonVal::as_i128), Some(101));
    assert_eq!(fs::read_to_string(&bystander).unwrap(), "do not delete");
}

#[test]
fn e2e_cli_audit_h1_r2_right_recursive_precedence_no_crash() {
    let dir = TestDir::new();
    let n = 60usize;
    let mut expr = String::new();
    for _ in 0..n {
        expr.push_str("false || true && 1 == 1 | 2 ^ 3 & 4 << 5 + 6 * f(");
    }
    expr.push_str("true");
    for _ in 0..n {
        expr.push(')');
    }
    let src = format!("fn f(x: bool) -> i64 {{ 1 }}\nfn main() {{ let x = {expr}\n }}\n");
    let p = dir.write_file("right_prec_60.whit", &src);
    let ps = p.to_str().unwrap();

    for subcmd in ["check", "build"] {
        let res = run_whit(&[subcmd, ps, "--json"]);
        assert_eq!(
            res.code, 1,
            "subcmd={subcmd} must return clean diagnostic exit 1, not crash"
        );
        let doc = must_parse_json(&res.stdout);
        assert_eq!(doc.get("ok").and_then(JsonVal::as_bool), Some(false));
        let diags = doc.get("diagnostics").and_then(JsonVal::as_array).unwrap();
        assert!(
            diags
                .iter()
                .any(|d| matches!(d.get("code").and_then(JsonVal::as_str), Some("E0095" | "E0121"))),
            "expected E0095 or E0121, got: {}",
            res.stdout
        );
    }
}

#[test]
fn e2e_cli_audit_m1_r2_long_temp_native_run_and_trap_probe() {
    let dir = TestDir::new();
    let ret101 = dir.write_file("ret101.whit", "fn main() -> i64 { 101 }\n");
    let ret0 = dir.write_file("ret0.whit", "fn main() -> i64 { 0 }\n");
    let div0 = dir.write_file("div0.whit", "fn main() -> i64 { let z = 0; 1 / z }\n");
    let exe = env!("CARGO_BIN_EXE_whit");

    // Create a deep TEMP directory whose path length exceeds 210 characters so that naive
    // TempExe/TempFlag paths would approach or exceed MAX_PATH unless both share short-path root.
    let mut long_tmp = dir.path.clone();
    while long_tmp.to_string_lossy().len() < 210 {
        long_tmp.push("long_temp_segment_1234567890");
    }
    fs::create_dir_all(&long_tmp).unwrap();

    // 1. Normal return 101 under long TEMP -> ok:true, exit_code:101, trapped:null
    let out1 = Command::new(exe)
        .args(["run", ret101.to_str().unwrap(), "--engine", "native", "--json"])
        .env("TEMP", &long_tmp)
        .env("TMP", &long_tmp)
        .output()
        .expect("spawn whit");
    assert_eq!(
        out1.status.code(),
        Some(101),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out1.stdout),
        String::from_utf8_lossy(&out1.stderr)
    );
    let d1 = must_parse_json(&String::from_utf8_lossy(&out1.stdout));
    assert_eq!(d1.get("ok").and_then(JsonVal::as_bool), Some(true));
    assert_eq!(d1.get("exit_code").and_then(JsonVal::as_i128), Some(101));
    assert!(matches!(d1.get("trapped"), Some(JsonVal::Null)));

    // 2. Normal return 0 under long TEMP -> ok:true, exit_code:0, trapped:null
    let out2 = Command::new(exe)
        .args(["run", ret0.to_str().unwrap(), "--engine", "native", "--json"])
        .env("TEMP", &long_tmp)
        .env("TMP", &long_tmp)
        .output()
        .expect("spawn whit");
    assert_eq!(
        out2.status.code(),
        Some(0),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out2.stdout),
        String::from_utf8_lossy(&out2.stderr)
    );
    let d2 = must_parse_json(&String::from_utf8_lossy(&out2.stdout));
    assert_eq!(d2.get("ok").and_then(JsonVal::as_bool), Some(true));
    assert_eq!(d2.get("exit_code").and_then(JsonVal::as_i128), Some(0));
    assert!(matches!(d2.get("trapped"), Some(JsonVal::Null)));

    // 3. Real div-by-zero trap 101 under long TEMP -> ok:true, exit_code:101, trapped:101
    let out3 = Command::new(exe)
        .args(["run", div0.to_str().unwrap(), "--engine", "native", "--json"])
        .env("TEMP", &long_tmp)
        .env("TMP", &long_tmp)
        .output()
        .expect("spawn whit");
    assert_eq!(
        out3.status.code(),
        Some(101),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out3.stdout),
        String::from_utf8_lossy(&out3.stderr)
    );
    let d3 = must_parse_json(&String::from_utf8_lossy(&out3.stdout));
    assert_eq!(d3.get("ok").and_then(JsonVal::as_bool), Some(true));
    assert_eq!(d3.get("trapped").and_then(JsonVal::as_i128), Some(101));

    // 4. Zero leftover temp .exe or sentinel directories in long_tmp!
    let leftover: Vec<_> = fs::read_dir(&long_tmp)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert!(
        leftover.is_empty(),
        "temp files leaked in long_tmp: {leftover:?}"
    );
}

#[cfg(windows)]
#[test]
fn e2e_cli_audit_m1_r3_windows_sharing_violation_never_fabricates_trap() {
    use std::fs::OpenOptions;
    use std::os::windows::fs::OpenOptionsExt;
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    const FILE_SHARE_READ: u32 = 1;
    const FILE_SHARE_WRITE: u32 = 2;
    const FILE_SHARE_DELETE: u32 = 4;

    let exe = env!("CARGO_BIN_EXE_whit");

    let run_locked_case = |label: &str,
                           body: &str,
                           share_mode: u32,
                           also_lock_alt: bool|
     -> (Option<i32>, JsonVal) {
        let dir = TestDir::new();
        let iso_tmp = dir.path.join("iso_tmp");
        fs::create_dir_all(&iso_tmp).unwrap();
        let go_file = dir.path.join("go.txt");
        let go_escaped = go_file.to_string_lossy().replace('\\', "\\\\");
        let src = format!(
            "fn main(fs: Fs) -> i64 {{\n    while !fs.exists(\"{go_escaped}\") {{ }}\n    {body}\n}}\n"
        );
        let whit_file = dir.write_file(&format!("{label}.whit"), &src);

        let mut child = Command::new(exe)
            .args([
                "run",
                whit_file.to_str().unwrap(),
                "--engine",
                "native",
                "--json",
            ])
            .env("TEMP", &iso_tmp)
            .env("TMP", &iso_tmp)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn whit");

        // Wait for `whit` to create `wp_*/ok.flag` before releasing the Whit program.
        let deadline = Instant::now() + Duration::from_secs(10);
        let ok_flag = loop {
            let mut found = None;
            if let Ok(entries) = fs::read_dir(&iso_tmp) {
                for entry in entries.flatten() {
                    let candidate = entry.path().join("ok.flag");
                    if candidate.is_file() {
                        found = Some(candidate);
                        break;
                    }
                }
            }
            if let Some(p) = found {
                break p;
            }
            if Instant::now() >= deadline {
                let _ = fs::write(&go_file, "go");
                let _ = child.kill();
                panic!("{label}: timed out waiting for wp_*/ok.flag");
            }
            std::thread::sleep(Duration::from_millis(5));
        };

        let _lock_primary = OpenOptions::new()
            .read(true)
            .share_mode(share_mode)
            .open(&ok_flag)
            .expect("open primary sentinel with custom share_mode");

        let _lock_alt = if also_lock_alt {
            let alt_flag = ok_flag.with_file_name("alt.flag");
            Some(
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .share_mode(share_mode)
                    .open(&alt_flag)
                    .expect("lock fallback sentinel"),
            )
        } else {
            None
        };

        // Release the waiting Whit program while our lock handle(s) remain held.
        fs::write(&go_file, "go").unwrap();
        let out = child.wait_with_output().expect("wait for whit");

        // Drop lock handles explicitly before `TestDir` removes `iso_tmp`.
        drop(_lock_alt);
        drop(_lock_primary);

        let stdout = String::from_utf8_lossy(&out.stdout);
        let doc = must_parse_json(&stdout);
        (out.status.code(), doc)
    };

    // 1. Read-denied lock on `ok.flag` (FILE_SHARE_WRITE | FILE_SHARE_DELETE, no FILE_SHARE_READ):
    //    `whit` cannot read `ok.flag` after exit -> MUST report E0403 (exit 1), NEVER fake `trapped`.
    for (label, body) in [
        ("read_denied_ret42", "42"),
        ("read_denied_ret101", "101"),
        ("read_denied_trap101", "let z = 0\n    1 / z"),
    ] {
        let (code, doc) = run_locked_case(label, body, FILE_SHARE_WRITE | FILE_SHARE_DELETE, false);
        assert_eq!(code, Some(1), "{label}: expected E0403 exit 1, doc={doc:?}");
        assert_eq!(doc.get("ok").and_then(JsonVal::as_bool), Some(false), "{label}");
        let diags = doc.get("diagnostics").and_then(JsonVal::as_array).unwrap();
        assert!(
            diags
                .iter()
                .any(|d| d.get("code").and_then(JsonVal::as_str) == Some("E0403")),
            "{label}: expected E0403, got {doc:?}"
        );
    }

    // 2. Write-denied lock on `ok.flag` (FILE_SHARE_READ | FILE_SHARE_DELETE, no FILE_SHARE_WRITE):
    //    - Normal returns (42, 101) fall back cleanly to `alt.flag` -> `trapped: null`.
    //    - Genuine trap (101) leaves `ok.flag` readable+empty and `alt.flag` absent -> `trapped: 101`.
    for (label, body, want_exit, want_trapped) in [
        ("write_denied_ret42", "42", 42, None),
        ("write_denied_ret101", "101", 101, None),
        ("write_denied_trap101", "let z = 0\n    1 / z", 101, Some(101)),
    ] {
        let (code, doc) = run_locked_case(label, body, FILE_SHARE_READ | FILE_SHARE_DELETE, false);
        assert_eq!(code, Some(want_exit), "{label}: doc={doc:?}");
        assert_eq!(doc.get("ok").and_then(JsonVal::as_bool), Some(true), "{label}");
        assert_eq!(
            doc.get("exit_code").and_then(JsonVal::as_i128),
            Some(want_exit as i128),
            "{label}"
        );
        match want_trapped {
            None => assert!(matches!(doc.get("trapped"), Some(JsonVal::Null)), "{label}: {doc:?}"),
            Some(t) => assert_eq!(doc.get("trapped").and_then(JsonVal::as_i128), Some(t), "{label}"),
        }
    }

    // 3. Both `ok.flag` and `alt.flag` write-denied -> wrapper traps NATIVE_PROBE_WRITE_ERR -> E0403.
    for (label, body) in [("both_denied_ret42", "42"), ("both_denied_ret101", "101")] {
        let (code, doc) = run_locked_case(label, body, FILE_SHARE_READ | FILE_SHARE_DELETE, true);
        assert_eq!(code, Some(1), "{label}: doc={doc:?}");
        assert_eq!(doc.get("ok").and_then(JsonVal::as_bool), Some(false), "{label}");
        let diags = doc.get("diagnostics").and_then(JsonVal::as_array).unwrap();
        assert!(
            diags
                .iter()
                .any(|d| d.get("code").and_then(JsonVal::as_str) == Some("E0403")),
            "{label}: expected E0403, got {doc:?}"
        );
    }
}
