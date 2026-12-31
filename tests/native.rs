#![cfg(all(target_os = "windows", target_arch = "x86_64"))]

use std::fs;
use std::io::ErrorKind;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use whit::ir::{
    BlockId, EffectOp, FuncId, IrBinOp, IrBlock, IrFunc, IrInst, IrModule, IrTerm, Reg, ScalarTy,
    Slot, SlotDecl, trap,
};
use whit::{pe, verify, x64};

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        loop {
            let index = NEXT.fetch_add(1, Ordering::Relaxed);
            let path =
                std::env::temp_dir().join(format!("whit-native-{}-{index}", std::process::id()));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
                Err(err) => panic!("could not create {}: {err}", path.display()),
            }
        }
    }

    fn install(&self, image: &[u8]) -> PathBuf {
        let executable = self.0.join("program.exe");
        fs::write(&executable, image).unwrap();
        executable
    }

    fn run(&self, executable: &Path) -> Output {
        Command::new(executable)
            .current_dir(&self.0)
            .output()
            .unwrap()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Default)]
struct Body {
    params: Vec<ScalarTy>,
    slots: Vec<SlotDecl>,
    regs: u32,
    insts: Vec<IrInst>,
}

impl Body {
    fn with_params(count: usize) -> Self {
        Self {
            params: vec![ScalarTy::I64; count],
            regs: count as u32,
            ..Self::default()
        }
    }

    fn dst(&mut self, make: impl FnOnce(Reg) -> IrInst) -> Reg {
        let dst = Reg(self.regs);
        self.regs += 1;
        self.insts.push(make(dst));
        dst
    }

    fn constant(&mut self, ty: ScalarTy, value: u64) -> Reg {
        self.dst(|dst| IrInst::ConstInt { dst, ty, value })
    }

    fn string(&mut self, module: &mut IrModule, value: &str) -> [Reg; 2] {
        let str_id = module.intern_str(value);
        let ptr = self.dst(|dst| IrInst::StrAddr { dst, str_id });
        let len = self.constant(ScalarTy::U64, value.len() as u64);
        [ptr, len]
    }

    fn slot(&mut self, size_bytes: u32) -> Reg {
        let id = Slot(self.slots.len() as u32);
        self.slots.push(SlotDecl {
            id,
            size_bytes,
            debug_name: "buffer".into(),
        });
        self.dst(|dst| IrInst::SlotAddr { dst, slot: id })
    }

    fn offset(&mut self, base: Reg, offset_bytes: u32) -> Reg {
        self.dst(|dst| IrInst::PtrOffset {
            dst,
            base,
            offset_bytes,
        })
    }

    fn bin(&mut self, op: IrBinOp, lhs: Reg, rhs: Reg) -> Reg {
        self.dst(|dst| IrInst::Binary { dst, op, lhs, rhs })
    }

    fn effect(&mut self, effect: EffectOp) {
        self.insts.push(IrInst::Effect(effect));
    }

    fn print(&mut self, [ptr, len]: [Reg; 2], stderr: bool, newline: bool) {
        self.effect(EffectOp::PrintStr {
            ptr,
            len,
            stderr,
            newline,
        });
    }

    fn exists(
        &mut self,
        [prefix_ptr, prefix_len]: [Reg; 2],
        [path_ptr, path_len]: [Reg; 2],
    ) -> Reg {
        self.dst(|dst| {
            IrInst::Effect(EffectOp::FsExists {
                prefix_ptr,
                prefix_len,
                path_ptr,
                path_len,
                dst,
            })
        })
    }

    fn write(
        &mut self,
        [prefix_ptr, prefix_len]: [Reg; 2],
        [path_ptr, path_len]: [Reg; 2],
        [data_ptr, data_len]: [Reg; 2],
    ) -> Reg {
        self.dst(|dst| {
            IrInst::Effect(EffectOp::FsWriteStr {
                prefix_ptr,
                prefix_len,
                path_ptr,
                path_len,
                data_ptr,
                data_len,
                dst,
            })
        })
    }

    fn report_bool(&mut self, val: Reg) {
        self.effect(EffectOp::PrintBool { val, newline: true });
    }

    fn finish(self, module: &mut IrModule, ret_ty: ScalarTy, term: IrTerm) -> FuncId {
        let id = FuncId(module.funcs.len() as u32);
        module.funcs.push(IrFunc {
            id,
            name: format!("fn{}", id.0),
            params: self.params,
            ret_ty,
            slots: self.slots,
            num_regs: self.regs,
            blocks: vec![IrBlock {
                id: BlockId(0),
                insts: self.insts,
                term,
            }],
            is_test: false,
        });
        id
    }

    fn entry(self, module: &mut IrModule, ret_ty: ScalarTy, term: IrTerm) {
        module.entry = Some(self.finish(module, ret_ty, term));
    }
}

fn image(module: &IrModule) -> Vec<u8> {
    verify::verify(module).unwrap();
    pe::emit_windows_exe(module).unwrap()
}

fn assert_output(output: Output, status: u32, stdout: &str, stderr: &str) {
    assert_eq!(
        output.status.code().map(|code| code as u32),
        Some(status),
        "{output:?}"
    );
    assert_eq!(output.stdout, stdout.as_bytes(), "{output:?}");
    assert_eq!(output.stderr, stderr.as_bytes(), "{output:?}");
}

fn run(module: &IrModule) -> Output {
    let scratch = Scratch::new();
    scratch.run(&scratch.install(&image(module)))
}

fn hello() -> IrModule {
    let mut module = IrModule::new();
    let mut body = Body::default();
    let text = body.string(&mut module, "Hello, World!");
    body.print(text, false, true);
    body.entry(&mut module, ScalarTy::Unit, IrTerm::Return(None));
    module
}

#[test]
fn hello_world_is_small_and_deterministic() {
    let mut module = hello();
    let executable = image(&module);
    assert!(
        executable.len() < 10_000,
        "{}-byte Hello World",
        executable.len()
    );
    assert_eq!(image(&module), executable);
    let scratch = Scratch::new();
    let path = scratch.install(&executable);
    assert_output(scratch.run(&path), 0, "Hello, World!\n", "");

    let mut dead = Body::default();
    let message = dead.string(&mut module, "unreachable test body");
    dead.print(message, true, false);
    let dead_id = dead.finish(&mut module, ScalarTy::Unit, IrTerm::Return(None));
    module.funcs[dead_id.0 as usize].is_test = true;
    module.funcs[0].blocks.push(IrBlock {
        id: BlockId(1),
        insts: vec![IrInst::Call {
            dst: None,
            callee: dead_id,
            args: Vec::new(),
        }],
        term: IrTerm::Return(None),
    });
    assert_eq!(image(&module), executable);
    module.entry = Some(dead_id);
    assert_output(run(&module), 0, "", "unreachable test body");
    module.entry = None;
    assert!(x64::emit_module(&module).is_err());
}

#[test]
fn win64_calls_pass_zero_four_five_and_nine_arguments() {
    let mut module = IrModule::new();
    let mut entry = Body::default();
    for arity in [0, 4, 5, 9] {
        let mut callee = Body::with_params(arity);
        let mut number = callee.constant(ScalarTy::I64, 7);
        let ten = callee.constant(ScalarTy::I64, 10);
        for index in 0..arity {
            number = callee.bin(IrBinOp::Mul, number, ten);
            number = callee.bin(IrBinOp::Add, number, Reg(index as u32));
        }
        if arity == 9 {
            // Spill to a large frame in the callee as well as passing stack args from the caller.
            let storage = callee.slot(65_536);
            callee.insts.push(IrInst::Store64 {
                addr: storage,
                val: number,
            });
            number = callee.dst(|dst| IrInst::Load64 {
                dst,
                ty: ScalarTy::I64,
                addr: storage,
            });
        }
        let callee = callee.finish(&mut module, ScalarTy::I64, IrTerm::Return(Some(number)));
        let args = (1..=arity)
            .map(|n| entry.constant(ScalarTy::I64, n as u64))
            .collect();
        let val = entry.dst(|dst| IrInst::Call {
            dst: Some(dst),
            callee,
            args,
        });
        entry.effect(EffectOp::PrintI64 { val, newline: true });
    }
    let status = entry.constant(ScalarTy::I64, 0x8765_4321_0000_002a);
    entry.entry(&mut module, ScalarTy::I64, IrTerm::Return(Some(status)));
    assert_output(run(&module), 42, "7\n71234\n712345\n7123456789\n", "");
}

#[test]
fn large_frames_probe_each_page_and_describe_unwinding() {
    let mut module = IrModule::new();
    let mut body = Body::default();
    let slot = body.slot(65_536);
    let end = body.offset(slot, 65_528);
    let marker = body.constant(ScalarTy::I64, 123);
    body.insts.push(IrInst::Store64 {
        addr: slot,
        val: marker,
    });
    body.insts.push(IrInst::MemCopy {
        dst_addr: end,
        src_addr: slot,
        size_bytes: 8,
    });
    let val = body.dst(|dst| IrInst::Load64 {
        dst,
        addr: end,
        ty: ScalarTy::I64,
    });
    body.effect(EffectOp::PrintI64 { val, newline: true });
    body.entry(&mut module, ScalarTy::Unit, IrTerm::Return(None));
    let scratch = Scratch::new();
    let executable = scratch.install(&image(&module));
    assert_output(scratch.run(&executable), 0, "123\n", "");
    let object = x64::emit_module(&module).unwrap();
    assert!(
        object
            .unwind
            .windows(2)
            .all(|pair| pair[0].end <= pair[1].begin)
    );
    assert!(
        object
            .code
            .windows(10)
            .any(|bytes| bytes == [0x48, 0x81, 0xec, 0x00, 0x10, 0x00, 0x00, 0x85, 0x04, 0x24,])
    );
    if let Some(headers) = readobj(&executable) {
        assert!(headers.contains("SET_FPREG"), "{headers}");
        assert!(headers.contains("PUSH_NONVOL reg=RBP"), "{headers}");
    }
}

#[test]
fn exact_utf8_and_decimal_output_including_empty_slices() {
    let mut module = IrModule::new();
    let mut body = Body::default();
    let text = body.string(&mut module, "ğüşİçöĞÜŞİÇÖ");
    let null = body.constant(ScalarTy::Ptr, 0);
    let empty = body.constant(ScalarTy::U64, 0);
    body.print(text, false, true);
    body.print([null, empty], false, false);
    body.print([null, empty], true, true);
    body.print(text, true, false);
    body.print([null, empty], true, false);
    for n in [i64::MIN, -9, 0, 1, i64::MAX] {
        let val = body.constant(ScalarTy::I64, n as u64);
        body.effect(EffectOp::PrintI64 { val, newline: true });
    }
    for n in [0, u64::MAX] {
        let val = body.constant(ScalarTy::U64, n);
        body.effect(EffectOp::PrintU64 { val, newline: true });
    }
    for n in [0, 1] {
        let val = body.constant(ScalarTy::Bool, n);
        body.report_bool(val);
    }
    body.entry(&mut module, ScalarTy::Unit, IrTerm::Return(None));
    assert_output(
        run(&module),
        0,
        "ğüşİçöĞÜŞİÇÖ\n-9223372036854775808\n-9\n0\n1\n9223372036854775807\n0\n18446744073709551615\nfalse\ntrue\n",
        "\nğüşİçöĞÜŞİÇÖ",
    );
}

#[test]
fn arithmetic_handles_masked_shifts_signed_remainders_and_sparse_register_ids() {
    use IrBinOp::*;
    use ScalarTy::{I64, U64};
    let mut module = IrModule::new();
    let mut body = Body::default();
    for (op, ty, lhs, rhs) in [
        (Shl, I64, 1, 65),
        (AShr, I64, -8i64 as u64, 65),
        (LShr, U64, 1 << 63, 127),
        (SDiv, I64, -17i64 as u64, 5),
        (SRem, I64, -17i64 as u64, 5),
        (UDiv, U64, u64::MAX, 5),
        (URem, U64, u64::MAX, 6),
    ] {
        let lhs = body.constant(ty, lhs);
        let rhs = body.constant(ty, rhs);
        let val = body.bin(op, lhs, rhs);
        body.effect(match ty {
            I64 => EffectOp::PrintI64 { val, newline: true },
            _ => EffectOp::PrintU64 { val, newline: true },
        });
    }
    body.regs = 1_000_000;
    let status = body.constant(I64, 7);
    body.regs = u32::MAX;
    body.entry(&mut module, I64, IrTerm::Return(Some(status)));
    assert_output(
        run(&module),
        7,
        "2\n-4\n1\n-3\n-2\n3689348814741910323\n3\n",
        "",
    );
}

#[test]
fn traps_are_silent_and_keep_prior_stdout() {
    use IrBinOp::*;
    use ScalarTy::{I64, U64};
    for (op, ty, lhs, rhs) in [
        (SDiv, I64, 1, 0),
        (SRem, I64, 1, 0),
        (UDiv, U64, 1, 0),
        (URem, U64, 1, 0),
        (SDiv, I64, i64::MIN as u64, (-1i64) as u64),
        (SRem, I64, i64::MIN as u64, (-1i64) as u64),
    ] {
        let mut module = IrModule::new();
        let mut callee = Body::default();
        let lhs = callee.constant(ty, lhs);
        let rhs = callee.constant(ty, rhs);
        callee.bin(op, lhs, rhs);
        let callee = callee.finish(&mut module, ScalarTy::Unit, IrTerm::Return(None));
        let mut body = Body::default();
        let text = body.string(&mut module, "before division");
        body.print(text, false, true);
        body.insts.push(IrInst::Call {
            dst: None,
            callee,
            args: Vec::new(),
        });
        body.entry(&mut module, ScalarTy::Unit, IrTerm::Return(None));
        assert_output(run(&module), trap::DIV_ERROR, "before division\n", "");
    }

    for status in [trap::ASSERT_FAILED, trap::CAP_SCOPE_VIOLATION] {
        let mut module = IrModule::new();
        let mut body = Body::default();
        let text = body.string(&mut module, "before guard");
        body.print(text, false, false);
        let false_test = body.constant(ScalarTy::Bool, 0);
        body.entry(
            &mut module,
            ScalarTy::Unit,
            IrTerm::Branch {
                cond: false_test,
                then_bb: BlockId(1),
                else_bb: BlockId(2),
            },
        );
        module.funcs[0].blocks.extend([
            IrBlock {
                id: BlockId(1),
                insts: vec![],
                term: IrTerm::Return(None),
            },
            IrBlock {
                id: BlockId(2),
                insts: vec![],
                term: IrTerm::Trap { code: status },
            },
        ]);
        assert_output(run(&module), status, "before guard", "");
    }
}

#[test]
fn console_output_code_page_is_restored_on_return_and_traps() {
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let scratch = Scratch::new();
    for status in [
        0,
        trap::DIV_ERROR,
        trap::ASSERT_FAILED,
        trap::CAP_SCOPE_VIOLATION,
    ] {
        let mut module = IrModule::new();
        let mut body = Body::default();
        let text = body.string(&mut module, "before exit");
        body.print(text, false, true);
        let term = if status == 0 {
            IrTerm::Return(None)
        } else {
            IrTerm::Trap { code: status }
        };
        body.entry(&mut module, ScalarTy::Unit, term);
        scratch.install(&image(&module));
        // cmd owns a hidden console. chcp after the child reports its shared output code page.
        let output = Command::new("cmd.exe")
            .current_dir(&scratch.0)
            .creation_flags(CREATE_NO_WINDOW)
            .args(["/D", "/C", "chcp 437>nul && (.\\program.exe & chcp)"])
            .output()
            .unwrap();
        assert!(output.status.success(), "exit {status}: {output:?}");
        assert!(
            output.stdout.starts_with(b"before exit\n"),
            "exit {status}: {output:?}"
        );
        assert!(
            output.stdout.trim_ascii_end().ends_with(b" 437"),
            "exit {status}: {output:?}"
        );
    }
}

#[test]
fn fs_writes_and_probes_unicode_paths_in_a_temporary_directory() {
    let scratch = Scratch::new();
    let directory = scratch.0.join("kök");
    fs::create_dir(&directory).unwrap();
    let mut module = IrModule::new();
    let mut body = Body::default();
    let null = body.constant(ScalarTy::Ptr, 0);
    let zero = body.constant(ScalarTy::U64, 0);
    let root = [null, zero];
    let prefix = body.string(&mut module, "kök");
    let relative = body.string(&mut module, "türkçe.txt");
    let content = "ğüşİçö\0\n".repeat(32_768);
    let data = body.string(&mut module, &content);
    let exists = body.exists(prefix, relative);
    body.report_bool(exists);
    let written = body.write(prefix, relative, data);
    body.report_bool(written);
    let exists = body.exists(prefix, relative);
    body.report_bool(exists);
    let root_relative = body.string(&mut module, "kök\\..\\kök\\türkçe.txt");
    let exists = body.exists(root, root_relative);
    body.report_bool(exists);
    let exists = body.exists(root, prefix);
    body.report_bool(exists);
    let empty_file = body.string(&mut module, "empty.txt");
    let written = body.write(root, empty_file, data);
    body.report_bool(written);
    let written = body.write(root, empty_file, root);
    body.report_bool(written);
    let missing_parent = body.string(&mut module, "missing\\file.txt");
    let written = body.write(root, missing_parent, data);
    body.report_bool(written);
    body.entry(&mut module, ScalarTy::Unit, IrTerm::Return(None));
    assert_output(
        scratch.run(&scratch.install(&image(&module))),
        0,
        "false\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\nfalse\n",
        "",
    );
    assert_eq!(
        fs::read(directory.join("türkçe.txt")).unwrap(),
        content.as_bytes()
    );
    assert_eq!(fs::metadata(scratch.0.join("empty.txt")).unwrap().len(), 0);
    assert!(!scratch.0.join("missing").exists());
}

#[test]
fn fs_rejects_scope_escape_before_path_validation() {
    for path in [
        "foo..bar",
        "C:example",
        "\\absolute",
        "/absolute",
        "\0..",
        "..\0",
    ] {
        let mut module = IrModule::new();
        let mut body = Body::default();
        let message = body.string(&mut module, "before scope");
        body.print(message, false, false);
        let prefix = body.string(&mut module, "restricted");
        let path = body.string(&mut module, path);
        body.exists(prefix, path);
        body.entry(&mut module, ScalarTy::Unit, IrTerm::Return(None));
        assert_output(run(&module), trap::CAP_SCOPE_VIOLATION, "before scope", "");
    }
}

#[test]
fn fs_rejects_nonrepresentable_paths_and_accepts_259_utf16_units() {
    let scratch = Scratch::new();
    let canonical = fs::canonicalize(&scratch.0).unwrap();
    let windows_path = canonical.to_str().unwrap(); // Verbatim absolute path.
    let base = format!("{windows_path}\\");
    let name_len = 259 - base.encode_utf16().count();
    // Three-byte BMP characters distinguish the UTF-8 byte length from the UTF-16 limit.
    let at_limit = format!("{base}{}", "界".repeat(name_len));
    let over_limit = format!("{at_limit}界");
    fs::write(&at_limit, b"present").unwrap();
    fs::write(&over_limit, b"also present").unwrap();

    let mut module = IrModule::new();
    let mut body = Body::default();
    let null = body.constant(ScalarTy::Ptr, 0);
    let zero = body.constant(ScalarTy::U64, 0);
    let root = [null, zero];
    for path in [
        &at_limit,
        &over_limit,
        &format!("{at_limit}\0"),
        &String::new(),
    ] {
        let path = body.string(&mut module, path);
        let exists = body.exists(root, path);
        body.report_bool(exists);
    }
    let [invalid, _] = body.string(&mut module, "ğ");
    let invalid = body.offset(invalid, 1);
    let one = body.constant(ScalarTy::U64, 1);
    let exists = body.exists(root, [invalid, one]);
    body.report_bool(exists);
    let written = body.write(root, [invalid, one], root);
    body.report_bool(written);
    body.entry(&mut module, ScalarTy::Unit, IrTerm::Return(None));
    assert_output(
        scratch.run(&scratch.install(&image(&module))),
        0,
        "true\nfalse\nfalse\nfalse\nfalse\nfalse\n",
        "",
    );
}

fn readobj(path: &Path) -> Option<String> {
    let mut readobj = Command::new("llvm-readobj.exe");
    let output = readobj
        .args([
            "--file-headers",
            "--sections",
            "--coff-imports",
            "--unwind",
            "--coff-resources",
            "--coff-basereloc",
        ])
        .arg(path)
        .output();
    match output {
        Ok(output) => {
            assert!(output.status.success(), "{output:?}");
            Some(String::from_utf8(output.stdout).unwrap())
        }
        Err(err) if err.kind() == ErrorKind::NotFound => None,
        Err(err) => panic!("could not run llvm-readobj: {err}"),
    }
}

#[test]
fn llvm_checks_the_native_pe_layout_when_available() {
    let scratch = Scratch::new();
    let executable = scratch.install(&image(&hello()));
    let Some(headers) = readobj(&executable) else {
        return;
    };
    for required in [
        "COFF-x86-64",
        "IMAGE_SUBSYSTEM_WINDOWS_CUI",
        "0x140000000",
        "IMAGE_DLL_CHARACTERISTICS_DYNAMIC_BASE",
        "IMAGE_DLL_CHARACTERISTICS_HIGH_ENTROPY_VA",
        "IMAGE_DLL_CHARACTERISTICS_NX_COMPAT",
        "Name: .text",
        "Name: .rdata",
        "Name: .pdata",
        "Name: .rsrc",
        "Name: .reloc",
        "Name: kernel32.dll",
        "Symbol: GetConsoleOutputCP",
        "Symbol: SetConsoleOutputCP",
        "Symbol: GetStdHandle",
        "Symbol: WriteFile",
        "Symbol: ExitProcess",
        "RuntimeFunction {",
        "ALLOC_SMALL",
        "ABSOLUTE",
        "Type: MANIFEST (ID 24)",
        "Name: (ID 1)",
        "Language: (ID 1033)",
        "Codepage: 65001",
    ] {
        assert!(headers.contains(required), "missing {required}:\n{headers}");
    }
    for unexpected in [
        "IMAGE_SCN_MEM_WRITE",
        "Symbol: CreateFileW",
        "Symbol: MultiByteToWideChar",
        "Symbol: CloseHandle",
        "Symbol: GetFileAttributesW",
    ] {
        assert!(!headers.contains(unexpected), "{unexpected}:\n{headers}");
    }
    let bytes = fs::read(executable).unwrap();
    for manifest_text in [
        "UTF-8",
        "longPathAware",
        "8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a",
    ] {
        assert!(
            bytes
                .windows(manifest_text.len())
                .any(|window| window == manifest_text.as_bytes())
        );
    }
}
