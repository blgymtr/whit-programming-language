/// Run the command line. `args[0]` is the program name, as in `std::env::args`.
///
/// Returns the process exit code (SPEC "Exit Codes"); a `u32` program exit code is cast to `i32`
/// bit for bit.
pub fn run_cli(_args: &[String]) -> i32 {
    eprintln!("whit v0.1.0 (not yet wired)");
    1
}
