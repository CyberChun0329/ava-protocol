//! CLI for the encrypted Vault. Exposes `material-custody [--worker]` and `custody-operator`.
//!
//! A separate binary, `ava-evidence`, handles the content-addressed evidence store.

use std::io::{self, Write};
use std::process::ExitCode;

fn main() -> ExitCode {
    let args = std::env::args_os()
        .skip(1)
        .map(|arg| arg.into_string())
        .collect::<Result<Vec<_>, _>>();
    let code = match args.as_deref() {
        Ok([command, rest @ ..]) if command == "material-custody" => {
            ava_custody::material_custody::run_cli(rest)
        }
        Ok([command, rest @ ..]) if command == "custody-operator" => {
            ava_custody::operator::run_cli(rest)
        }
        _ => {
            let _ = io::stderr().write_all(b"E_CUSTODY\n");
            1
        }
    };
    ExitCode::from(code as u8)
}
