//! CLI for the content-addressed evidence store.
//!
//! Evidence commands run independently of the encrypted Vault's keys and wire protocols.

use std::process::ExitCode;

fn main() -> ExitCode {
    ExitCode::from(ava_custody::evidence::run_cli() as u8)
}
