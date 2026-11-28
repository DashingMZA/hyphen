// No console window in release builds.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::process::ExitCode;

fn main() -> ExitCode {
    hyphen_app::shell::run(hyphen_app::shell::Args::from_env())
}
