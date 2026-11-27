//! `smg`: interactive command-line front end of share-my-glue.
//!
//! Starts a node with the real Windows clipboard and DPAPI-protected storage, then
//! reads one command per line on stdin. Events are printed as they happen, in
//! French, and never carry clipboard content.

#[cfg_attr(not(windows), allow(dead_code))]
mod command;
#[cfg_attr(not(windows), allow(dead_code))]
mod display;
#[cfg_attr(not(windows), allow(dead_code))]
mod input;

#[cfg(windows)]
mod app;

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    app::run()
}

#[cfg(not(windows))]
fn main() -> std::process::ExitCode {
    eprintln!("smg nécessite Windows 11 : ce système n'est pas pris en charge.");
    std::process::ExitCode::FAILURE
}
