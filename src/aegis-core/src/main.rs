mod actions;
mod defender;
mod diagnostics;
mod emergency;
mod error;
mod ipc;
mod log;
mod notifications;
mod recovery;
mod reports;
mod scan;
mod settings;
mod smart;
mod startup;
mod storage;
mod system;
mod threats;

use std::sync::atomic::AtomicBool;
use std::sync::Arc;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some(scan::elevation::ELEVATED_SCAN_FLAG) {
        std::process::exit(scan::elevation::elevated_helper_main(&args));
    }
    if args.len() != 1 || args[0] != "--stdio" {
        eprintln!(
            "aegis-core {} - AegisAV core process\nUsage: aegis-core --stdio",
            env!("CARGO_PKG_VERSION")
        );
        std::process::exit(2);
    }

    let shutdown = Arc::new(AtomicBool::new(false));
    let exit_code = ipc::server::run_stdio(shutdown);
    std::process::exit(exit_code);
}
