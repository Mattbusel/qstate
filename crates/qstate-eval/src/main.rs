//! `qstate-eval`: run the security suite, the performance harness, the lab network measurements
//! and the tradeoff sweep, and write reports (see `qstate-eval help`).
//!
//! The binary installs a counting global allocator (`cap` with its `stats` feature, over the
//! system allocator, no limit) so reports can state heap figures; its atomic counters add a small
//! cost to every allocation, which every report states.
//!
//! Experimental research software. Not audited. Not production-certified.
#![forbid(unsafe_code)]

use std::alloc::System;
use std::process::ExitCode;

use cap::Cap;
use qstate_eval::resources::{HeapProbe, register_heap_probe};

#[global_allocator]
static ALLOC: Cap<System> = Cap::new(System, usize::MAX);

struct CapProbe;

impl HeapProbe for CapProbe {
    fn live_bytes(&self) -> u64 {
        ALLOC.allocated() as u64
    }
    fn peak_bytes(&self) -> u64 {
        ALLOC.max_allocated() as u64
    }
    fn total_allocated_bytes(&self) -> u64 {
        ALLOC.total_allocated() as u64
    }
    fn describe(&self) -> String {
        "cap 0.1.2 (stats) counting allocator over the system allocator".into()
    }
}

static PROBE: CapProbe = CapProbe;

fn main() -> ExitCode {
    register_heap_probe(&PROBE);
    let argv: Vec<String> = std::env::args().collect();
    // Program name without its path (an absolute path can carry a user name); arguments verbatim.
    let command_line = std::iter::once("qstate-eval".to_string()).chain(argv.iter().skip(1).cloned()).collect();
    qstate_eval::cli::run(&argv[1..], command_line)
}
