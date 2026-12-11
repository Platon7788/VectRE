//! What one emulated call did, for MCP, the GUI and the CLI alike.
//!
//! The report is built once, from rdex's `Emulated` and `Measured`, right
//! after the run; every surface shows the same [`Row`]s ([`Report::rows`]).
//! Figures that are the same for two runs of the same call are in [`Exact`];
//! wall times and engine counters, which are not, are in [`Timing`]. Each row
//! says which it is ([`Quality`]); nothing the run did not measure is shown as
//! a zero.

mod build;
pub mod diagnosis;
mod rows;
mod stop;
mod trail;

pub use build::{Context, build};
pub use diagnosis::{CallShape, Cause, Diagnosis, Hint, Slot, Space, marker};
pub use rows::{Quality, Row, Section, Value};
pub use stop::{Stop, Syscall, budget_reason};
pub use trail::{LoggedCall, MAX_CALL_LOG, MAX_WRITE_BYTES, MAX_WRITE_LIST, WrittenRange};

use std::time::Duration;

use crate::GuestText;

/// Longest lists kept; the rest is counted in a `*_cut` figure.
pub const MAX_IMPORTS: usize = 32;
pub const MAX_HANDLERS: usize = 16;
pub const MAX_HOT: usize = 8;

/// The report of one run.
#[derive(Debug, Clone, PartialEq)]
pub struct Report {
    pub exact: Exact,
    /// `None` when the environment did not measure the run.
    pub timing: Option<Timing>,
    pub stamp: Stamp,
}

/// Everything that is the same for two runs of the same call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exact {
    pub stop: Stop,
    pub steps: Steps,
    pub limits: Limits,
    pub coverage: Coverage,
    pub calls: Calls,
    pub writes: Writes,
    pub exceptions: Exceptions,
    /// The registers where the run stopped. Not a result: only a returned
    /// run has one.
    pub registers: Registers,
    /// Why the run stopped, in terms of what to change for the next one;
    /// `None` when the stop says it all.
    pub diagnosis: Option<Diagnosis>,
    /// The dump's process the call ran in; `None` for a PE alone.
    pub process: Option<ProcessContext>,
}

/// A call in a dump's process: the thread whose TEB, stack world and
/// environment the guest sees, and how rdex proved its TEB.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessContext {
    /// The thread id, as the dump lists it.
    pub thread: u32,
    /// Its TEB in the call's world.
    pub teb: u64,
    /// `listed`, `wow64_sibling`, `listed_width_proven_by_other_threads`,
    /// `declared_by_producer`, `unverified` or `unrecognised`.
    pub teb_proof: &'static str,
    /// The base of the module the function is in.
    pub module_base: u64,
    /// Heaps of the dump the heap API answers for (0: the walk found none
    /// or was not available).
    pub heaps: u64,
}

const GPR64: [&str; 16] = [
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13",
    "r14", "r15",
];
const GPR32: [&str; 8] = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"];

/// Name of general register `n` at `bits`: `ecx`, `r9`, …; `?` past the
/// last one.
pub fn gpr_name(bits: u32, n: u8) -> &'static str {
    let names: &[&'static str] = if bits == 32 { &GPR32 } else { &GPR64 };
    names.get(usize::from(n)).copied().unwrap_or("?")
}

/// Instructions executed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Steps {
    pub total: u64,
    /// The guest's own instructions.
    pub guest: u64,
    /// One for each API call and each return from a call-back.
    pub api: u64,
}

/// How much of one limit the run spent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Used {
    pub used: u64,
    pub limit: u64,
}

/// The call's own limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub steps: Used,
    pub accesses: Used,
    pub bytes_written: Used,
    /// The peak of committed `VirtualAlloc` memory.
    pub commit: Used,
    /// What the list of written ranges cost.
    pub returned: Used,
    pub calls_listed: Used,
}

/// Which instructions ran.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Coverage {
    /// Distinct instruction addresses.
    pub distinct: u64,
    /// Of those, inside the image's executable sections.
    pub in_code: u64,
    /// The most executed addresses, most first.
    pub hottest: Vec<Hot>,
}

/// One often executed address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hot {
    pub va: u64,
    pub count: u64,
}

/// API calls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Calls {
    /// Every call, the cut ones included.
    pub total: u64,
    /// Calls rdex listed one by one, and those its call limit left out.
    pub listed: u64,
    pub cut: u64,
    /// Calls answered without a model of the API: an unchecked placeholder
    /// value or no answer. A result that depends on them is a guess.
    pub placeholder: u64,
    pub by_model: ByModel,
    pub imports: Vec<Import>,
    /// Imports past [`MAX_IMPORTS`].
    pub imports_cut: u64,
    /// The last listed call.
    pub last: Option<LastCall>,
    /// The first [`MAX_CALL_LOG`] listed calls in order, with arguments and
    /// answers.
    pub log: Vec<LoggedCall>,
    /// Listed calls past the log.
    pub log_cut: u64,
}

/// How calls were answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ByModel {
    pub shim: u64,
    pub world: u64,
    pub dispatcher: u64,
    pub crt_contract: u64,
    pub unchecked: u64,
    pub unmodelled: u64,
    /// Calls that ran the dump's own code: the target the import slot held
    /// when the process was dumped (`run_captured`).
    pub captured: u64,
}

/// One import, with exact counts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Import {
    pub name: GuestText,
    pub libraries: Vec<GuestText>,
    pub calls: u64,
    /// Call site and step of the first call.
    pub first: Option<(u64, u64)>,
    pub by_model: ByModel,
}

/// The last listed call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LastCall {
    pub name: GuestText,
    pub call_site: u64,
    pub step: u64,
}

/// Memory the run wrote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Writes {
    /// Ranges listed, and bytes in them.
    pub ranges: u64,
    pub bytes: u64,
    /// Bytes written inside the image's executable sections.
    pub code_bytes: u64,
    /// Ranges a limit left out.
    pub cut: u64,
    /// The first [`MAX_WRITE_LIST`] ranges, with the string found in each.
    pub list: Vec<WrittenRange>,
    /// Listed ranges past the list.
    pub list_cut: u64,
}

/// Exception handlers the guest ran.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exceptions {
    pub handler_calls: u64,
    pub handlers: Vec<Handler>,
    /// Handler runs past those listed.
    pub cut: u64,
}

/// One handler run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Handler {
    pub code: u32,
    pub fault: u64,
    pub handler: u64,
    /// How it ended, snake case.
    pub end: &'static str,
}

/// General registers where the run stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registers {
    /// `rax`, `rcx`, `rdx`, `rbx`, `rsp`, … : 16 for x64, 8 for x86.
    pub gpr: Vec<u64>,
    pub rip: u64,
    pub rflags: u64,
    /// What rdex added to every unset marker of this run: 0, unless the
    /// process maps the plain markers' range (a dump), then the first
    /// multiple of 16 MiB that leaves them all unmapped.
    pub sentinel_base: u64,
}

impl Registers {
    /// 32 for an x86 run (eight registers), 64 otherwise.
    pub fn bits(&self) -> u32 {
        if self.gpr.len() == 8 { 32 } else { 64 }
    }
}

/// Wall times and engine counters: they differ from run to run.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Timing {
    /// From the call to the first guest step.
    pub setup: Duration,
    /// The run itself, the API layer included.
    pub run: Duration,
    /// Decoder runs (decode-cache misses).
    pub decodes: u64,
    /// Fetches that took the slow path.
    pub slow_fetches: u64,
    /// The environment's budget spent, setup included; `None` when the
    /// memory cannot count host bytes.
    pub budget: Option<Spent>,
}

/// The environment's budget spent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Spent {
    pub instructions: u64,
    pub wall: Duration,
    pub calls: u64,
    pub host_bytes: u64,
}

/// What produced the report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stamp {
    pub vectre: &'static str,
    pub facts: u32,
    /// `../remu64` at build time: a commit, `-dirty` with tracked edits, or
    /// `unknown`.
    pub remu64: &'static str,
}

impl Stamp {
    pub fn current() -> Self {
        Self {
            vectre: env!("CARGO_PKG_VERSION"),
            facts: rdex::facts::FACTS_VERSION,
            remu64: env!("VECTRE_REMU64_COMMIT"),
        }
    }
}

impl Report {
    /// A report with every section and list filled, for renderer tests: the
    /// figures are made up, and `stop` and `steps` are the caller's.
    pub fn sample(stop: Stop, steps: u64) -> Self {
        let used = |used, limit| Used { used, limit };
        let models = ByModel {
            shim: 2,
            world: 0,
            dispatcher: 0,
            crt_contract: 1,
            unchecked: 1,
            unmodelled: 0,
            captured: 0,
        };
        Self {
            exact: Exact {
                stop,
                steps: Steps { total: steps, guest: steps.saturating_sub(4), api: steps.min(4) },
                limits: Limits {
                    steps: used(steps, 1_000_000),
                    accesses: used(40, 1 << 20),
                    bytes_written: used(16, 1 << 20),
                    commit: used(4096, 1 << 24),
                    returned: used(80, 1 << 16),
                    calls_listed: used(4, 1024),
                },
                process: None,
                coverage: Coverage {
                    distinct: 12,
                    in_code: 11,
                    hottest: vec![Hot { va: 0x401010, count: 5 }],
                },
                calls: Calls {
                    total: 4,
                    listed: 4,
                    cut: 0,
                    placeholder: 1,
                    by_model: models,
                    imports: vec![Import {
                        name: GuestText::new("GetTickCount"),
                        libraries: vec![GuestText::new("KERNEL32.dll")],
                        calls: 4,
                        first: Some((0x401020, 3)),
                        by_model: models,
                    }],
                    imports_cut: 0,
                    last: Some(LastCall {
                        name: GuestText::new("GetTickCount"),
                        call_site: 0x401040,
                        step: 9,
                    }),
                    log: vec![LoggedCall {
                        step: 9,
                        call_site: 0x401040,
                        name: GuestText::new("GetTickCount"),
                        library: Some(GuestText::new("KERNEL32.dll")),
                        args: vec![0, 1, 2, 3],
                        model: "shim",
                        returned: Some(0x1234),
                        captured: None,
                    }],
                    log_cut: 0,
                },
                writes: Writes {
                    ranges: 1,
                    bytes: 16,
                    code_bytes: 0,
                    cut: 0,
                    list: vec![WrittenRange {
                        va: 0x7000,
                        len: 16,
                        region: "heap",
                        by: "guest",
                        freed: false,
                        rewritten: false,
                        section: None,
                        buffer: None,
                        bytes: b"\0\0secret key\0\0\0\0".to_vec(),
                        text: Some(GuestText::line("ascii:\"secret key\"")),
                    }],
                    list_cut: 0,
                },
                exceptions: Exceptions {
                    handler_calls: 1,
                    handlers: vec![Handler {
                        code: 0xc000_0005,
                        fault: 0x401030,
                        handler: 0x401100,
                        end: "continue_execution",
                    }],
                    cut: 0,
                },
                registers: Registers {
                    gpr: vec![0; 8],
                    rip: 0x401050,
                    rflags: 0x246,
                    sentinel_base: 0,
                },
                diagnosis: Some(Diagnosis {
                    cause: Cause::Unset {
                        address: 0x5EED_010C,
                        access: "read",
                        slot: Slot::Register(1),
                        offset: 0xC,
                        via: Some(1),
                        argument: None,
                        certain: true,
                    },
                    hints: vec![Hint::Thiscall],
                }),
            },
            timing: Some(Timing {
                setup: Duration::from_micros(150),
                run: Duration::from_micros(900),
                decodes: 12,
                slow_fetches: 0,
                budget: Some(Spent {
                    instructions: steps,
                    wall: Duration::from_micros(1100),
                    calls: 4,
                    host_bytes: 65_536,
                }),
            }),
            stamp: Stamp::current(),
        }
    }
}
