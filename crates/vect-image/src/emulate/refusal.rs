//! Typed admission and setup failures, without guest-controlled diagnostic text.

use std::fmt;

use rdex::facts::{BudgetResource, EnvironmentCause, ProbeRefusal};

/// A refused request. No register or buffer data is available in this case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    Cancelled,
    NotPe,
    AbiWidth,
    EntryNotExecutable {
        va: u64,
    },
    ArgumentWidth {
        argument: usize,
    },
    TooManyArguments,
    BufferLimit,
    /// A limit or the argument count outside what rdex admits.
    LimitOutOfRange,
    InstructionLimitMismatch {
        requested: u64,
        validated: u64,
    },
    EnvironmentSetup,
    CallSetup,
    Budget {
        stage: &'static str,
        resource: BudgetResource,
        limit: u64,
        spent: u64,
    },
    MissingReturnRegister,
    MissingReturnBuffer,
    Emulator,
    /// A run in a dump's process asked of a PE file.
    NotADump,
    /// The image has no process to run in: a raw region.
    NoProcess,
    /// No thread of the dump has a TEB rdex proves in the call's world.
    NoProvenThread,
    /// The asked thread's TEB is not proven in the call's world; `why` is
    /// rdex's reason (no guest bytes, no host path).
    ThreadRefused {
        thread: u32,
        why: String,
    },
    /// The function's address is in no module of the dump.
    EntryOutsideModules {
        va: u64,
    },
    /// The function's module has no readable PE headers in the dump.
    ModuleHeaders {
        base: u64,
    },
}

impl From<ProbeRefusal> for Refusal {
    fn from(refusal: ProbeRefusal) -> Self {
        match refusal {
            ProbeRefusal::BudgetExhausted { resource, limit, spent, .. } => {
                Self::Budget { stage: "call_setup", resource, limit, spent }
            }
            ProbeRefusal::EnvironmentNotReady(EnvironmentCause::BudgetExhausted {
                resource,
                limit,
                spent,
                ..
            }) => Self::Budget { stage: "environment_setup", resource, limit, spent },
            ProbeRefusal::Cancelled => Self::Cancelled,
            ProbeRefusal::EntryNotExecutable { va, .. } => Self::EntryNotExecutable { va },
            ProbeRefusal::AbiNotForWidth { .. } => Self::AbiWidth,
            ProbeRefusal::EnvironmentNotReady(_) => Self::EnvironmentSetup,
            ProbeRefusal::FrameSetup { .. } => Self::CallSetup,
            ProbeRefusal::LimitAboveCeiling { .. } | ProbeRefusal::TooManyArguments { .. } => {
                Self::LimitOutOfRange
            }
            _ => Self::Emulator,
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::Budget { stage, resource, limit, spent } => {
                let why = match resource {
                    BudgetResource::Instructions => "instruction_limit",
                    BudgetResource::WallTime => "wall_limit",
                    BudgetResource::Calls => "call_limit",
                    BudgetResource::HostMemory => "host_memory_limit",
                };
                return write!(
                    out,
                    "refused reason={why} stage={stage} limit={limit} spent={spent} unit={}",
                    resource.unit()
                );
            }
            Self::Cancelled => "refused reason=cancelled",
            Self::NotPe => "refused reason=not_pe: expected a supported PE file",
            Self::AbiWidth => "refused reason=abi_width: ABI does not match the PE machine",
            Self::EntryNotExecutable { va } => {
                return write!(out, "refused reason=entry_not_executable va={va:#x}");
            }
            Self::ArgumentWidth { argument } => {
                return write!(out, "refused reason=argument_width arg={argument}");
            }
            Self::InstructionLimitMismatch { requested, validated } => {
                return write!(
                    out,
                    "refused reason=instruction_limit_mismatch requested={requested} validated={validated}"
                );
            }
            Self::TooManyArguments => "at most 32 arguments",
            Self::BufferLimit => "argument buffers exceed 64 KiB in total",
            Self::LimitOutOfRange => "refused reason=limit_out_of_range",
            Self::EnvironmentSetup => "refused reason=environment_setup",
            Self::CallSetup => "refused reason=call_setup",
            Self::MissingReturnRegister => "refused reason=missing_return_register",
            Self::MissingReturnBuffer => "refused reason=missing_return_buffer",
            Self::Emulator => "refused reason=emulator",
            Self::NotADump => "refused reason=not_a_dump: a run in a process needs a dump",
            Self::NoProcess => "refused reason=no_process: a raw region has no process to run in",
            Self::NoProvenThread => {
                "refused reason=no_proven_thread: no thread of the dump has a proven TEB"
            }
            Self::ThreadRefused { thread, why } => {
                return write!(out, "refused reason=thread_refused thread={thread}: {why}");
            }
            Self::EntryOutsideModules { va } => {
                return write!(out, "refused reason=entry_outside_modules va={va:#x}");
            }
            Self::ModuleHeaders { base } => {
                return write!(out, "refused reason=module_headers base={base:#x}");
            }
        };
        out.write_str(text)
    }
}

impl std::error::Error for Refusal {}
