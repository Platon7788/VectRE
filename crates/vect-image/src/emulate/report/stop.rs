//! How a run ended, one kind for each of rdex's endings: none is folded into
//! another, and an ending this build does not know stays "unrecognised".

use rdex::facts::{
    BudgetResource, EngineStopKind, EngineStopReason, EnvironmentRefusal, ProbeEnding,
    ShimRefusalReason, SystemCallGate, UnboundReason, UnsupportedInstructionKind, WorkBound,
};
use remu64::AccessKind;

use crate::GuestText;

/// Where and why a run stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stop {
    /// The function returned to its caller.
    Returned,
    /// The program ended itself (`ExitProcess` and the like).
    Exited { code: u32 },
    /// A call to an import the guest has no answer for.
    UnmodelledImport {
        name: GuestText,
        libraries: Vec<GuestText>,
        call_site: u64,
        by_dispatcher: bool,
    },
    /// A call through an import slot no export is bound to.
    UnboundSlot { iat_va: u64, original_target: u64, reason: &'static str, call_site: u64 },
    /// The stack pointer left the stack the run was given.
    StackOutOfRange { at: u64, entry_sp: u64, requested: u64 },
    /// A read, write or fetch of memory nothing maps.
    UnmappedAccess { at: u64, address: u64, kind: &'static str },
    /// The instruction limit of the call.
    InstructionLimit { steps: u64 },
    /// The run reached an address it was asked to stop at.
    ReachedAddress { at: u64 },
    /// The next instruction is one this run wrote (self-modifying code).
    WrittenCode { at: u64 },
    /// A work limit: data accesses or bytes written.
    WorkLimit { bound: &'static str, count: u64, at: u64 },
    /// The environment's budget: instructions, wall time, calls or host memory.
    Budget { resource: BudgetResource, limit: u64, spent: u64, at: u64 },
    /// `__fastfail`.
    FastFail { code: u64, at: u64 },
    /// An exception no handler took.
    GuestException { code: u32, at: u64, depth: u64 },
    /// The guest asked for something the environment does not offer; for a
    /// system service no model answers, which service.
    EnvironmentRefused { at: u64, what: &'static str, syscall: Option<Syscall> },
    /// An API model refused its arguments.
    ShimRefused { at: u64, api: GuestText, reason: &'static str },
    /// An instruction the engine does not execute.
    UnsupportedInstruction { at: u64, mnemonic: GuestText, kind: &'static str },
    /// The engine stopped by itself.
    EngineStopped { at: u64, reason: &'static str },
    /// One exception went to one guest handler again and again: the same
    /// code, the same faulting instruction, and the handler resumed into it.
    HandlerLoop { code: u32, fault: u64, handler: u64, repeats: u32 },
    /// An ending this build of VectRE does not know.
    Unrecognised,
}

/// A system service the run reached and no model answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Syscall {
    /// The service number: the whole `eax` of the call.
    pub number: u32,
    /// How the call reached the environment: `instruction` (`syscall`,
    /// `int 0x2e`, `sysenter`) or `wow64_transition` (a 32-bit process's
    /// `ntdll!Wow64Transition`).
    pub gate: &'static str,
    /// The process's own name for the number, from its `ntdll.dll` stub
    /// (`mov eax, imm32`); `None` when no stub names it (a hooked stub, or
    /// a call made without one).
    pub service: Option<GuestText>,
    /// The information class a query or set service was called with
    /// (`NtQueryInformationProcess`'s second argument,
    /// `NtQuerySystemInformation`'s first, ...); `None` for other services.
    pub class: Option<u32>,
}

impl Stop {
    /// Stable snake-case name of the kind, as MCP, GUI and CLI show it.
    pub fn reason(&self) -> &'static str {
        match self {
            Self::Returned => "returned",
            Self::Exited { .. } => "exited",
            Self::UnmodelledImport { .. } => "unmodelled_import",
            Self::UnboundSlot { .. } => "unbound_import_slot",
            Self::StackOutOfRange { .. } => "stack_out_of_range",
            Self::UnmappedAccess { .. } => "unmapped_access",
            Self::InstructionLimit { .. } => "instruction_limit",
            Self::ReachedAddress { .. } => "reached_address",
            Self::WrittenCode { .. } => "written_code",
            Self::WorkLimit { .. } => "work_limit",
            Self::Budget { resource, .. } => budget_reason(*resource),
            Self::FastFail { .. } => "fast_fail",
            Self::GuestException { .. } => "guest_exception",
            Self::EnvironmentRefused { .. } => "guest_environment",
            Self::ShimRefused { .. } => "shim_refused",
            Self::UnsupportedInstruction { .. } => "unsupported_instruction",
            Self::EngineStopped { .. } => "engine",
            Self::HandlerLoop { .. } => "handler_loop",
            Self::Unrecognised => "unrecognised_ending",
        }
    }

    /// The instruction the run stopped at, when the ending names one.
    pub fn at(&self) -> Option<u64> {
        match self {
            Self::UnmodelledImport { call_site: at, .. }
            | Self::UnboundSlot { call_site: at, .. }
            | Self::StackOutOfRange { at, .. }
            | Self::UnmappedAccess { at, .. }
            | Self::ReachedAddress { at }
            | Self::WrittenCode { at }
            | Self::WorkLimit { at, .. }
            | Self::Budget { at, .. }
            | Self::FastFail { at, .. }
            | Self::GuestException { at, .. }
            | Self::EnvironmentRefused { at, .. }
            | Self::ShimRefused { at, .. }
            | Self::UnsupportedInstruction { at, .. }
            | Self::EngineStopped { at, .. }
            | Self::HandlerLoop { fault: at, .. } => Some(*at),
            Self::Returned
            | Self::Exited { .. }
            | Self::InstructionLimit { .. }
            | Self::Unrecognised => None,
        }
    }
}

impl From<&ProbeEnding> for Stop {
    fn from(ending: &ProbeEnding) -> Self {
        match ending {
            ProbeEnding::Returned => Self::Returned,
            ProbeEnding::Exited { code, .. } => Self::Exited { code: *code },
            ProbeEnding::StoppedAtUnmodelledImport {
                libraries,
                name,
                call_site,
                by_dispatcher,
                ..
            } => Self::UnmodelledImport {
                name: GuestText::new(name),
                libraries: libraries.iter().map(|l| GuestText::new(l)).collect(),
                call_site: *call_site,
                by_dispatcher: *by_dispatcher,
            },
            ProbeEnding::StoppedAtUnboundSlot {
                iat_va,
                original_target,
                reason,
                call_site,
                ..
            } => Self::UnboundSlot {
                iat_va: *iat_va,
                original_target: *original_target,
                reason: unbound(*reason),
                call_site: *call_site,
            },
            ProbeEnding::StackOutOfRange { at, entry_sp, requested, .. } => {
                Self::StackOutOfRange { at: *at, entry_sp: *entry_sp, requested: *requested }
            }
            ProbeEnding::UnmappedAccess { address, at, kind, .. } => {
                Self::UnmappedAccess { at: *at, address: *address, kind: access(*kind) }
            }
            ProbeEnding::StepLimit { steps, .. } => Self::InstructionLimit { steps: *steps },
            ProbeEnding::ReachedAddress { at, .. } => Self::ReachedAddress { at: *at },
            ProbeEnding::WrittenCode { at, .. } => Self::WrittenCode { at: *at },
            ProbeEnding::WorkLimit { bound, count, at, .. } => {
                Self::WorkLimit { bound: work(*bound), count: *count, at: *at }
            }
            ProbeEnding::BudgetExhausted { at, resource, limit, spent, .. } => {
                Self::Budget { resource: *resource, limit: *limit, spent: *spent, at: *at }
            }
            ProbeEnding::FastFail { code, at, .. } => Self::FastFail { code: *code, at: *at },
            ProbeEnding::GuestException { code, at, depth, .. } => {
                Self::GuestException { code: *code, at: *at, depth: *depth as u64 }
            }
            ProbeEnding::EnvironmentRefused { at, what, .. } => Self::EnvironmentRefused {
                at: *at,
                what: environment(what),
                syscall: syscall(what),
            },
            ProbeEnding::ShimRefused { at, api, reason, .. } => {
                Self::ShimRefused { at: *at, api: GuestText::new(api), reason: shim(*reason) }
            }
            ProbeEnding::UnsupportedInstruction { kind, at, mnemonic, .. } => {
                Self::UnsupportedInstruction {
                    at: *at,
                    mnemonic: GuestText::new(mnemonic),
                    kind: unsupported(*kind),
                }
            }
            ProbeEnding::EngineStopped { at, reason, .. } => {
                Self::EngineStopped { at: *at, reason: engine(reason) }
            }
            ProbeEnding::HandlerLoop { code, fault, handler, repeats, .. } => Self::HandlerLoop {
                code: *code,
                fault: *fault,
                handler: *handler,
                repeats: *repeats,
            },
            _ => Self::Unrecognised,
        }
    }
}

/// The reason names of the four budget resources.
pub fn budget_reason(resource: BudgetResource) -> &'static str {
    match resource {
        BudgetResource::Instructions => "instruction_limit",
        BudgetResource::WallTime => "wall_limit",
        BudgetResource::Calls => "call_limit",
        BudgetResource::HostMemory => "host_memory_limit",
    }
}

fn unbound(reason: UnboundReason) -> &'static str {
    match reason {
        UnboundReason::OutsideModules => "outside_modules",
        UnboundReason::NotAnExport => "not_an_export",
        UnboundReason::ExportRedirected => "export_redirected",
        UnboundReason::Unreadable => "unreadable",
        _ => "unrecognised",
    }
}

fn access(kind: AccessKind) -> &'static str {
    match kind {
        AccessKind::Read => "read",
        AccessKind::Write => "write",
        AccessKind::Fetch => "fetch",
    }
}

fn work(bound: WorkBound) -> &'static str {
    match bound {
        WorkBound::BytesWritten => "bytes_written",
        WorkBound::Accesses => "accesses",
        _ => "unrecognised",
    }
}

fn environment(what: &EnvironmentRefusal) -> &'static str {
    match what {
        EnvironmentRefusal::PebField { .. } => "peb_field",
        EnvironmentRefusal::InvalidSyscallNumber { .. } => "invalid_syscall_number",
        EnvironmentRefusal::UnboundSyscall { .. } => "unbound_syscall",
        _ => "unrecognised",
    }
}

fn syscall(what: &EnvironmentRefusal) -> Option<Syscall> {
    match what {
        EnvironmentRefusal::UnboundSyscall { number, gate, service, information_class, .. } => {
            Some(Syscall {
                number: *number,
                gate: match gate {
                    SystemCallGate::Instruction => "instruction",
                    SystemCallGate::Wow64Transition => "wow64_transition",
                    _ => "unrecognised",
                },
                service: service.as_deref().map(GuestText::line),
                class: *information_class,
            })
        }
        _ => None,
    }
}

fn shim(reason: ShimRefusalReason) -> &'static str {
    match reason {
        ShimRefusalReason::UnknownHeapHandle => "unknown_heap_handle",
        ShimRefusalReason::UnknownObjectHandle => "unknown_object_handle",
        ShimRefusalReason::ForeignProcess => "foreign_process",
        ShimRefusalReason::NotALiveBlock => "not_a_live_block",
        ShimRefusalReason::ModuleNotInProcess => "module_not_in_process",
        ShimRefusalReason::UnresolvedModuleName => "unresolved_module_name",
        _ => "unrecognised",
    }
}

fn unsupported(kind: UnsupportedInstructionKind) -> &'static str {
    match kind {
        UnsupportedInstructionKind::NotImplemented => "not_implemented",
        UnsupportedInstructionKind::CodeWidthChange => "code_width_change",
        UnsupportedInstructionKind::OuterPrivilegeReturn => "outer_privilege_return",
        _ => "unrecognised",
    }
}

/// The kind only: the engine's message is free text and stays out.
fn engine(reason: &EngineStopReason) -> &'static str {
    match reason.kind {
        EngineStopKind::Hook => "hook",
        EngineStopKind::InvalidArgument => "invalid_argument",
        EngineStopKind::FaultsInUserMode => "faults_in_user_mode",
        EngineStopKind::StoppedBeforeReturn => "stopped_before_return",
        EngineStopKind::Other => "other",
        _ => "unrecognised",
    }
}
