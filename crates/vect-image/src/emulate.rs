//! Execute one explicitly chosen function in a fresh, bounded Windows guest.
//!
//! No file provider, host path, saved state or simulated `World` is attached.

mod args;
pub mod budget;
mod dump;
mod refusal;
pub mod report;

pub use args::{Argument, format_argument, parse_argument};
pub use dump::{DumpRun, run_dump_with_limits};
pub use refusal::Refusal;
pub use report::{Report, Stop};

use std::sync::Arc;
use std::time::Duration;

use rdex::facts::{
    Arg, Budget, Call, CancelProbe, DumpHeaps, EmulateLimits, EmulateOptions, EmulationEnvironment,
    PeImage, PeProcess, ProbeAbi, ProbeEnding, ProcessTrait,
};

use crate::Image;
use budget::{LimitResource, RequestedLimits, ValidatedLimits};

/// Maximum instruction budget an interactive caller can request.
pub const MAX_STEPS: u64 = LimitResource::Instructions.ceiling();
/// Instructions of a run that names no limit.
pub const DEFAULT_STEPS: u64 = LimitResource::Instructions.default_value();
/// Maximum number of arguments.
pub const MAX_ARGUMENTS: usize = 32;
const MAX_BUFFER_BYTES: usize = 64 << 10;
const PREVIEW_BYTES: usize = 256;

/// Calling convention for the chosen PE function.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Convention {
    Win64,
    Cdecl,
    Stdcall,
    Fastcall,
    Thiscall,
}

/// Inputs for one call. `entry` is an absolute virtual address, not an RVA.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub entry: u64,
    /// `None` chooses Win64 for x64 and cdecl for x86.
    pub abi: Option<Convention>,
    pub args: Vec<Argument>,
    pub steps: u64,
}

impl Request {
    /// Validate argument count, combined buffer space and instruction count.
    /// The PE's machine and address space are checked separately at admission.
    pub fn validate(&self) -> Result<(), Refusal> {
        if !(1..=MAX_STEPS).contains(&self.steps) {
            return Err(Refusal::LimitOutOfRange);
        }
        args::validate(&self.args)
    }
}

/// A bounded preview of an explicit buffer argument after a true return.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BufferPreview {
    /// One-based position in the complete argument list.
    pub argument: usize,
    pub len: usize,
    pub bytes: Vec<u8>,
}

/// The value of a confirmed return.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Returned {
    pub register: &'static str,
    pub value: u64,
    pub buffers: Vec<BufferPreview>,
}

/// What a run did. A return is not inferred from partial registers or bytes
/// after a stop: `returned` is set only when the function returned, and the
/// report's registers are where the run stopped, not a result.
#[derive(Debug, Clone, PartialEq)]
pub struct Outcome {
    pub returned: Option<Returned>,
    pub report: Box<Report>,
}

impl Outcome {
    /// Instructions executed, API steps included.
    pub fn steps(&self) -> u64 {
        self.report.exact.steps.total
    }
}

/// Run against an already parsed PE. Nothing reopens its original path.
/// Callers with an analysis-side code overlay must refuse it or supply an
/// owned image with those edits already applied. Today no caller has one:
/// the GUI host lists no `patch` tool (`vect_mcp::NOT_IN_GUI`), the
/// headless MCP host that patches lists no emulation, the standalone
/// emulation connection and `vectre emulate` open the file alone
/// (`gui_backend_test::a_census_is_a_bulk_job_and_patches_are_not_listed`).
pub fn run_image(
    image: &Image,
    request: Request,
    cancel: Option<CancelProbe>,
) -> Result<Outcome, Refusal> {
    let limits = default_operation_limits(request.steps)?;
    run_image_with_limits(image, request, limits, cancel)
}

/// Like [`run_image`], with an already admitted operation budget. A request
/// cannot replace the admitted instruction count by editing `Request::steps`.
pub fn run_image_with_limits(
    image: &Image,
    request: Request,
    limits: ValidatedLimits,
    cancel: Option<CancelProbe>,
) -> Result<Outcome, Refusal> {
    admit(&request, limits, cancel.as_ref())?;
    let pe = image.pe().ok_or(Refusal::NotPe)?;
    let process =
        PeProcess::from_image("selected.exe", pe.clone()).map_err(|_| Refusal::EnvironmentSetup)?;
    run_process(process, request, limits, cancel)
}

/// Run from owned file bytes using the strict loader. The bytes are dropped
/// before Windows guest setup; the command never hands rdex a host path.
pub fn run_file_bytes(
    bytes: Vec<u8>,
    request: Request,
    cancel: Option<CancelProbe>,
) -> Result<Outcome, Refusal> {
    let limits = default_operation_limits(request.steps)?;
    run_file_bytes_with_limits(bytes, request, limits, cancel)
}

/// Like [`run_file_bytes`], with an already admitted operation budget. Budget
/// mismatch or a pre-existing cancellation is refused before PE construction.
pub fn run_file_bytes_with_limits(
    bytes: Vec<u8>,
    request: Request,
    limits: ValidatedLimits,
    cancel: Option<CancelProbe>,
) -> Result<Outcome, Refusal> {
    admit(&request, limits, cancel.as_ref())?;
    let process = PeProcess::from_bytes("selected.exe", &bytes).map_err(|_| Refusal::NotPe)?;
    drop(bytes);
    run_process(process, request, limits, cancel)
}

fn default_operation_limits(steps: u64) -> Result<ValidatedLimits, Refusal> {
    RequestedLimits { instructions: Some(steps), ..RequestedLimits::default() }
        .validate()
        .map_err(|_| Refusal::LimitOutOfRange)
}

fn admit(
    request: &Request,
    limits: ValidatedLimits,
    cancel: Option<&CancelProbe>,
) -> Result<(), Refusal> {
    if request.steps != limits.instructions() {
        return Err(Refusal::InstructionLimitMismatch {
            requested: request.steps,
            validated: limits.instructions(),
        });
    }
    request.validate()?;
    if cancel.is_some_and(|stop| stop()) {
        return Err(Refusal::Cancelled);
    }
    Ok(())
}

fn run_process(
    process: PeProcess,
    request: Request,
    operation: ValidatedLimits,
    cancel: Option<CancelProbe>,
) -> Result<Outcome, Refusal> {
    let place = Place {
        process: &process,
        image: process.image(),
        heaps: None,
        run_captured: false,
        process_context: None,
        vm_counters: None,
    };
    run_in(place, request, operation, cancel)
}

/// Where a call runs: the process rdex emulates, the image of the function's
/// module in it, and, in a dump's process, its heaps and thread.
struct Place<'a> {
    process: &'a dyn ProcessTrait,
    image: &'a PeImage,
    /// The dump's heaps, so the heap API answers for the dump's own heap
    /// handles; `None` for a PE alone.
    heaps: Option<Arc<DumpHeaps>>,
    /// An import no model answers runs the code its slot held when the
    /// process was dumped; a PE alone has none and stops there.
    run_captured: bool,
    /// The dump's thread the call runs on; `None` for a PE alone.
    process_context: Option<report::ProcessContext>,
    /// The process's memory counters as the dump's writer read them
    /// (`ProcessVmCountersStream`): a 32-bit process's
    /// `NtQueryInformationProcess(ProcessVmCounters)` is answered from them;
    /// without them it stops by name (information class 3).
    vm_counters: Option<rdex::facts::ProcessVmCounters>,
}

fn run_in(
    place: Place<'_>,
    request: Request,
    operation: ValidatedLimits,
    cancel: Option<CancelProbe>,
) -> Result<Outcome, Refusal> {
    let image = place.image;
    let x64 = image.is_64_bit();
    let request_abi =
        request.abi.unwrap_or(if x64 { Convention::Win64 } else { Convention::Cdecl });
    let abi = abi(request.abi, x64).ok_or(Refusal::AbiWidth)?;
    let arg_count = request.args.len();
    let rva = request.entry.checked_sub(image.base()).and_then(|rva| u32::try_from(rva).ok());
    if !rva.is_some_and(|rva| image.is_code_rva(rva)) {
        return Err(Refusal::EntryNotExecutable { va: request.entry });
    }

    let mut limits = EmulateLimits::default();
    limits.max_steps = operation.instructions();
    limits.max_returned = MAX_BUFFER_BYTES;
    let mut call = Call::new(request.entry, abi).limits(limits);
    if place.run_captured {
        call = call.run_captured();
    }
    let mut buffers = Vec::new();
    for (i, arg) in request.args.into_iter().enumerate() {
        let argument = i + 1;
        let value = match arg {
            Argument::Word(value) => {
                if !x64 && u32::try_from(value).is_err() {
                    return Err(Refusal::ArgumentWidth { argument });
                }
                Arg::Int(value)
            }
            Argument::Buffer(bytes) => {
                buffers.push((argument, bytes.len()));
                Arg::buffer(bytes)
            }
            Argument::Out(size) => {
                buffers.push((argument, size));
                Arg::out(size)
            }
        };
        call = call.arg(value);
    }

    let mut options = EmulateOptions::new().with_budget(Budget {
        instructions: Some(operation.instructions()),
        wall_time: Some(Duration::from_millis(operation.wall_ms())),
        calls: Some(operation.api_calls()),
        host_bytes: Some(operation.host_payload_bytes()),
    });
    if let Some(cancel) = cancel {
        options = options.with_cancel(cancel);
    }
    if let Some(heaps) = place.heaps {
        options = options.with_dump_heaps(heaps);
    }
    if let Some(counters) = place.vm_counters {
        options = options.with_process_vm_counters(counters);
    }
    let mut guest = EmulationEnvironment::new(place.process, image, &options)?;
    let observed = guest.call(&call, &options)?;
    let base = image.base();
    let is_code = |va: u64| {
        va.checked_sub(base)
            .and_then(|rva| u32::try_from(rva).ok())
            .is_some_and(|rva| image.is_code_rva(rva))
    };
    let section = |rva: u32| {
        image
            .sections()
            .iter()
            .find(|s| rva.checked_sub(s.rva).is_some_and(|off| off < s.mapped_size))
            .map(|s| s.name.clone())
    };
    let shape = report::CallShape {
        bits: if x64 { 64 } else { 32 },
        abi: request_abi,
        args: arg_count,
        image: (base, image.size_of_image()),
        space: if place.process_context.is_some() {
            report::Space::Process
        } else {
            report::Space::Image
        },
    };
    let cx = report::Context {
        shape,
        is_code: &is_code,
        section: &section,
        process: place.process_context,
    };
    let report = Box::new(report::build(&observed, guest.last_measured(), &cx));
    if observed.ending != ProbeEnding::Returned {
        return Ok(Outcome { returned: None, report });
    }

    let regs = observed.result.ok_or(Refusal::MissingReturnRegister)?;
    if observed.buffers.len() != buffers.len() {
        return Err(Refusal::MissingReturnBuffer);
    }
    let (register, value) =
        if x64 { ("rax", regs.rax) } else { ("eax", regs.rax & u64::from(u32::MAX)) };
    let buffers = buffers
        .into_iter()
        .zip(observed.buffers)
        .map(|((argument, len), mut bytes)| {
            if bytes.len() != len {
                return Err(Refusal::MissingReturnBuffer);
            }
            bytes.truncate(PREVIEW_BYTES);
            // Do not retain capacity for the entire snapshot in the result.
            bytes.shrink_to_fit();
            Ok(BufferPreview { argument, len, bytes })
        })
        .collect::<Result<_, _>>()?;
    Ok(Outcome { returned: Some(Returned { register, value, buffers }), report })
}

fn abi(asked: Option<Convention>, x64: bool) -> Option<ProbeAbi> {
    match (asked, x64) {
        (None | Some(Convention::Win64), true) => Some(ProbeAbi::Win64),
        (None | Some(Convention::Cdecl), false) => Some(ProbeAbi::Cdecl),
        (Some(Convention::Stdcall), false) => Some(ProbeAbi::Stdcall),
        (Some(Convention::Fastcall), false) => Some(ProbeAbi::Fastcall),
        (Some(Convention::Thiscall), false) => Some(ProbeAbi::Thiscall),
        _ => None,
    }
}
