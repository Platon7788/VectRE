//! Sanitized bounded receipts shared by MCP surfaces. This module cannot start a call.

use std::fmt::Write as _;

use rdex::facts::{BudgetResource, ProbeEnding};
use schemars::JsonSchema;
use serde::Serialize;
use vect_image::emulate::budget::ValidatedLimits;
use vect_image::emulate::{Outcome, Refusal};

const BUFFER_PREVIEW: usize = 256;

#[derive(Clone, Serialize, JsonSchema)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub(crate) enum Decision {
    Pending,
    Running,
    Declined,
    Expired,
    Cancelled,
    Returned {
        register: &'static str,
        value: String,
        steps: u64,
        buffers: Vec<Preview>,
    },
    Stopped {
        reason: &'static str,
        steps: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        detail: Option<StopDetail>,
    },
    Refused {
        reason: &'static str,
        #[serde(skip_serializing_if = "Option::is_none")]
        detail: Option<SetupDetail>,
    },
}

impl Decision {
    pub(crate) fn label(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Running => "running",
            Self::Declined => "declined",
            Self::Expired => "expired",
            Self::Cancelled => "cancelled",
            Self::Returned { .. } => "returned",
            Self::Stopped { .. } => "stopped",
            Self::Refused { .. } => "refused",
        }
    }

    pub(crate) fn is_budget(&self) -> bool {
        matches!(
            self,
            Self::Stopped { detail: Some(StopDetail::Budget { .. }), .. }
                | Self::Refused { detail: Some(_), .. }
        )
    }
}

#[derive(Serialize, JsonSchema)]
pub(crate) struct ReceiptOut {
    decision: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    outcome: Option<Decision>,
}

impl ReceiptOut {
    pub(crate) fn new(decision: Decision) -> Self {
        let include = matches!(
            decision,
            Decision::Returned { .. } | Decision::Stopped { .. } | Decision::Refused { .. }
        );
        Self { decision: decision.label(), outcome: include.then_some(decision) }
    }
}

#[derive(Clone, Serialize, JsonSchema)]
pub(crate) struct Preview {
    argument: usize,
    len: usize,
    hex: String,
}

#[derive(Clone, Copy, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
enum Resource {
    Instructions,
    WallTime,
    Calls,
    HostMemory,
}

impl From<BudgetResource> for Resource {
    fn from(resource: BudgetResource) -> Self {
        match resource {
            BudgetResource::Instructions => Self::Instructions,
            BudgetResource::WallTime => Self::WallTime,
            BudgetResource::Calls => Self::Calls,
            BudgetResource::HostMemory => Self::HostMemory,
        }
    }
}

impl Resource {
    fn reason(self) -> &'static str {
        match self {
            Self::Instructions => "instruction_limit",
            Self::WallTime => "wall_limit",
            Self::Calls => "call_limit",
            Self::HostMemory => "host_memory_limit",
        }
    }
}

#[derive(Clone, Serialize, JsonSchema)]
pub(crate) struct Tally {
    resource: Resource,
    used: u64,
    allowed: u64,
    unit: &'static str,
}

impl Tally {
    fn new(resource: BudgetResource, used: u64, allowed: u64) -> Self {
        Self { resource: resource.into(), used, allowed, unit: resource.unit() }
    }
}

#[derive(Clone, Serialize, JsonSchema)]
#[serde(untagged)]
pub(crate) enum StopDetail {
    Budget {
        #[serde(flatten)]
        tally: Tally,
        /// Only when the underlying ending has an observed instruction VA.
        #[serde(skip_serializing_if = "Option::is_none")]
        stop_va: Option<u64>,
    },
    Site {
        stop_va: u64,
    },
}

#[derive(Clone, Serialize, JsonSchema)]
enum SetupStage {
    #[serde(rename = "setup")]
    Unknown,
    #[serde(rename = "call_setup")]
    Call,
    #[serde(rename = "environment_setup")]
    Environment,
}

#[derive(Clone, Serialize, JsonSchema)]
pub(crate) struct SetupDetail {
    stage: SetupStage,
    #[serde(flatten)]
    tally: Tally,
}

/// Project facts, not raw emulator diagnostics. Only confirmed return carries
/// register and buffer values. Host/user-facing budgets have typed counters.
pub(crate) fn project(result: Result<Outcome, Refusal>, limits: ValidatedLimits) -> Decision {
    match result {
        Ok(Outcome::Returned { register, value, steps, buffers }) => Decision::Returned {
            register: if register == "rax" { "rax" } else { "eax" },
            value: format!("{value:#x}"),
            steps,
            buffers: buffers
                .into_iter()
                .take(vect_image::emulate::MAX_ARGUMENTS)
                .map(|p| Preview { argument: p.argument, len: p.len, hex: hex_preview(&p.bytes) })
                .collect(),
        },
        Ok(Outcome::Stopped { ending, steps }) => stopped(&ending, steps, limits),
        Err(Refusal::Cancelled) => Decision::Cancelled,
        Err(Refusal::Budget { stage, resource, limit, spent }) => {
            let stage = match stage {
                "call_setup" => SetupStage::Call,
                "environment_setup" => SetupStage::Environment,
                _ => SetupStage::Unknown,
            };
            let tally = Tally::new(resource, spent, limit);
            Decision::Refused {
                reason: tally.resource.reason(),
                detail: Some(SetupDetail { stage, tally }),
            }
        }
        Err(refusal) => Decision::Refused { reason: refusal_reason(&refusal), detail: None },
    }
}

fn hex_preview(bytes: &[u8]) -> String {
    let bytes = &bytes[..bytes.len().min(BUFFER_PREVIEW)];
    let mut hex = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

fn stopped(ending: &ProbeEnding, steps: u64, limits: ValidatedLimits) -> Decision {
    match ending {
        ProbeEnding::BudgetExhausted { at, resource, limit, spent, .. } => {
            budget_stop(*resource, *spent, *limit, Some(*at), steps)
        }
        ProbeEnding::StepLimit { steps: used, .. } => {
            budget_stop(BudgetResource::Instructions, *used, limits.instructions(), None, steps)
        }
        ProbeEnding::StoppedAtUnmodelledImport { call_site, .. }
        | ProbeEnding::StoppedAtUnboundSlot { call_site, .. } => {
            stop_at("unmodelled_import", *call_site, steps)
        }
        ProbeEnding::UnmappedAccess { at, .. } => stop_at("unmapped_access", *at, steps),
        ProbeEnding::WorkLimit { at, .. } => stop_at("work_limit", *at, steps),
        ProbeEnding::GuestException { at, .. } | ProbeEnding::FastFail { at, .. } => {
            stop_at("guest_exception", *at, steps)
        }
        ProbeEnding::UnsupportedInstruction { at, .. } => {
            stop_at("unsupported_instruction", *at, steps)
        }
        ProbeEnding::EnvironmentRefused { at, .. } | ProbeEnding::ShimRefused { at, .. } => {
            stop_at("guest_environment", *at, steps)
        }
        ProbeEnding::EngineStopped { at, .. } => stop_at("engine", *at, steps),
        _ => Decision::Stopped { reason: "no_return", steps, detail: None },
    }
}

fn budget_stop(
    resource: BudgetResource,
    used: u64,
    allowed: u64,
    stop_va: Option<u64>,
    steps: u64,
) -> Decision {
    let tally = Tally::new(resource, used, allowed);
    Decision::Stopped {
        reason: tally.resource.reason(),
        steps,
        detail: Some(StopDetail::Budget { tally, stop_va }),
    }
}

fn stop_at(reason: &'static str, stop_va: u64, steps: u64) -> Decision {
    Decision::Stopped { reason, steps, detail: Some(StopDetail::Site { stop_va }) }
}

fn refusal_reason(refusal: &Refusal) -> &'static str {
    match refusal {
        Refusal::Cancelled => "cancelled",
        Refusal::NotPe => "not_pe",
        Refusal::AbiWidth => "abi_width",
        Refusal::EntryNotExecutable { .. } => "entry_not_executable",
        Refusal::ArgumentWidth { .. } => "argument_width",
        Refusal::TooManyArguments => "too_many_arguments",
        Refusal::BufferLimit => "buffer_limit",
        Refusal::CallLimit => "call_limit",
        Refusal::InstructionLimitMismatch { .. } => "instruction_limit_mismatch",
        Refusal::EnvironmentSetup => "environment_setup",
        Refusal::CallSetup => "call_setup",
        Refusal::MissingReturnRegister => "missing_return_register",
        Refusal::MissingReturnBuffer => "missing_return_buffer",
        Refusal::Emulator => "emulator",
        Refusal::Budget { resource, .. } => Resource::from(*resource).reason(),
    }
}

#[cfg(test)]
mod tests;
