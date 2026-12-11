//! Sanitized bounded receipts shared by MCP surfaces. This module cannot start a call.

use std::fmt::Write as _;

use rdex::facts::BudgetResource;
use schemars::JsonSchema;
use serde::Serialize;
use vect_image::emulate::budget::ValidatedLimits;
use vect_image::emulate::report::{Quality, Row, Value};
use vect_image::emulate::{Outcome, Refusal, Returned, Stop};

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
        /// The run report: every figure, with how far it can be trusted.
        diagnostics: Vec<RowOut>,
    },
    Stopped {
        reason: &'static str,
        steps: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        detail: Option<StopDetail>,
        /// The run report: every figure, with how far it can be trusted.
        diagnostics: Vec<RowOut>,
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
        Ok(Outcome { returned: Some(Returned { register, value, buffers }), report }) => {
            Decision::Returned {
                register: if register == "rax" { "rax" } else { "eax" },
                value: format!("{value:#x}"),
                steps: report.exact.steps.total,
                buffers: buffers
                    .into_iter()
                    .take(vect_image::emulate::MAX_ARGUMENTS)
                    .map(|p| Preview {
                        argument: p.argument,
                        len: p.len,
                        hex: hex_preview(&p.bytes),
                    })
                    .collect(),
                diagnostics: rows(&report.rows()),
            }
        }
        Ok(Outcome { returned: None, report }) => {
            let diagnostics = rows(&report.rows());
            stopped(&report.exact.stop, report.exact.steps.total, limits, diagnostics)
        }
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

fn stopped(stop: &Stop, steps: u64, limits: ValidatedLimits, diagnostics: Vec<RowOut>) -> Decision {
    let (reason, detail) = match stop {
        Stop::Budget { resource, limit, spent, at } => {
            budget_detail(*resource, *spent, *limit, Some(*at))
        }
        Stop::InstructionLimit { steps: used } => {
            budget_detail(BudgetResource::Instructions, *used, limits.instructions(), None)
        }
        other => (other.reason(), other.at().map(|stop_va| StopDetail::Site { stop_va })),
    };
    Decision::Stopped { reason, steps, detail, diagnostics }
}

fn budget_detail(
    resource: BudgetResource,
    used: u64,
    allowed: u64,
    stop_va: Option<u64>,
) -> (&'static str, Option<StopDetail>) {
    let tally = Tally::new(resource, used, allowed);
    (tally.resource.reason(), Some(StopDetail::Budget { tally, stop_va }))
}

/// One row of the run report.
#[derive(Clone, Serialize, JsonSchema)]
pub(crate) struct RowOut {
    section: &'static str,
    key: &'static str,
    /// A count or microseconds as a number, an address or code as `0x…`
    /// text, a limit as `{used, limit}`, `null` when unknown.
    value: ValueOut,
    /// `exact`, `measured`, `truncated` or `unknown`.
    quality: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    unit: Option<&'static str>,
}

#[derive(Clone, Serialize, JsonSchema)]
#[serde(untagged)]
enum ValueOut {
    Number(u64),
    Text(String),
    Flag(bool),
    Used { used: u64, limit: u64 },
    Unknown(Option<()>),
}

fn rows(rows: &[Row]) -> Vec<RowOut> {
    rows.iter()
        .map(|row| {
            let (value, unit) = match &row.value {
                Value::Count(n) => (ValueOut::Number(*n), None),
                Value::Va(v) | Value::Hex(v) => (ValueOut::Text(format!("{v:#x}")), None),
                Value::Used { used, limit } => {
                    (ValueOut::Used { used: *used, limit: *limit }, None)
                }
                Value::Micros(us) => (ValueOut::Number(*us), Some("us")),
                Value::Flag(b) => (ValueOut::Flag(*b), None),
                Value::Text(t) => (ValueOut::Text(t.clone()), None),
                Value::Unknown => (ValueOut::Unknown(None), None),
            };
            let quality = match row.quality {
                Quality::Exact => "exact",
                Quality::Measured => "measured",
                Quality::Truncated => "truncated",
                Quality::Unknown => "unknown",
            };
            RowOut { section: row.section.name(), key: row.key, value, quality, unit }
        })
        .collect()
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
        Refusal::LimitOutOfRange => "limit_out_of_range",
        Refusal::InstructionLimitMismatch { .. } => "instruction_limit_mismatch",
        Refusal::EnvironmentSetup => "environment_setup",
        Refusal::CallSetup => "call_setup",
        Refusal::MissingReturnRegister => "missing_return_register",
        Refusal::MissingReturnBuffer => "missing_return_buffer",
        Refusal::Emulator => "emulator",
        Refusal::NotADump => "not_a_dump",
        Refusal::NoProcess => "no_process",
        Refusal::NoProvenThread => "no_proven_thread",
        Refusal::ThreadRefused { .. } => "thread_refused",
        Refusal::EntryOutsideModules { .. } => "entry_outside_modules",
        Refusal::ModuleHeaders { .. } => "module_headers",
        Refusal::Budget { resource, .. } => Resource::from(*resource).reason(),
    }
}

#[cfg(test)]
mod tests;
