//! Report typed outcomes without sending guest-controlled strings to stdout.

use std::io::Write;

use anyhow::Result;
use rdex::facts::{BudgetResource, ProbeEnding};
use vect_image::emulate::Outcome;

pub(super) fn write(out: &mut impl Write, observed: &Outcome) -> Result<()> {
    let (ending, steps) = match observed {
        Outcome::Returned { register, value, steps, buffers } => {
            writeln!(out, "returned {register}={value:#x} steps={steps}")?;
            for buffer in buffers {
                write!(out, "buffer arg={} hex=", buffer.argument)?;
                for byte in &buffer.bytes {
                    write!(out, "{byte:02x}")?;
                }
                writeln!(out, " bytes={} shown={}", buffer.len, buffer.bytes.len())?;
            }
            return Ok(());
        }
        Outcome::Stopped { ending, steps } => (ending, steps),
    };

    match ending {
        ProbeEnding::StepLimit { .. } => {
            writeln!(out, "stopped reason=instruction_limit source=call_limit steps={steps}")?;
        }
        ProbeEnding::BudgetExhausted { at, resource, limit, spent, .. } => {
            writeln!(
                out,
                "stopped reason={} source=engine_budget at={at:#x} limit={limit} spent={spent} unit={} steps={steps}",
                budget_reason(*resource),
                resource.unit()
            )?;
        }
        ProbeEnding::StoppedAtUnmodelledImport { call_site, .. }
        | ProbeEnding::StoppedAtUnboundSlot { call_site, .. } => {
            writeln!(out, "stopped reason=unmodelled_import at={call_site:#x} steps={steps}")?;
        }
        ProbeEnding::UnmappedAccess { at, address, .. } => {
            writeln!(
                out,
                "stopped reason=unmapped_access at={at:#x} address={address:#x} steps={steps}"
            )?;
        }
        ProbeEnding::WorkLimit { at, count, .. } => {
            writeln!(out, "stopped reason=work_limit at={at:#x} count={count} steps={steps}")?;
        }
        ProbeEnding::GuestException { at, code, .. } => {
            writeln!(
                out,
                "stopped reason=guest_exception at={at:#x} code={code:#x} steps={steps}"
            )?;
        }
        ProbeEnding::FastFail { at, code, .. } => {
            writeln!(out, "stopped reason=fast_fail at={at:#x} code={code:#x} steps={steps}")?;
        }
        ProbeEnding::UnsupportedInstruction { at, .. } => {
            writeln!(out, "stopped reason=unsupported_instruction at={at:#x} steps={steps}")?;
        }
        ProbeEnding::EnvironmentRefused { at, .. } | ProbeEnding::ShimRefused { at, .. } => {
            writeln!(out, "stopped reason=guest_environment at={at:#x} steps={steps}")?;
        }
        ProbeEnding::EngineStopped { at, .. } => {
            writeln!(out, "stopped reason=engine at={at:#x} steps={steps}")?;
        }
        _ => writeln!(out, "stopped reason=no_return steps={steps}")?,
    }
    Ok(())
}

fn budget_reason(resource: BudgetResource) -> &'static str {
    match resource {
        BudgetResource::Instructions => "instruction_limit",
        BudgetResource::WallTime => "wall_limit",
        BudgetResource::Calls => "call_limit",
        BudgetResource::HostMemory => "host_memory_limit",
    }
}
