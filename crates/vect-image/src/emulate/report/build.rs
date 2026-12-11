//! The report from rdex's `Emulated` and `Measured`. The long vectors
//! (`executed`, `written`, `calls`) are reduced here to counts and short
//! lists, so a receipt that lives for minutes holds no more than that.

use rdex::facts::{CallsByModel, Emulated, HandlerEnd, Measured};

use super::{
    ByModel, CallShape, Calls, Coverage, Exact, Exceptions, Handler, Hot, Import, LastCall, Limits,
    MAX_CALL_LOG, MAX_HANDLERS, MAX_HOT, MAX_IMPORTS, MAX_WRITE_LIST, Registers, Report, Spent,
    Stamp, Steps, Stop, Timing, Used, Writes, diagnosis, trail,
};
use crate::GuestText;

/// What the report needs to know about the call and the image.
pub struct Context<'a> {
    /// Width, convention, arguments passed and the image's extent.
    pub shape: CallShape,
    /// Whether a virtual address is inside an executable section.
    pub is_code: &'a dyn Fn(u64) -> bool,
    /// The name of the section an RVA is in.
    pub section: &'a dyn Fn(u32) -> Option<String>,
    /// The dump's process the call ran in; `None` for a PE alone.
    pub process: Option<super::ProcessContext>,
}

/// Build the report of one run.
pub fn build(run: &Emulated, measured: Option<Measured>, cx: &Context<'_>) -> Report {
    let is_code = cx.is_code;
    let stats = &run.stats;
    let used = |u: rdex::facts::Used| Used { used: u.used, limit: u.limit };

    let mut hottest: Vec<Hot> = run.executed.iter().map(|&(va, count)| Hot { va, count }).collect();
    hottest.sort_by(|a, b| b.count.cmp(&a.count).then(a.va.cmp(&b.va)));
    hottest.truncate(MAX_HOT);
    let coverage = Coverage {
        distinct: run.executed.len() as u64,
        in_code: run.executed.iter().filter(|(va, _)| is_code(*va)).count() as u64,
        hottest,
    };

    let mut by_model = ByModel::default();
    for import in &stats.imports {
        by_model.add(&import.answered);
    }
    let total: u64 = stats.imports.iter().map(|i| i.calls).sum();
    let imports = stats
        .imports
        .iter()
        .take(MAX_IMPORTS)
        .map(|i| Import {
            name: GuestText::new(&i.name),
            libraries: i.libraries.iter().map(|l| GuestText::new(l)).collect(),
            calls: i.calls,
            first: i.first,
            by_model: ByModel::from(&i.answered),
        })
        .collect();
    let calls = Calls {
        total,
        listed: stats.calls_listed.used,
        cut: run.truncated.calls,
        placeholder: by_model.unchecked + by_model.unmodelled,
        by_model,
        imports,
        imports_cut: stats.imports.len().saturating_sub(MAX_IMPORTS) as u64,
        last: run.calls.last().map(|c| LastCall {
            name: GuestText::new(&c.name),
            call_site: c.call_site,
            step: c.step,
        }),
        log: run.calls.iter().take(MAX_CALL_LOG).map(trail::call).collect(),
        log_cut: run.calls.len().saturating_sub(MAX_CALL_LOG) as u64,
    };

    let mut writes = Writes {
        ranges: 0,
        bytes: 0,
        code_bytes: 0,
        cut: run.truncated.written,
        list: run
            .written
            .iter()
            .take(MAX_WRITE_LIST)
            .map(|w| trail::written(w, cx.section))
            .collect(),
        list_cut: run.written.len().saturating_sub(MAX_WRITE_LIST) as u64,
    };
    for w in &run.written {
        writes.ranges += 1;
        writes.bytes += w.bytes.len() as u64;
        writes.code_bytes += (0..w.bytes.len() as u64).filter(|i| is_code(w.va + i)).count() as u64;
    }

    let exceptions = Exceptions {
        handler_calls: stats.handler_calls,
        handlers: stats
            .handlers
            .iter()
            .take(MAX_HANDLERS)
            .map(|h| Handler {
                code: h.code,
                fault: h.fault,
                handler: h.handler,
                end: end(h.ended()),
            })
            .collect(),
        cut: stats.handlers_cut + stats.handlers.len().saturating_sub(MAX_HANDLERS) as u64,
    };

    let stop = Stop::from(&run.ending);
    let registers = Registers {
        gpr: stats.registers.gpr.clone(),
        rip: stats.registers.rip,
        rflags: stats.registers.rflags,
        sentinel_base: stats.sentinel_base,
    };
    let first_fault = exceptions.handlers.first().map(|h| (h.code, h.fault));
    let diagnosis = diagnosis::diagnose(&stop, &registers, cx.shape, first_fault);
    let exact = Exact {
        process: cx.process,
        stop,
        steps: Steps { total: stats.steps.used, guest: stats.guest_steps, api: stats.api_steps },
        limits: Limits {
            steps: used(stats.steps),
            accesses: used(stats.accesses),
            bytes_written: used(stats.bytes_written),
            commit: used(stats.commit),
            returned: used(stats.returned),
            calls_listed: used(stats.calls_listed),
        },
        coverage,
        calls,
        writes,
        exceptions,
        registers,
        diagnosis,
    };
    let timing = measured.map(|m| Timing {
        setup: m.setup,
        run: m.run,
        decodes: m.engine.decodes,
        slow_fetches: m.engine.slow_fetches,
        budget: m.budget.map(|b| Spent {
            instructions: b.instructions,
            wall: b.wall_time,
            calls: b.calls,
            host_bytes: b.host_bytes,
        }),
    });
    Report { exact, timing, stamp: Stamp::current() }
}

impl From<&CallsByModel> for ByModel {
    fn from(m: &CallsByModel) -> Self {
        Self {
            shim: m.shim,
            world: m.world,
            dispatcher: m.dispatcher,
            crt_contract: m.crt_contract,
            unchecked: m.unchecked,
            unmodelled: m.unmodelled,
            captured: m.captured,
        }
    }
}

impl ByModel {
    fn add(&mut self, m: &CallsByModel) {
        self.shim += m.shim;
        self.world += m.world;
        self.dispatcher += m.dispatcher;
        self.crt_contract += m.crt_contract;
        self.unchecked += m.unchecked;
        self.unmodelled += m.unmodelled;
        self.captured += m.captured;
    }

    /// All calls counted.
    pub fn sum(&self) -> u64 {
        self.shim
            + self.world
            + self.dispatcher
            + self.crt_contract
            + self.unchecked
            + self.unmodelled
            + self.captured
    }
}

fn end(e: HandlerEnd) -> &'static str {
    match e {
        HandlerEnd::ContinueExecution => "continue_execution",
        HandlerEnd::ContinueSearch => "continue_search",
        HandlerEnd::ExecuteHandler => "execute_handler",
        HandlerEnd::Unwound { .. } => "unwound",
        HandlerEnd::NestedException => "nested_exception",
        HandlerEnd::CollidedUnwind => "collided_unwind",
        HandlerEnd::Returned => "returned",
        HandlerEnd::Unknown { .. } => "unknown_disposition",
        HandlerEnd::Failed => "failed",
        HandlerEnd::Unfinished => "unfinished",
        _ => "unrecognised",
    }
}
