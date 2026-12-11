//! The report as rows: the one view MCP, the GUI and the CLI render. Every
//! field of the report is destructured here without `..`, so a new field is a
//! compile error until it has a row.

use std::fmt::Write as _;
use std::time::Duration;

use super::{
    ByModel, Calls, Cause, Coverage, Diagnosis, Exact, Exceptions, Handler, Hot, Import, LastCall,
    Limits, LoggedCall, Registers, Report, Spent, Stamp, Steps, Stop, Syscall, Timing, Used,
    Writes, WrittenRange, gpr_name,
};

/// Group of rows, in display order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Section {
    Verdict,
    Diagnosis,
    Steps,
    Limits,
    Speed,
    Coverage,
    Calls,
    Writes,
    Exceptions,
    Registers,
    Stamp,
}

impl Section {
    pub const ALL: [Section; 11] = [
        Self::Verdict,
        Self::Diagnosis,
        Self::Steps,
        Self::Limits,
        Self::Speed,
        Self::Coverage,
        Self::Calls,
        Self::Writes,
        Self::Exceptions,
        Self::Registers,
        Self::Stamp,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::Verdict => "verdict",
            Self::Diagnosis => "diagnosis",
            Self::Steps => "steps",
            Self::Limits => "limits",
            Self::Speed => "speed",
            Self::Coverage => "coverage",
            Self::Calls => "calls",
            Self::Writes => "writes",
            Self::Exceptions => "exceptions",
            Self::Registers => "registers",
            Self::Stamp => "stamp",
        }
    }
}

/// How far a figure can be trusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Quality {
    /// Counted; the same for two runs of the same call.
    Exact,
    /// Timed or engine-dependent; differs from run to run.
    Measured,
    /// Exact for what was kept, but a limit cut part of it.
    Truncated,
    /// Not known for this run.
    Unknown,
}

impl Quality {
    pub fn name(self) -> &'static str {
        match self {
            Self::Exact => "exact",
            Self::Measured => "measured",
            Self::Truncated => "truncated",
            Self::Unknown => "unknown",
        }
    }
}

/// One figure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Count(u64),
    /// A virtual address.
    Va(u64),
    /// A code, flags or other bit pattern.
    Hex(u64),
    Used {
        used: u64,
        limit: u64,
    },
    Micros(u64),
    Flag(bool),
    /// Text made by VectRE; guest names in it went through `GuestText`.
    Text(String),
    Unknown,
}

impl Value {
    /// The value as the CLI and the GUI print it.
    pub fn display(&self) -> String {
        match self {
            Self::Count(n) => n.to_string(),
            Self::Va(va) | Self::Hex(va) => format!("{va:#x}"),
            Self::Used { used, limit } => {
                let pct = if *limit == 0 { 0.0 } else { *used as f64 * 100.0 / *limit as f64 };
                format!("{used} / {limit} ({pct:.1}%)")
            }
            Self::Micros(us) => format!("{:.3} ms", *us as f64 / 1000.0),
            Self::Flag(b) => b.to_string(),
            Self::Text(t) => t.clone(),
            Self::Unknown => "unknown".to_owned(),
        }
    }
}

/// One row of the report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub section: Section,
    /// Stable dotted name, e.g. `limits.steps`; list items repeat theirs.
    pub key: &'static str,
    pub value: Value,
    pub quality: Quality,
}

struct Rows(Vec<Row>);

impl Rows {
    fn push(&mut self, section: Section, key: &'static str, value: Value, quality: Quality) {
        self.0.push(Row { section, key, value, quality });
    }
    fn exact(&mut self, section: Section, key: &'static str, value: Value) {
        self.push(section, key, value, Quality::Exact);
    }
}

fn cut(truncated: bool) -> Quality {
    if truncated { Quality::Truncated } else { Quality::Exact }
}

fn micros(d: Duration) -> Value {
    Value::Micros(u64::try_from(d.as_micros()).unwrap_or(u64::MAX))
}

impl Report {
    /// Every figure of the report, in display order.
    pub fn rows(&self) -> Vec<Row> {
        let Report { exact, timing, stamp } = self;
        let Exact {
            stop,
            steps,
            limits,
            coverage,
            calls,
            writes,
            exceptions,
            registers,
            diagnosis,
            process,
        } = exact;
        let mut r = Rows(Vec::new());
        verdict(&mut r, stop);
        if let Some(p) = process {
            process_rows(&mut r, p);
        }
        if let Some(d) = diagnosis {
            diagnosis_rows(&mut r, d, registers.bits());
        }
        step_rows(&mut r, *steps);
        limit_rows(&mut r, *limits);
        speed(&mut r, timing.as_ref(), steps.total);
        coverage_rows(&mut r, coverage);
        call_rows(&mut r, calls);
        write_rows(&mut r, writes);
        exception_rows(&mut r, exceptions);
        register_rows(&mut r, registers);
        stamp_rows(&mut r, *stamp);
        r.0
    }
}

fn verdict(r: &mut Rows, stop: &Stop) {
    use Section::Verdict as S;
    r.exact(S, "stop.reason", Value::Text(stop.reason().to_owned()));
    if let Some(at) = stop.at() {
        r.exact(S, "stop.at", Value::Va(at));
    }
    match stop {
        Stop::Returned | Stop::Unrecognised => {}
        Stop::Exited { code } => r.exact(S, "stop.exit_code", Value::Hex(u64::from(*code))),
        Stop::UnmodelledImport { name, libraries, call_site: _, by_dispatcher } => {
            r.exact(S, "stop.import", Value::Text(name.display()));
            r.exact(S, "stop.libraries", Value::Text(join(libraries.iter().map(|l| l.display()))));
            r.exact(S, "stop.by_dispatcher", Value::Flag(*by_dispatcher));
        }
        Stop::UnboundSlot { iat_va, original_target, reason, call_site: _ } => {
            r.exact(S, "stop.iat_slot", Value::Va(*iat_va));
            r.exact(S, "stop.original_target", Value::Va(*original_target));
            r.exact(S, "stop.detail", Value::Text((*reason).to_owned()));
        }
        Stop::StackOutOfRange { at: _, entry_sp, requested } => {
            r.exact(S, "stop.entry_sp", Value::Va(*entry_sp));
            r.exact(S, "stop.requested_sp", Value::Va(*requested));
        }
        Stop::UnmappedAccess { at: _, address, kind } => {
            r.exact(S, "stop.address", Value::Va(*address));
            r.exact(S, "stop.access", Value::Text((*kind).to_owned()));
        }
        Stop::InstructionLimit { steps } => r.exact(S, "stop.steps", Value::Count(*steps)),
        Stop::ReachedAddress { at: _ } | Stop::WrittenCode { at: _ } => {}
        Stop::WorkLimit { bound, count, at: _ } => {
            r.exact(S, "stop.bound", Value::Text((*bound).to_owned()));
            r.exact(S, "stop.count", Value::Count(*count));
        }
        Stop::Budget { resource, limit, spent, at: _ } => {
            r.exact(S, "stop.budget", Value::Used { used: *spent, limit: *limit });
            r.exact(S, "stop.unit", Value::Text(resource.unit().to_owned()));
        }
        Stop::FastFail { code, at: _ } => r.exact(S, "stop.code", Value::Hex(*code)),
        Stop::GuestException { code, at: _, depth } => {
            r.exact(S, "stop.code", Value::Hex(u64::from(*code)));
            r.exact(S, "stop.depth", Value::Count(*depth));
        }
        Stop::EnvironmentRefused { at: _, what, syscall } => {
            r.exact(S, "stop.detail", Value::Text((*what).to_owned()));
            if let Some(Syscall { number, gate, service, class }) = syscall {
                r.exact(S, "stop.number", Value::Hex(u64::from(*number)));
                r.exact(S, "stop.gate", Value::Text((*gate).to_owned()));
                if let Some(service) = service {
                    r.exact(S, "stop.service", Value::Text(service.display()));
                }
                if let Some(class) = class {
                    r.exact(S, "stop.class", Value::Count(u64::from(*class)));
                }
            }
        }
        Stop::ShimRefused { at: _, api, reason } => {
            r.exact(S, "stop.import", Value::Text(api.display()));
            r.exact(S, "stop.detail", Value::Text((*reason).to_owned()));
        }
        Stop::UnsupportedInstruction { at: _, mnemonic, kind } => {
            r.exact(S, "stop.mnemonic", Value::Text(mnemonic.display()));
            r.exact(S, "stop.detail", Value::Text((*kind).to_owned()));
        }
        Stop::EngineStopped { at: _, reason } => {
            r.exact(S, "stop.detail", Value::Text((*reason).to_owned()));
        }
        Stop::HandlerLoop { code, fault: _, handler, repeats } => {
            r.exact(S, "stop.code", Value::Hex(u64::from(*code)));
            r.exact(S, "stop.handler", Value::Va(*handler));
            r.exact(S, "stop.repeats", Value::Count(u64::from(*repeats)));
        }
    }
}

fn diagnosis_rows(r: &mut Rows, d: &Diagnosis, bits: u32) {
    use Section::Diagnosis as S;
    let Diagnosis { cause, hints } = d;
    r.exact(S, "diagnosis.cause", Value::Text(cause.code().to_owned()));
    match cause {
        Cause::Unset { address, access, slot, offset, via, argument, certain } => {
            r.exact(S, "diagnosis.address", Value::Va(*address));
            r.exact(S, "diagnosis.access", Value::Text((*access).to_owned()));
            r.exact(S, "diagnosis.slot", Value::Text(slot.name(bits)));
            r.exact(S, "diagnosis.offset", Value::Text(signed_hex(*offset)));
            if let Some(via) = via {
                r.exact(S, "diagnosis.via", Value::Text(gpr_name(bits, *via).to_owned()));
            }
            if let Some(n) = argument {
                r.exact(S, "diagnosis.argument", Value::Count(u64::from(*n)));
            }
            let how = if *certain { "register_holds_marker" } else { "inferred" };
            r.exact(S, "diagnosis.evidence", Value::Text(how.to_owned()));
        }
        Cause::NullPointer { address, access }
        | Cause::OutsideImage { address, access }
        | Cause::NotCaptured { address, access } => {
            r.exact(S, "diagnosis.address", Value::Va(*address));
            r.exact(S, "diagnosis.access", Value::Text((*access).to_owned()));
        }
        Cause::Steps { limit } => r.exact(S, "diagnosis.limit", Value::Count(*limit)),
        Cause::Wall { limit_ms } => r.exact(S, "diagnosis.limit_ms", Value::Count(*limit_ms)),
        Cause::Exception { code, name } => {
            r.exact(S, "diagnosis.code", Value::Hex(u64::from(*code)));
            if let Some(name) = name {
                r.exact(S, "diagnosis.exception", Value::Text((*name).to_owned()));
            }
        }
        Cause::HandlerLoop { code, fault, handler, repeats } => {
            r.exact(S, "diagnosis.code", Value::Hex(u64::from(*code)));
            r.exact(S, "diagnosis.address", Value::Va(*fault));
            r.exact(S, "diagnosis.handler", Value::Va(*handler));
            r.exact(S, "diagnosis.repeats", Value::Count(u64::from(*repeats)));
        }
        Cause::Stack { entry_sp, requested } => {
            r.exact(S, "diagnosis.entry_sp", Value::Va(*entry_sp));
            r.exact(S, "diagnosis.requested_sp", Value::Va(*requested));
        }
    }
    r.exact(S, "diagnosis.summary", Value::Text(cause.summary(bits)));
    for hint in hints {
        r.exact(S, "diagnosis.hint", Value::Text(hint.code()));
    }
}

/// `+0xc`, `-0x4`.
fn signed_hex(v: i64) -> String {
    if v < 0 { format!("-{:#x}", v.unsigned_abs()) } else { format!("+{v:#x}") }
}

fn step_rows(r: &mut Rows, steps: Steps) {
    let Steps { total, guest, api } = steps;
    r.exact(Section::Steps, "steps.total", Value::Count(total));
    r.exact(Section::Steps, "steps.guest", Value::Count(guest));
    r.exact(Section::Steps, "steps.api", Value::Count(api));
}

fn limit_rows(r: &mut Rows, limits: Limits) {
    let Limits { steps, accesses, bytes_written, commit, returned, calls_listed } = limits;
    let v = |u: Used| Value::Used { used: u.used, limit: u.limit };
    r.exact(Section::Limits, "limits.steps", v(steps));
    r.exact(Section::Limits, "limits.accesses", v(accesses));
    r.exact(Section::Limits, "limits.bytes_written", v(bytes_written));
    r.exact(Section::Limits, "limits.commit_peak", v(commit));
    r.exact(Section::Limits, "limits.written_list", v(returned));
    r.exact(Section::Limits, "limits.calls_listed", v(calls_listed));
}

fn speed(r: &mut Rows, timing: Option<&Timing>, steps: u64) {
    use Section::Speed as S;
    let Some(Timing { setup, run, decodes, slow_fetches, budget }) = timing else {
        for key in ["speed.setup", "speed.run", "speed.steps_per_second", "speed.decodes"] {
            r.push(S, key, Value::Unknown, Quality::Unknown);
        }
        return;
    };
    let m = Quality::Measured;
    r.push(S, "speed.setup", micros(*setup), m);
    r.push(S, "speed.run", micros(*run), m);
    let secs = run.as_secs_f64();
    let rate = if secs > 0.0 { Value::Count((steps as f64 / secs) as u64) } else { Value::Unknown };
    let q = if rate == Value::Unknown { Quality::Unknown } else { m };
    r.push(S, "speed.steps_per_second", rate, q);
    r.push(S, "speed.decodes", Value::Count(*decodes), m);
    r.push(S, "speed.slow_fetches", Value::Count(*slow_fetches), m);
    match budget {
        Some(Spent { instructions, wall, calls, host_bytes }) => {
            r.push(S, "speed.env_instructions", Value::Count(*instructions), m);
            r.push(S, "speed.env_wall", micros(*wall), m);
            r.push(S, "speed.env_calls", Value::Count(*calls), m);
            r.push(S, "speed.env_host_bytes", Value::Count(*host_bytes), m);
        }
        None => r.push(S, "speed.env_budget", Value::Unknown, Quality::Unknown),
    }
}

fn coverage_rows(r: &mut Rows, coverage: &Coverage) {
    let Coverage { distinct, in_code, hottest } = coverage;
    r.exact(Section::Coverage, "coverage.distinct", Value::Count(*distinct));
    r.exact(Section::Coverage, "coverage.in_code", Value::Count(*in_code));
    for Hot { va, count } in hottest {
        r.exact(Section::Coverage, "coverage.hot", Value::Text(format!("{va:#x} × {count}")));
    }
}

fn call_rows(r: &mut Rows, calls: &Calls) {
    use Section::Calls as S;
    let Calls {
        total,
        listed,
        cut: calls_cut,
        placeholder,
        by_model,
        imports,
        imports_cut,
        last,
        log,
        log_cut,
    } = calls;
    r.exact(S, "calls.total", Value::Count(*total));
    r.exact(S, "calls.listed", Value::Count(*listed));
    r.exact(S, "calls.cut", Value::Count(*calls_cut));
    r.exact(S, "calls.placeholder", Value::Count(*placeholder));
    r.exact(S, "calls.by_model", Value::Text(models(by_model)));
    for Import { name, libraries, calls, first, by_model } in imports {
        let mut t = format!(
            "{} [{}] × {calls}",
            name.display(),
            join(libraries.iter().map(|l| l.display()))
        );
        if let Some((site, step)) = first {
            let _ = write!(t, " first {site:#x} @{step}");
        }
        let _ = write!(t, " · {}", models(by_model));
        r.exact(S, "calls.import", Value::Text(t));
    }
    r.exact(S, "calls.imports_cut", Value::Count(*imports_cut));
    if let Some(LastCall { name, call_site, step }) = last {
        let t = format!("{} {call_site:#x} @{step}", name.display());
        r.push(S, "calls.last_listed", Value::Text(t), cut(*calls_cut > 0));
    }
    for LoggedCall { step, call_site, name, library, args, model, returned, captured } in log {
        let mut t = format!("@{step} {call_site:#x} ");
        if let Some(lib) = library {
            let _ = write!(t, "{}!", lib.display());
        }
        let args: Vec<String> = args.iter().map(|a| format!("{a:#x}")).collect();
        let _ = write!(t, "{}({})", name.display(), args.join(", "));
        match (returned, captured) {
            (Some(v), _) => {
                let _ = write!(t, " -> {v:#x}");
            }
            // The call went on as the dump's own code: no value came back here.
            (None, Some(target)) => {
                let _ = write!(t, " -> runs {target:#x}");
            }
            (None, None) => t.push_str(" -> none"),
        }
        let _ = write!(t, " [{model}]");
        r.exact(S, "calls.call", Value::Text(t));
    }
    r.exact(S, "calls.log_cut", Value::Count(*log_cut));
}

fn models(m: &ByModel) -> String {
    let ByModel { shim, world, dispatcher, crt_contract, unchecked, unmodelled, captured } = *m;
    let mut t = String::new();
    for (name, n) in [
        ("shim", shim),
        ("world", world),
        ("dispatcher", dispatcher),
        ("crt", crt_contract),
        ("unchecked", unchecked),
        ("unmodelled", unmodelled),
        ("captured", captured),
    ] {
        if n > 0 {
            if !t.is_empty() {
                t.push(' ');
            }
            let _ = write!(t, "{name}={n}");
        }
    }
    if t.is_empty() { "none".to_owned() } else { t }
}

fn write_rows(r: &mut Rows, writes: &Writes) {
    let Writes { ranges, bytes, code_bytes, cut: ranges_cut, list, list_cut } = writes;
    let q = cut(*ranges_cut > 0);
    r.push(Section::Writes, "writes.ranges", Value::Count(*ranges), q);
    r.push(Section::Writes, "writes.bytes", Value::Count(*bytes), q);
    r.push(Section::Writes, "writes.code_bytes", Value::Count(*code_bytes), q);
    r.exact(Section::Writes, "writes.cut", Value::Count(*ranges_cut));
    for WrittenRange { va, len, region, section, buffer, bytes: _, by, freed, rewritten, text } in
        list
    {
        let mut t = format!("{va:#x} len={len} {region}");
        if let Some(section) = section {
            let _ = write!(t, " section={section}");
        }
        if let Some(buffer) = buffer {
            let _ = write!(t, " buffer={buffer}");
        }
        let _ = write!(t, " by={by}");
        if *freed {
            t.push_str(" freed");
        }
        if *rewritten {
            t.push_str(" rewritten");
        }
        if let Some(text) = text {
            let _ = write!(t, " {}", text.display());
        }
        r.exact(Section::Writes, "writes.range", Value::Text(t));
    }
    r.exact(Section::Writes, "writes.list_cut", Value::Count(*list_cut));
}

fn exception_rows(r: &mut Rows, exceptions: &Exceptions) {
    use Section::Exceptions as S;
    let Exceptions { handler_calls, handlers, cut: handlers_cut } = exceptions;
    r.exact(S, "exceptions.handler_calls", Value::Count(*handler_calls));
    for Handler { code, fault, handler, end } in handlers {
        let t = format!("{code:#010x} at {fault:#x} → {handler:#x}: {end}");
        r.exact(S, "exceptions.handler", Value::Text(t));
    }
    r.exact(S, "exceptions.cut", Value::Count(*handlers_cut));
}

fn process_rows(r: &mut Rows, p: &super::ProcessContext) {
    use Section::Verdict as S;
    r.exact(S, "process.thread", Value::Count(u64::from(p.thread)));
    r.exact(S, "process.teb", Value::Va(p.teb));
    r.exact(S, "process.teb_proof", Value::Text(p.teb_proof.to_owned()));
    r.exact(S, "process.module", Value::Va(p.module_base));
    r.exact(S, "process.heaps", Value::Count(p.heaps));
}

fn register_rows(r: &mut Rows, registers: &Registers) {
    let bits = registers.bits();
    let Registers { gpr, rip, rflags, sentinel_base } = registers;
    for (n, value) in (0..=u8::MAX).zip(gpr) {
        r.exact(Section::Registers, gpr_name(bits, n), Value::Hex(*value));
    }
    r.exact(Section::Registers, "rip", Value::Va(*rip));
    r.exact(Section::Registers, "rflags", Value::Hex(*rflags));
    if *sentinel_base != 0 {
        r.exact(Section::Registers, "sentinel_base", Value::Hex(*sentinel_base));
    }
}

fn stamp_rows(r: &mut Rows, stamp: Stamp) {
    let Stamp { vectre, facts, remu64 } = stamp;
    r.exact(Section::Stamp, "stamp.vectre", Value::Text(vectre.to_owned()));
    r.exact(Section::Stamp, "stamp.facts", Value::Count(u64::from(facts)));
    if remu64 == "unknown" {
        r.push(Section::Stamp, "stamp.remu64", Value::Unknown, Quality::Unknown);
    } else {
        r.exact(Section::Stamp, "stamp.remu64", Value::Text(remu64.to_owned()));
    }
}

fn join(items: impl Iterator<Item = String>) -> String {
    items.collect::<Vec<_>>().join(", ")
}
