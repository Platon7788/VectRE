//! A dynamic, differential oracle for `Confirmed` integer returns, by a
//! principle the analyses do not use: run the code in `remu64` twice with
//! one input changed and compare. It sees nothing of the static rules —
//! no frame, no taint, no summary — only what the processor does, so a
//! route the rules forget shows up as a difference.
//!
//! - x86 ([`own_edx_dyn`]): an own `EdxNotOwn` fact says the `edx`
//!   written at its address is built from nothing the caller supplies.
//!   The function runs from its entry under a baseline, then with exactly
//!   one class of caller-controlled input changed — the registers at the
//!   entry, the stack arguments, memory nobody mapped (what pointers and
//!   constant addresses outside the image reach), the image's writable
//!   data. Where both runs take the same path, an `edx` after the address
//!   that differs is data flow from the caller: the fact is refuted.
//! - x64 ([`dword_dyn`]): a `Confirmed` integer of four bytes or less
//!   says the readers take the low dword alone. Each caller runs twice,
//!   the second time with `rax[63:32]` flipped as the callee returns at
//!   each site: a different path, a different store outside the caller's
//!   own frame, a different register at the caller's exit — any general
//!   register but `rax` (callee-saved or volatile: a custom convention may
//!   return in it), any `xmm` (`movq xmm0, rax` returns all of it as a
//!   float) — or a different low dword of `rax` there is a read of the
//!   upper half; the upper half alone different at the exit is handed to
//!   the caller's callers, checked the same way in turn (a caller nobody
//!   calls: an unseen reader).
//!
//! Memory nobody mapped is mapped on first touch with a pattern of the
//! run's seed. A call that leaves the image's code — an import, an
//! indirect call — returns at once with constants in `eax`/`edx` (the
//! analyses' premise: the compiler cannot know what it returns) and
//! writes nothing. A pair of runs that do not both reach the return (fuel,
//! a fault, an interrupt), x86 runs taking different paths, an x64 site the
//! run never returns from, the upper half handed past [`DEPTH`] callers up,
//! and callers and sites past [`CALLERS_MAX`] / [`SITES_MAX`] prove nothing
//! either way: they are counted apart ([`Dyn::no_verdict`]), never as
//! compared pairs.

use std::collections::{BTreeMap, HashMap};

use remu64::memory::{MemoryTrait, OwnedMemory};
use remu64::{
    AccessKind, Engine, EngineMode, FaultOutcome, HookAction, HookManager, Permission,
    Register as R, RunStop,
};
use vect_db::queries::{Function, vir_ssa};
use vect_db::{Database, ImageInput, call_facts, call_graph};
use vect_image::Image;
use vect_ir::OpCode;

const STACK_PAGE: u64 = 0x1000_0000;
const STACK_SIZE: u64 = 0x1_0000;
/// The caller's SP before its `call`.
const STACK: u64 = STACK_PAGE + 0xC000;
/// Bytes of caller-supplied stack above the return address.
const ARGS: u64 = 0x100;
const RET_ADDR: u64 = 0x3000_0000;
const FUEL: usize = 20_000;
/// What a call out of the image leaves in `eax` and `edx`.
const OPAQUE: [u32; 2] = [0x1357_9BDF, 0x2468_ACE0];
/// `rax[63:32]` flipped at a site's return.
const FLIP: u64 = 0xA5A5_5A5A_0000_0000;
/// How far [`dword_dyn`] follows `rax` handed to callers' exits.
const DEPTH: u32 = 2;
const CALLERS_MAX: usize = 4;
const SITES_MAX: usize = 2;

/// What a dynamic check compared: pairs of runs with a verdict, and
/// pairs, sites or callers it could give none ([`no_verdict`]).
///
/// [`no_verdict`]: Dyn::no_verdict
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Dyn {
    pub compared: usize,
    pub no_verdict: usize,
}

impl Dyn {
    fn add(&mut self, o: Dyn) {
        self.compared += o.compared;
        self.no_verdict += o.no_verdict;
    }
}

/// The shape of the values a run starts with — pointers into distinct
/// places, small integers, zeros — so that one of them keeps the path a
/// function takes for the other's values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Family {
    Wide,
    Small,
    Zero,
}

const FAMILIES: [Family; 3] = [Family::Wide, Family::Small, Family::Zero];

/// A class of caller-controlled input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Class {
    Registers,
    Stack,
    Memory,
    Globals,
}

const CLASSES: [Class; 4] = [Class::Registers, Class::Stack, Class::Memory, Class::Globals];

/// The seeds of one run, by class (`globals` 0: the image's own data).
#[derive(Clone, Copy, Debug)]
struct Inputs {
    family: Family,
    regs: u64,
    stack: u64,
    memory: u64,
    globals: u64,
}

impl Inputs {
    fn base(family: Family) -> Inputs {
        Inputs { family, regs: 1, stack: 1, memory: 1, globals: 0 }
    }

    fn vary(self, class: Class) -> Inputs {
        let mut v = self;
        match class {
            Class::Registers => v.regs = 2,
            Class::Stack => v.stack = 2,
            Class::Memory => v.memory = 2,
            Class::Globals => v.globals = 2,
        }
        v
    }
}

fn mix(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

/// The dword at `addr` of memory seeded `seed`.
fn word(family: Family, seed: u64, addr: u64) -> u32 {
    let h = mix(seed.wrapping_mul(0x1_0000_0001) ^ (addr & !3) ^ ((family as u64) << 56)) as u32;
    match family {
        Family::Small => h & 0xFF,
        Family::Wide | Family::Zero => h,
    }
}

/// Register `n`'s value at the entry.
fn reg_value(family: Family, seed: u64, n: u64) -> u64 {
    match family {
        Family::Wide => 0x2000_0000 + n * 0x1_0000 + 0x8000 + seed * 0x100 + (seed << 40),
        Family::Small => 1 + n + seed * 0x10,
        Family::Zero => (seed - 1) * (n + 1),
    }
}

const GP: [R; 16] = [
    R::RAX,
    R::RCX,
    R::RDX,
    R::RBX,
    R::RSP,
    R::RBP,
    R::RSI,
    R::RDI,
    R::R8,
    R::R9,
    R::R10,
    R::R11,
    R::R12,
    R::R13,
    R::R14,
    R::R15,
];

/// The general registers compared at an x64 caller's exit beside `rax`:
/// callee-saved on Win64 (the stack pointer aside) and volatile.
const OTHER64: [R; 14] = [
    R::RBX,
    R::RBP,
    R::RSI,
    R::RDI,
    R::R12,
    R::R13,
    R::R14,
    R::R15,
    R::RCX,
    R::RDX,
    R::R8,
    R::R9,
    R::R10,
    R::R11,
];

const XMM: [R; 16] = [
    R::XMM0,
    R::XMM1,
    R::XMM2,
    R::XMM3,
    R::XMM4,
    R::XMM5,
    R::XMM6,
    R::XMM7,
    R::XMM8,
    R::XMM9,
    R::XMM10,
    R::XMM11,
    R::XMM12,
    R::XMM13,
    R::XMM14,
    R::XMM15,
];

fn fill(e: &mut Engine<OwnedMemory>, page: u64, family: Family, seed: u64, perm: Permission) {
    if e.memory.is_mapped(page) || e.memory.map(page, 0x1000, perm).is_err() {
        return;
    }
    let bytes: Vec<u8> =
        (0..0x400u64).flat_map(|i| word(family, seed, page + i * 4).to_le_bytes()).collect();
    let _ = e.memory.write(page, &bytes);
}

/// The image mapped (code read and execute, the rest read and write, the
/// writable data perturbed by `globals`), the stack with the caller's
/// arguments and the return address: the engine and the entry SP.
fn engine(image: &Image, inp: Inputs) -> (Engine<OwnedMemory>, u64) {
    let wide = image.bits() == 64;
    let mode = if wide { EngineMode::Mode64 } else { EngineMode::Mode32 };
    let mut e = Engine::<OwnedMemory>::new(mode);
    let map = |e: &mut Engine<OwnedMemory>, va: u64, len: u64, perm: Permission| {
        let mut a = va & !0xFFF;
        while a < (va + len + 0xFFF) & !0xFFF {
            if !e.memory.is_mapped(a) {
                let _ = e.memory.map(a, 0x1000, perm);
            }
            a += 0x1000;
        }
    };
    let base = image.base();
    let first = image.sections().iter().map(|s| s.start).min().unwrap_or(base + 0x1000);
    if let Some(h) = image.bytes_at(base, (first - base) as usize) {
        map(&mut e, base, first - base, Permission::READ | Permission::WRITE);
        let _ = e.memory.write(base, &h);
    }
    for s in image.sections() {
        let len = s.end.saturating_sub(s.start);
        if len == 0 {
            continue;
        }
        let perm = if s.executable {
            Permission::READ | Permission::EXEC
        } else {
            Permission::READ | Permission::WRITE
        };
        map(&mut e, s.start, len, perm);
        if let Some(b) = image.bytes_at(s.start, len as usize) {
            let mut b = b.into_owned();
            if !s.executable && inp.globals != 0 {
                for (i, x) in b.iter_mut().enumerate() {
                    let a = s.start + i as u64;
                    *x ^= word(inp.family, inp.globals, a).to_le_bytes()[(a & 3) as usize];
                }
            }
            let _ = e.memory.write_code(s.start, &b);
        }
    }
    map(&mut e, STACK_PAGE, STACK_SIZE, Permission::READ | Permission::WRITE);
    map(&mut e, RET_ADDR, 0x1000, Permission::ALL);
    let mask = if wide { u64::MAX } else { 0xFFFF_FFFF };
    for (n, r) in GP.iter().enumerate() {
        if n != 4 {
            e.reg_write(*r, reg_value(inp.family, inp.regs, n as u64) & mask);
        }
    }
    e.reg_write(R::RFLAGS, 0x202);
    let (sp, ptr) = if wide { (STACK - 0x28, 8) } else { (STACK - 4, 4) };
    let ret = if wide {
        RET_ADDR.to_le_bytes().to_vec()
    } else {
        (RET_ADDR as u32).to_le_bytes().to_vec()
    };
    let _ = e.memory.write(sp, &ret);
    let args: Vec<u8> = (0..ARGS / 4)
        .flat_map(|i| word(inp.family, inp.stack, sp + ptr + i * 4).to_le_bytes())
        .collect();
    let _ = e.memory.write(sp + ptr, &args);
    e.reg_write(R::RSP, sp);
    (e, sp)
}

/// The hooks of one run.
struct Probe<'a> {
    code: &'a [(u64, u64)],
    wide: bool,
    inp: Inputs,
    trace: u64,
    prev: u64,
    /// x86: `edx` after each execution of this address.
    watch: Option<u64>,
    after: Vec<u32>,
    /// x64: the call whose return gets `rax[63:32]` flipped (`flip`), and
    /// where and at which SP that return lands once it executes.
    site: Option<u64>,
    flip: bool,
    armed: Option<(u64, u64)>,
    flipped: bool,
    /// Bytes written outside the stack below `frame_top`, last value.
    frame_top: u64,
    writes: BTreeMap<u64, u8>,
}

impl HookManager<OwnedMemory> for Probe<'_> {
    fn on_pre_code(
        &mut self,
        e: &mut Engine<OwnedMemory>,
        address: u64,
    ) -> remu64::Result<HookAction> {
        self.trace = mix(self.trace ^ address);
        if self.watch == Some(self.prev) {
            self.after.push(e.reg_read(R::RDX) as u32);
        }
        if let Some((back, sp)) = self.armed
            && address == back
            && e.reg_read(R::RSP) == sp
        {
            if self.flip {
                e.reg_write(R::RAX, e.reg_read(R::RAX) ^ FLIP);
            }
            self.flipped = true;
            self.armed = None;
        }
        let inside = self.code.iter().any(|&(s, t)| (s..t).contains(&address));
        if address != RET_ADDR && !inside {
            // A call out of the image's code: return constants at once.
            let mut stub = vec![0xB8];
            stub.extend(OPAQUE[0].to_le_bytes());
            stub.push(0xBA);
            stub.extend(OPAQUE[1].to_le_bytes());
            stub.push(0xC3);
            for page in [address & !0xFFF, (address + stub.len() as u64) & !0xFFF] {
                if e.memory.is_mapped(page) {
                    let _ = e.memory.protect(page, 0x1000, Permission::ALL);
                } else {
                    let _ = e.memory.map(page, 0x1000, Permission::ALL);
                }
            }
            let _ = e.memory.write_code(address, &stub);
        }
        self.prev = address;
        Ok(HookAction::Continue)
    }

    fn on_code(
        &mut self,
        e: &mut Engine<OwnedMemory>,
        address: u64,
        size: usize,
    ) -> remu64::Result<HookAction> {
        if self.site == Some(address) {
            self.armed = Some((address + size as u64, e.reg_read(R::RSP)));
        }
        Ok(HookAction::Continue)
    }

    fn on_mem_write(
        &mut self,
        _e: &mut Engine<OwnedMemory>,
        address: u64,
        data: &[u8],
    ) -> remu64::Result<()> {
        for (i, &b) in data.iter().enumerate() {
            let a = address + i as u64;
            if !(STACK_PAGE..self.frame_top).contains(&a) {
                self.writes.insert(a, b);
            }
        }
        Ok(())
    }

    fn on_mem_fault(
        &mut self,
        e: &mut Engine<OwnedMemory>,
        kind: AccessKind,
        address: u64,
        size: usize,
    ) -> remu64::Result<FaultOutcome> {
        if kind == AccessKind::Fetch {
            return Ok(FaultOutcome::Declined);
        }
        let limit = if self.wide { u64::MAX } else { 0xFFFF_FFFF };
        let end = address.saturating_add(size.max(1) as u64 - 1).min(limit);
        let mut page = address & !0xFFF;
        while page <= end {
            fill(e, page, self.inp.family, self.inp.memory, Permission::READ | Permission::WRITE);
            page += 0x1000;
        }
        Ok(FaultOutcome::Handled)
    }

    fn on_interrupt(
        &mut self,
        e: &mut Engine<OwnedMemory>,
        _intno: u64,
        _size: usize,
    ) -> remu64::Result<()> {
        e.emu_stop();
        Ok(())
    }
}

/// What one run showed.
struct Outcome {
    returned: bool,
    trace: u64,
    after: Vec<u32>,
    flipped: bool,
    writes: BTreeMap<u64, u8>,
    /// `rax`, `rsp`, then [`OTHER64`].
    regs: Vec<u64>,
    xmm: Vec<u128>,
}

fn code_ranges(image: &Image) -> Vec<(u64, u64)> {
    image.sections().iter().filter(|s| s.executable).map(|s| (s.start, s.end)).collect()
}

/// Run `entry` of `image` under `inp`; `watch`: record `edx` after that
/// address; `site`: flip `rax[63:32]` at that call's return (`flip`).
fn run(
    image: &Image,
    entry: u64,
    inp: Inputs,
    watch: Option<u64>,
    site: Option<(u64, bool)>,
) -> Outcome {
    let (mut e, sp) = engine(image, inp);
    let wide = image.bits() == 64;
    let code = code_ranges(image);
    let mut p = Probe {
        code: &code,
        wide,
        inp,
        trace: 0,
        prev: 0,
        watch,
        after: Vec::new(),
        site: site.map(|s| s.0),
        flip: site.is_some_and(|s| s.1),
        armed: None,
        flipped: false,
        frame_top: sp + if wide { 0x28 } else { 4 },
        writes: BTreeMap::new(),
    };
    let stop = e.emu_start_with_reason(entry, RET_ADDR, 0, FUEL, &mut p);
    let returned = matches!(stop, Ok(RunStop::Until)) && e.reg_read(R::RIP) == RET_ADDR;
    if p.watch.is_some() && p.watch == Some(p.prev) {
        p.after.push(e.reg_read(R::RDX) as u32);
    }
    let regs = [R::RAX, R::RSP].iter().chain(OTHER64.iter()).map(|&r| e.reg_read(r)).collect();
    let xmm = if wide { XMM.iter().map(|&r| e.xmm_read(r)).collect() } else { Vec::new() };
    Outcome {
        returned,
        trace: p.trace,
        after: p.after,
        flipped: p.flipped,
        writes: p.writes,
        regs,
        xmm,
    }
}

/// x86: the own `EdxNotOwn` fact at `at` of `f` against runs differing in
/// one class of caller input (the module's rule). `Ok`: the pairs compared
/// and those without a verdict; a fact at a call or an indirect jump is the
/// static oracle's (its kind decides): nothing compared.
pub fn own_edx_dyn(db: &Database, img: ImageInput, f: u64, at: u64) -> Result<Dyn, String> {
    let ssa = vir_ssa(db, img, Function::new(db, f)).as_ref().map_err(|e| format!("{e:?}"))?;
    let jump = ssa.blocks.iter().flat_map(|b| &b.ops).any(|o| {
        o.addr == at && matches!(o.code, OpCode::Call | OpCode::CallInd | OpCode::BranchInd)
    });
    if jump {
        return Ok(Dyn::default());
    }
    let image: &Image = img.parsed(db);
    let mut d = Dyn::default();
    for family in FAMILIES {
        let inp = Inputs::base(family);
        let base = run(image, f, inp, Some(at), None);
        if !base.returned || base.after.is_empty() {
            d.no_verdict += CLASSES.len();
            continue;
        }
        for class in CLASSES {
            let other = run(image, f, inp.vary(class), Some(at), None);
            if !other.returned || other.trace != base.trace {
                d.no_verdict += 1;
                continue;
            }
            d.compared += 1;
            if other.after != base.after {
                return Err(format!(
                    "{f:#x}: edx after {at:#x} is {:#x?} and {:#x?} when only the caller's \
                     {class:?} differ ({family:?})",
                    base.after, other.after
                ));
            }
        }
    }
    Ok(d)
}

/// x64: whether anything past the low dword of `f`'s `rax` is read (the
/// module's rule), over at most [`CALLERS_MAX`] callers and
/// [`SITES_MAX`] sites each, `rax` handed to a caller's exit followed
/// [`DEPTH`] callers up. `Ok`: the pairs compared and what had no verdict.
pub fn dword_dyn(db: &Database, img: ImageInput, f: u64) -> Result<Dyn, String> {
    let mut seen = HashMap::new();
    upper_read(db, img, f, DEPTH, &mut seen)
}

fn upper_read(
    db: &Database,
    img: ImageInput,
    f: u64,
    depth: u32,
    seen: &mut HashMap<u64, Result<Dyn, String>>,
) -> Result<Dyn, String> {
    if let Some(r) = seen.get(&f) {
        return r.clone();
    }
    seen.insert(f, Ok(Dyn::default()));
    let image: &Image = img.parsed(db);
    let callers = call_graph(db, img).callers.get(&f).cloned().unwrap_or_default();
    let mut d = Dyn::default();
    d.no_verdict += callers.len().saturating_sub(CALLERS_MAX);
    let mut result = Ok(());
    'callers: for &c in callers.iter().take(CALLERS_MAX) {
        let facts = call_facts(db, img, Function::new(db, c));
        let all: Vec<u64> = facts
            .calls
            .as_ref()
            .map(Vec::as_slice)
            .unwrap_or(&[])
            .iter()
            .filter(|&&(_, t)| t == f)
            .map(|&(at, _)| at)
            .collect();
        d.no_verdict += all.len().saturating_sub(SITES_MAX);
        for &site in all.iter().take(SITES_MAX) {
            for family in FAMILIES {
                let inp = Inputs::base(family);
                let plain = run(image, c, inp, None, Some((site, false)));
                if !plain.flipped {
                    d.no_verdict += 1;
                    continue;
                }
                let flipped = run(image, c, inp, None, Some((site, true)));
                if !plain.returned && !flipped.returned {
                    d.no_verdict += 1;
                    continue;
                }
                let why = if plain.trace != flipped.trace || plain.returned != flipped.returned {
                    Some("the path".to_string())
                } else if plain.writes != flipped.writes {
                    let at = plain
                        .writes
                        .iter()
                        .find(|(a, b)| flipped.writes.get(a) != Some(b))
                        .or_else(|| {
                            flipped.writes.iter().find(|(a, b)| plain.writes.get(a) != Some(b))
                        })
                        .map(|(a, _)| *a);
                    Some(format!("a store at {at:#x?}"))
                } else if let Some(i) =
                    (1..plain.regs.len()).find(|&i| plain.regs[i] != flipped.regs[i])
                {
                    let r =
                        if i == 1 { "rsp".to_string() } else { format!("{:?}", OTHER64[i - 2]) };
                    Some(format!("{r} at the exit of {c:#x}"))
                } else if let Some(i) =
                    (0..plain.xmm.len()).find(|&i| plain.xmm[i] != flipped.xmm[i])
                {
                    Some(format!("xmm{i} at the exit of {c:#x}"))
                } else if plain.regs[0] as u32 != flipped.regs[0] as u32 {
                    Some(format!("the low dword of {c:#x}'s rax"))
                } else if plain.regs[0] != flipped.regs[0] {
                    // Handed to `c`'s exit: `c`'s callers take it.
                    let up = call_graph(db, img).callers.get(&c).is_some_and(|v| !v.is_empty());
                    if !up {
                        Some(format!("rax handed to the exit of {c:#x}, which nobody calls"))
                    } else if depth > 0 {
                        match upper_read(db, img, c, depth - 1, seen) {
                            Ok(n) => {
                                // The pair's verdict is the callers'; none
                                // there (a cycle, nothing run): none.
                                d.add(n);
                                d.no_verdict += usize::from(n == Dyn::default());
                                None
                            }
                            Err(e) => Some(format!("rax handed to the exit of {c:#x}: {e}")),
                        }
                    } else {
                        // Past the depth: no verdict.
                        d.no_verdict += 1;
                        None
                    }
                } else {
                    d.compared += 1;
                    None
                };
                if let Some(why) = why {
                    result = Err(format!(
                        "{f:#x}: rax[63:32] after the call at {site:#x} in {c:#x} changes {why} ({family:?})"
                    ));
                    break 'callers;
                }
            }
        }
    }
    let r = result.map(|()| d);
    seen.insert(f, r.clone());
    r
}
