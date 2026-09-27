//! Оракул 2′: High против SSA на тех же live_out, что оракул 2, по корпусу.
//!
//! Правда — `Procedure`-символы PDB из модулей корпуса (без CRT), как у
//! `frame_gate` и `signature_gate`. Среди них считаются только функции, у
//! которых [`ssa_verdict`] — `Compared { outcome: Same }`. `Refused`,
//! `Unbuilt`, `SameError` и `Diverged` — пропуск счётчика, не ошибка (у
//! `ssa_verdict` нет варианта Incomplete). High MXCSR не моделирует, поэтому
//! слово управления не сравнивается; GPRs, xmm, страница и оверлеи — как
//! [`vect_analysis::oracle2::compare_one`], без флагов.

mod common;
use common::corpus::*;

use vect_analysis::oracle2::{FUEL, seed_machine};
use vect_db::queries::{Function, functions, image_map, vir_low, vir_ssa};
use vect_db::{Comparison, ImageInput, SsaVerdict, frame, high, signature, ssa_verdict};
use vect_decomp::{
    Abi, Budget, DiagnosticKind, HighFunc, Meter, Profile, build_high, eval_high, simplify,
};
use vect_ir::{SsaFunc, Varnode};
use vect_lift::x86::regfile;
use vect_symbols::{PdbFunction, pdb_modules};
use vect_vir_interp::states::{DATA, PAGE, states};
use vect_vir_interp::{InterpError, Machine, Stop};

/// Сколько состояний генератора на функцию. Порог — 8, как у кадра; 32 —
/// цель оракула 2′. 32 влезло (~5 мин release на всём корпусе).
const STATES: usize = 32;

/// Именной остаток оракула 2′ после latch `rep` (CBranch не последний).
/// Не потолок: безымянный промах — ошибка. Снято 4 OutOfFuel. Остаток —
/// не счётчик цикла; why у пары.
fn is_named_leftover(bin: &str, func: &str) -> bool {
    matches!(
        (bin, func.trim_start_matches('_')),
        // rax 0xd/0xc: GPR tag, не fuel
        ("lua-x64-O2.exe", "lua_getfield")
            // rax: указатель/интерн строки, не fuel
            | ("lua-x64-O2.exe", "lua_pushfstring")
            | ("lua-x64-O2.exe", "lua_pushlstring")
            | ("lua-x64-O2.exe", "lua_pushvfstring")
            // память: High не записал байт, не fuel
            | ("lua-x64-O2.exe", "lua_setfield")
            // xmm0: не spill параметра, не fuel
            | ("lua-x64-O2.exe", "luaL_checknumber")
            // rax: указатель состояния, не fuel
            | ("lua-x64-O2.exe", "luaL_newstate")
            // rbx: расхождение слота, не fuel
            | ("lua-x64-O2.exe", "luaC_freeallobjects")
            // память 0xf/0x12, не fuel
            | ("lua-x64-O2.exe", "luaopen_io")
            // r8: старшая половина, не fuel
            | ("lua-x64-O2.exe", "luaX_token2str")
            // rax: не fuel
            | ("lua-x64-O2.exe", "getfield")
            // Видны с RV-F3 (перепись сверяет их целиком, `ssa_verdict`
            // стал `Same`). rax: φ в волатильном регистре (rcx входа
            // luaK_code, слитого хвостом; `p` цикла sweeplist) читается
            // после вызова — `eval_high` перечитывает её из испорченного
            // регистра (`refresh_clobbered`), SSA держит значение.
            | ("lua-x64-O2.exe", "luaK_int")
            | ("lua-x64-O2.exe", "sweeptolive")
    )
}

fn recovered_cff_or_vm(diags: &[vect_decomp::Diagnostic]) -> bool {
    diags.iter().any(|d| {
        matches!(d.kind, DiagnosticKind::Flattening | DiagnosticKind::VmDispatcher)
            && d.message.contains("recovered")
    })
}

/// Unflatten/VM rewrite drops BranchInd succs; 2′ compares the CFG SSA has.
fn high_without_unflatten_vm(
    db: &vect_db::Database,
    img: ImageInput,
    f: Function<'_>,
    ssa: &SsaFunc,
    bits: u32,
) -> HighFunc {
    let budget = Budget::deterministic(Profile::Default);
    let mut p = build_high(
        ssa,
        &frame(db, img, f).value,
        &Abi::for_bits(bits),
        &signature(db, img, f).value,
        &[],
        budget,
    );
    let mut meter = Meter::new(budget);
    let _ = simplify(&mut p.value, &mut meter);
    p.value
}

/// Общие регистры в порядке регистрового файла (`n * 8`) — те же, что у
/// оракула 2.
const GP_NAMES: [&str; 16] = [
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13",
    "r14", "r15",
];

#[derive(Debug)]
enum Outcome {
    Same,
    SameError,
    Diverged { what: String, high: String, ssa: String },
}

/// Правда корпуса: `Procedure`-символы PDB из модулей `.obj` этого бинаря —
/// то же множество, что судят `corpus_gate` и `frame_gate` (без CRT).
fn corpus_truth(exe: &std::path::Path, pdb_bytes: &[u8], base: u64) -> Vec<PdbFunction> {
    let objects = corpus_objects(exe);
    let modules = pdb_modules(pdb_bytes, base).unwrap();
    let mut truth: Vec<PdbFunction> = modules
        .iter()
        .filter(|m| objects.contains(&module_file(&m.name)))
        .flat_map(|m| m.functions.iter().cloned())
        .collect();
    truth.sort_by_key(|f| f.addr);
    truth.dedup_by_key(|f| f.addr);
    truth
}

fn outcome(r: &Result<Stop, InterpError>) -> String {
    match r {
        Ok(stop) => format!("{stop:?}"),
        Err(e) => format!("ошибка «{e}»"),
    }
}

fn overlay_divergence(m_high: &Machine, m_ssa: &Machine) -> Option<Outcome> {
    if m_high.overlay() == m_ssa.overlay() {
        return None;
    }
    let mut addrs: Vec<u64> =
        m_high.overlay().keys().chain(m_ssa.overlay().keys()).copied().collect();
    addrs.sort_unstable();
    addrs.dedup();
    let show = |byte: Option<&u8>| match byte {
        Some(b) => format!("{b:#x}"),
        None => "не записано".to_owned(),
    };
    addrs.into_iter().find_map(|at| {
        let (a, b) = (m_high.overlay().get(&at), m_ssa.overlay().get(&at));
        (a != b).then(|| Outcome::Diverged {
            what: format!("память [{at:#x}]"),
            high: show(a),
            ssa: show(b),
        })
    })
}

/// High vs SSA на одном состоянии: Stop, 16 GPRs по маске режима, 16 xmm,
/// страница `DATA` и оверлеи. Флаги и MXCSR не сравниваются.
fn compare_one_high(
    high: &vect_decomp::HighFunc,
    ssa: &vect_ir::SsaFunc,
    bits: u32,
    st: &vect_vir_interp::states::State,
    image: Option<&vect_analysis::oracle2::ImageMap>,
    entry: u64,
    end: u64,
) -> Outcome {
    let mut m_high = seed_machine(st, bits, image);
    let mut m_ssa = seed_machine(st, bits, image);
    let high_stop = eval_high(&mut m_high, high, entry, end);
    let ssa_stop = m_ssa.run_ssa(ssa, entry, end, FUEL);

    let stop = match (&high_stop, &ssa_stop) {
        (Ok(a), Ok(b)) if a == b => *a,
        (Err(a), Err(b)) if a.to_string() == b.to_string() => {
            return overlay_divergence(&m_high, &m_ssa).unwrap_or(Outcome::SameError);
        }
        _ => {
            return Outcome::Diverged {
                what: "исход".into(),
                high: outcome(&high_stop),
                ssa: outcome(&ssa_stop),
            };
        }
    };
    let _ = stop;

    let diverge = |what: String, high: u128, ssa: u128| Outcome::Diverged {
        what,
        high: format!("{high:#x}"),
        ssa: format!("{ssa:#x}"),
    };
    let mask = if bits == 64 { u64::MAX } else { 0xFFFF_FFFF };
    for (i, name) in GP_NAMES.iter().enumerate() {
        let vn = Varnode::reg(i as u64 * 8, 8);
        let a = m_high.read(&vn).expect("gp") & mask;
        let b = m_ssa.read(&vn).expect("gp") & mask;
        if a != b {
            return diverge((*name).into(), u128::from(a), u128::from(b));
        }
    }
    for n in 0..16u8 {
        let a = m_high.read_wide(&regfile::xmm(n)).expect("xmm");
        let b = m_ssa.read_wide(&regfile::xmm(n)).expect("xmm");
        if a != b {
            return diverge(format!("xmm{n}"), a, b);
        }
    }
    for i in 0..PAGE as u64 {
        let at = DATA + i;
        let a = m_high.read(&Varnode::ram(at, 1)).expect("page");
        let b = m_ssa.read(&Varnode::ram(at, 1)).expect("page");
        if a != b {
            return diverge(format!("память [{at:#x}]"), u128::from(a), u128::from(b));
        }
    }
    overlay_divergence(&m_high, &m_ssa).unwrap_or(Outcome::Same)
}

#[test]
fn high_agrees_with_ssa_on_every_complete_corpus_function() {
    let pairs = corpus_pairs();
    assert!(!pairs.is_empty(), "corpus/build is empty — run `cargo xtask corpus`");
    let all_states = states();
    let states_used = &all_states[..STATES.min(all_states.len())];
    let mut diverged: Vec<String> = Vec::new();
    let mut compared = 0usize;
    let mut skipped = 0usize;
    let mut egraph_hit = 0usize;
    let mut functions_total = 0usize;

    for (exe, pdb) in pairs {
        let name = exe.file_name().unwrap().to_str().unwrap().to_owned();
        let file = std::fs::read(&exe).unwrap();
        let (db, img): (vect_db::Database, ImageInput) = vect_db::open(&file).unwrap();
        let bits = img.parsed(&db).bits();
        let base = img.parsed(&db).base();
        let pdb_bytes = std::fs::read(&pdb).unwrap();
        let truth = corpus_truth(&exe, &pdb_bytes, base);
        assert!(!truth.is_empty(), "{}: no corpus procedures in the PDB", exe.display());
        let found: std::collections::BTreeSet<u64> = functions(&db, img).iter().copied().collect();
        functions_total += truth.len();
        let image = image_map(&db, img);
        let mut bin_compared = 0usize;
        let mut bin_skipped = 0usize;
        let mut bin_diverged = 0usize;

        for pf in &truth {
            if !found.contains(&pf.addr) {
                skipped += 1;
                bin_skipped += 1;
                continue;
            }
            let f = Function::new(&db, pf.addr);
            match ssa_verdict(&db, img, f, STATES) {
                SsaVerdict::Compared { outcome: Comparison::Same, .. } => {}
                _ => {
                    skipped += 1;
                    bin_skipped += 1;
                    continue;
                }
            }
            let h = high(&db, img, f);
            if h.diagnostics.iter().any(|d| d.kind == DiagnosticKind::BudgetExhausted) {
                egraph_hit += 1;
            }
            let ssa = vir_ssa(&db, img, f).as_ref().expect("Compared/Same — SSA построена");
            let lifted = vir_low(&db, img, f);
            // Unflatten/VM rewrite is not SSA-equivalent on full GPR (dispatcher
            // lea/rcx). 2′ compares the High that still has BranchInd succs.
            let rebuilt = recovered_cff_or_vm(&h.diagnostics)
                .then(|| high_without_unflatten_vm(&db, img, f, ssa, bits));
            let high_ir = rebuilt.as_ref().unwrap_or(&h.value);
            compared += 1;
            bin_compared += 1;
            for (i, st) in states_used.iter().enumerate() {
                match compare_one_high(
                    high_ir,
                    ssa,
                    bits,
                    st,
                    Some(image),
                    lifted.entry,
                    lifted.end,
                ) {
                    Outcome::Same | Outcome::SameError => {}
                    Outcome::Diverged { what, high, ssa } => {
                        bin_diverged += 1;
                        diverged.push(format!(
                            "{name} {} {:#x} состояние #{i}: {what}: High {high}, SSA {ssa}",
                            pf.name, pf.addr
                        ));
                        break;
                    }
                }
            }
        }
        eprintln!(
            "{name}: compared {bin_compared}, skipped {bin_skipped}, diverged {bin_diverged}"
        );
    }

    let (named, unnamed): (Vec<&String>, Vec<&String>) = diverged.iter().partition(|d| {
        let mut parts = d.split_whitespace();
        let bin = parts.next().unwrap_or("");
        let func = parts.next().unwrap_or("");
        is_named_leftover(bin, func)
    });
    eprintln!(
        "oracle 2′: functions {functions_total}, compared {compared}, skipped {skipped}, diverged {}, named {}, unnamed {}, egraph-exhausted {egraph_hit}, states {}",
        diverged.len(),
        named.len(),
        unnamed.len(),
        states_used.len()
    );
    assert!(
        unnamed.is_empty(),
        "оракул 2′ разошёлся вне именного остатка ({}): {:#?}",
        unnamed.len(),
        unnamed.iter().take(20).collect::<Vec<_>>()
    );
    assert!(compared > 0, "ни одной функции с Compared/Same — оракулу 2′ нечего сверять");
}

// ── Замер времени (метрика 2 журнала; ворота скорости — B4) ───────────────

fn time_high(path: &std::path::Path, profile: vect_decomp::Profile) {
    let Ok(file) = std::fs::read(path) else {
        vect_image::test_input::missing(format_args!(
            "{}: not present on this host",
            path.display()
        ));
        return;
    };
    let (db, img) = vect_db::open(&file).expect("valid PE");
    let entries: Vec<u64> = functions(&db, img).clone();
    // Прогрев: всё, от чего зависит `high`, кроме самого `high`.
    for &e in &entries {
        let _ = vect_db::frame(&db, img, Function::new(&db, e));
        let _ = vect_db::signature(&db, img, Function::new(&db, e));
    }
    db.take_executed();

    let started = std::time::Instant::now();
    match profile {
        vect_decomp::Profile::Default => {
            for &e in &entries {
                let _ = high(&db, img, Function::new(&db, e));
            }
        }
        _ => {
            // Fast — не salsa-запрос: `simplify` не зовётся.
            for &e in &entries {
                let _ = high_fast(&db, img, Function::new(&db, e));
            }
        }
    }
    let elapsed = started.elapsed();
    eprintln!(
        "{} {:?}: {} functions, high in {elapsed:?} ({:.1} µs each)",
        path.display(),
        profile,
        entries.len(),
        elapsed.as_secs_f64() * 1e6 / entries.len().max(1) as f64,
    );
}

fn high_fast(
    db: &vect_db::Database,
    img: ImageInput,
    f: Function<'_>,
) -> vect_decomp::Partial<vect_decomp::HighFunc> {
    use vect_decomp::{Budget, HighFunc, Partial, build_high};
    let entry = f.entry(db);
    if let Some(r) = vir_low(db, img, f).refused.first() {
        return Partial::partial(
            HighFunc::empty(),
            vect_decomp::Diagnostic {
                kind: vect_decomp::DiagnosticKind::Refusal,
                addr: entry,
                message: r.error.to_string(),
            },
        );
    }
    let ssa = match vir_ssa(db, img, f) {
        Ok(ssa) => ssa,
        Err(e) => {
            return Partial::partial(
                HighFunc::empty(),
                vect_decomp::Diagnostic {
                    kind: vect_decomp::DiagnosticKind::Refusal,
                    addr: entry,
                    message: e.to_string(),
                },
            );
        }
    };
    let fr = vect_db::frame(db, img, f);
    let self_sig = vect_db::signature(db, img, f);
    let found = functions(db, img);
    let mut callees = Vec::new();
    for b in &ssa.blocks {
        for op in &b.ops {
            if op.code != vect_ir::OpCode::Call {
                continue;
            }
            let Some(vect_ir::Operand::Const { value, .. }) = op.inputs.first() else { continue };
            if found.binary_search(value).is_err() {
                continue;
            }
            callees.push((
                *value,
                vect_db::signature(db, img, Function::new(db, *value)).value.clone(),
            ));
        }
    }
    build_high(
        ssa,
        &fr.value,
        &vect_db::abi_of(db, img),
        &self_sig.value,
        &callees,
        Budget::deterministic(vect_decomp::Profile::Fast),
    )
}

#[test]
#[ignore = "замер времени, не ворота: запускать `-- --ignored --nocapture`"]
fn time_high_of_lua_x64_o2() {
    let path = corpus_dir().join("build").join("lua-x64-O2.exe");
    time_high(&path, vect_decomp::Profile::Default);
    time_high(&path, vect_decomp::Profile::Fast);
}

#[test]
#[ignore = "замер времени, не ворота: запускать `-- --ignored --nocapture`"]
fn time_high_of_kernel32_if_it_is_on_this_host() {
    let path = std::path::Path::new(r"C:\Windows\System32\kernel32.dll");
    time_high(path, vect_decomp::Profile::Default);
    time_high(path, vect_decomp::Profile::Fast);
}
