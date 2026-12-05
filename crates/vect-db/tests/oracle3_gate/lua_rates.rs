//! Задача 6 оракула 3: журнал lua — compiled / oracle3-same / uncompiled.

use super::*;
use oracle3::machine::{Callee, link_to_image};
use vect_vir_interp::states::{DATA, DF, Rng};

const LUA_BINS: &[&str] = &["lua-x64-Od.exe", "lua-x64-O2.exe", "lua-x86-Od.exe", "lua-x86-O2.exe"];

/// Правда корпуса: PDB-процедуры модулей `.obj` lua, без CRT.
fn lua_corpus_functions(
    bin: &str,
) -> (Vec<u8>, vect_db::Database, vect_db::ImageInput, Vec<(String, u64)>) {
    let exe = corpus_dir().join("build").join(bin);
    let pe = std::fs::read(&exe).unwrap_or_else(|e| panic!("{}: {e}", exe.display()));
    let pdb = std::fs::read(exe.with_extension("pdb")).unwrap();
    let (db, img) = open_with_pdb(&pe, Some(&pdb)).unwrap();
    let base = img.parsed(&db).base();
    let objects = corpus_objects(&exe);
    let mut truth: Vec<(String, u64)> = pdb_modules(&pdb, base)
        .unwrap()
        .into_iter()
        .filter(|m| objects.contains(&module_file(&m.name)))
        .flat_map(|m| m.functions)
        .map(|f| (f.name.trim_start_matches('_').to_string(), f.addr))
        .collect();
    truth.sort_by_key(|(_, a)| *a);
    truth.dedup_by_key(|(_, a)| *a);
    (pe, db, img, truth)
}

#[derive(Default)]
struct LuaRates {
    functions: usize,
    leftover: usize,
    compiled: usize,
    uncompiled: usize,
    oracle3_same: usize,
    /// Of [`Self::oracle3_same`]: both sides returned on some input, not only
    /// stopped the same way.
    returned: usize,
    oracle3_skip: usize,
    oracle3_diverge: usize,
    gotos: u64,
    lines: u64,
    uncompiled_samples: Vec<String>,
}

impl LuaRates {
    fn add(&mut self, o: LuaRates) {
        self.functions += o.functions;
        self.leftover += o.leftover;
        self.compiled += o.compiled;
        self.uncompiled += o.uncompiled;
        self.oracle3_same += o.oracle3_same;
        self.returned += o.returned;
        self.oracle3_skip += o.oracle3_skip;
        self.oracle3_diverge += o.oracle3_diverge;
        self.gotos += o.gotos;
        self.lines += o.lines;
        self.uncompiled_samples.extend(o.uncompiled_samples);
    }
}

/// What a name the printed C calls stands for in the image.
fn callee(db: &vect_db::Database, img: vect_db::ImageInput, name: &str) -> Option<Callee> {
    if let Some(entry) = name.strip_prefix("sub_").and_then(|a| u64::from_str_radix(a, 16).ok()) {
        return Some(Callee::Function(entry));
    }
    let slots = vect_db::import_slot_names(db, img);
    slots.iter().find(|(_, n)| n.as_str() == name).map(|(&slot, _)| Callee::Import(slot))
}

/// The bytes of `rax` that are the function's result: a `void` function
/// leaves whatever it last computed there.
fn result(sig: &vect_decomp::Signature, rax: u64) -> u64 {
    match sig.ret {
        Some(r) if r.kind == vect_decomp::ValueKind::Int && r.size < 8 => {
            rax & ((1 << (8 * r.size)) - 1)
        }
        Some(r) if r.kind == vect_decomp::ValueKind::Int => rax,
        _ => 0,
    }
}

/// Arguments that are objects: every word of the data page points into it.
/// The states of [`states`] hold random words, and a function that follows
/// one pointer faults on all of them.
fn object_states(bits: u32) -> Vec<vect_vir_interp::states::State> {
    let mut rng = Rng::new(0x6F62_6A73);
    let mut pointer = move || DATA + 0x80 + 16 * (rng.next_u64() % 0xE0);
    let mut out: Vec<_> = states().into_iter().take(8).collect();
    for (i, state) in out.iter_mut().enumerate() {
        // The ABI enters every function with DF clear, and the text relies on it.
        state.flags &= !DF;
        for word in state.page.chunks_mut(bits as usize / 8) {
            word.copy_from_slice(&pointer().to_le_bytes()[..word.len()]);
        }
        // rcx, rdx, r8, r9: pointers first, then small numbers.
        for (k, reg) in [1, 2, 8, 9].into_iter().enumerate() {
            state.gp[reg] = if k <= i % 4 { pointer() } else { (i / 4 + k) as u64 };
        }
    }
    out
}

fn c_line_count(text: &str) -> u64 {
    if text.is_empty() { 0 } else { 1 + text.bytes().filter(|&b| b == b'\n').count() as u64 }
}

/// `decompile` → `cl /Od`; leftover High 11 и named 2″ 4 — skip, как у 3.
/// Не fail на uncompiled. `__opaque_` — compiled, 3 skip.
fn lua_bin_rates(bin: &str) -> LuaRates {
    let bits = bits_of(bin);
    let (pe, db, img, funcs) = lua_corpus_functions(bin);
    let objects = object_states(bits);
    let mut r = LuaRates { functions: funcs.len(), ..LuaRates::default() };
    for (i, (func, addr)) in funcs.into_iter().enumerate() {
        if i > 0 && i % 50 == 0 {
            eprintln!(
                "  {bin}: {i}/{} compiled={} uncompiled={} 3same={} 3div={}",
                r.functions, r.compiled, r.uncompiled, r.oracle3_same, r.oracle3_diverge
            );
        }
        if is_leftover_high(bin, &func) || is_named_2pp(bin, &func) {
            r.leftover += 1;
            continue;
        }
        let d = decompile(&db, img, Function::new(&db, addr));
        let text = &d.value.text;
        r.gotos += c_goto_count(text) as u64;
        r.lines += c_line_count(text);
        match compile_od(text, bits) {
            Err(e) => {
                r.uncompiled += 1;
                if r.uncompiled_samples.len() < 12 {
                    let first = e.lines().find(|l| !l.trim().is_empty()).unwrap_or("cl failed");
                    r.uncompiled_samples.push(format!("{func}@{bin}: {first}"));
                }
            }
            Ok(obj) => {
                r.compiled += 1;
                if text.contains("__opaque_") || text.is_empty() {
                    r.oracle3_skip += 1;
                    continue;
                }
                // The callees are the image's own code: a function that calls
                // others runs too, and is judged on its text alone.
                let Ok(coff) = link_to_image(&obj, bits, &|name| callee(&db, img, name)) else {
                    r.oracle3_diverge += 1;
                    continue;
                };
                let name = emit_c_fn_name(addr);
                let Ok(obj_entry) = coff.symbol(&name) else {
                    r.oracle3_diverge += 1;
                    continue;
                };
                let (mut diverged, mut returned) = (false, false);
                let sig = &vect_db::signature(&db, img, Function::new(&db, addr)).value;
                for seed in states().iter().chain(&objects) {
                    let ours = oracle3::run_coff_with_pe(&coff, obj_entry, bits, seed, &pe);
                    let orig = run_pe_function(&pe, addr, bits, seed);
                    match (ours, orig) {
                        (Ok((a, da)), Ok((b, db)))
                            if result(sig, a) == result(sig, b) && da == db =>
                        {
                            returned = true;
                        }
                        (Err(e1), Err(e2)) if e1.same_end(&e2) => {}
                        _ => {
                            diverged = true;
                            break;
                        }
                    }
                }
                if diverged {
                    r.oracle3_diverge += 1;
                } else {
                    r.oracle3_same += 1;
                    r.returned += usize::from(returned);
                }
            }
        }
    }
    r
}

/// RED→GREEN задачи 6: lua `decompile` не паникует. Не ворота компиляции.
#[test]
fn lua_gettop_decompiles_without_panic() {
    let exe = corpus_dir().join("build").join("lua-x64-Od.exe");
    let pe = std::fs::read(&exe).unwrap_or_else(|e| panic!("{}: {e}", exe.display()));
    let (db, img) = open(&pe).unwrap();
    let base = img.parsed(&db).base();
    let pdb = std::fs::read(exe.with_extension("pdb")).unwrap();
    let addr = addr_of(&pdb, base, "lua_gettop");
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        decompile(&db, img, Function::new(&db, addr))
    }));
    let d = caught.unwrap_or_else(|e| panic!("lua_gettop: panic {e:?}"));
    eprintln!(
        "lua_gettop@lua-x64-Od: done={} bytes={} leftover_high={} named_2pp={}",
        d.done,
        d.value.text.len(),
        LEFTOVER_HIGH.len(),
        NAMED_2PP.len()
    );
}

/// Замер доли lua: compiled / oracle3-same / uncompiled. Не fail на uncompiled.
/// `-- --ignored --nocapture`; release быстрее. leftover High 11 и named 2″ 4 skip.
/// 64 МиБ стека на образ — как `structure_gate` (lua overflow на 1 МиБ).
#[test]
#[ignore = "замер lua, не ворота: cargo test -p vect-db --release --test oracle3_gate lua_compile -- --ignored --nocapture"]
fn lua_compile_and_oracle3_rates_are_journaled() {
    if skip_without_cl() {
        return;
    }
    let x86 = find_msvc(32).is_some();
    if !x86 {
        vect_image::test_input::missing(format_args!("MSVC x86 не найден, lua только x64"));
    }
    let run = |bin: &'static str| {
        let timed = move || {
            let started = std::time::Instant::now();
            (bin, lua_bin_rates(bin), started.elapsed())
        };
        let thread = std::thread::Builder::new().stack_size(64 * 1024 * 1024);
        thread.spawn(timed).expect("spawn lua-oracle3")
    };
    let bins = LUA_BINS.iter().copied().filter(|b| x86 || !b.contains("-x86-"));
    let runs: Vec<_> = bins.map(run).collect();
    let mut all = LuaRates::default();
    for run in runs {
        let (bin, r, elapsed) = run.join().unwrap_or_else(|e| std::panic::resume_unwind(e));
        let per = (r.lines > 0).then(|| r.gotos as f64 * 1000.0 / r.lines as f64);
        eprintln!(
            "lua {bin}: fn={} leftover={} compiled={} uncompiled={} 3same={} (returned {}) 3skip={} 3div={} goto/1000={} ({:.1} s)",
            r.functions,
            r.leftover,
            r.compiled,
            r.uncompiled,
            r.oracle3_same,
            r.returned,
            r.oracle3_skip,
            r.oracle3_diverge,
            per.map(|p| format!("{p:.2}")).unwrap_or_else(|| "n/a".into()),
            elapsed.as_secs_f64()
        );
        for s in &r.uncompiled_samples {
            eprintln!("  uncompiled {s}");
        }
        all.add(r);
    }
    let per = (all.lines > 0).then(|| all.gotos as f64 * 1000.0 / all.lines as f64);
    eprintln!(
        "lua oracle3: functions={} leftover_skip={} compiled={} uncompiled={} oracle3_same={} (returned {}) oracle3_skip={} oracle3_diverge={} goto={} lines={} goto/1000={}",
        all.functions,
        all.leftover,
        all.compiled,
        all.uncompiled,
        all.oracle3_same,
        all.returned,
        all.oracle3_skip,
        all.oracle3_diverge,
        all.gotos,
        all.lines,
        per.map(|p| format!("{p:.2}")).unwrap_or_else(|| "n/a".into())
    );
    assert!(all.functions > 0, "нет функций lua в PDB корпуса");
    assert_eq!(all.leftover, {
        let mut n = 0usize;
        for bin in LUA_BINS {
            if bin.contains("-x86-") && !x86 {
                continue;
            }
            n += LEFTOVER_HIGH.iter().filter(|(b, _)| b == bin).count();
            n += NAMED_2PP.iter().filter(|(b, _)| b == bin).count();
        }
        n
    });
}
