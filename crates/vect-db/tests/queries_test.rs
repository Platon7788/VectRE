//! Запросы против ядер, позванных напрямую.
//!
//! Реальные образы — как в `pages_test`: тест пропускается, если файла нет на
//! хосте. 64-битный notepad даёт `.pdata`-границы, 32-битный — нет; оба режима
//! проходят одним и тем же набором. Смысл набора — один: запрос отдаёт ровно
//! то, что отдало бы ядро над `Image` с теми же входами, — по `PartialEq`, а не
//! по счётчикам; и второй вызов запроса берётся из кэша, а не считается заново.

use vect_analysis::{
    LiftedFunc, NoReturnTargets, SelfTerminate, StackEffect, apply_guard_calls,
    build_ssa_with_keeps, infer_call_purges, is_current_process_import, is_noreturn_import,
    is_terminate_import, jump_slot, lift_function, run_passes, stack_effect,
};
use vect_db::queries::{
    Function, bounds_by_start, call_purges, cfg, function_bounds, functions, vir_low, vir_ssa,
    vir_ssa_raw,
};
use vect_db::{Database, ImageInput, open};
use vect_disasm::Disassembler;
use vect_image::Image;
use vect_ir::ImageHashMap;
use vect_ir::{OpCode, Space};
use vect_lift::x86::X86Lifter;

const IMAGES: &[&str] = &[r"C:\Windows\System32\notepad.exe", r"C:\Windows\SysWOW64\notepad.exe"];

/// Сколько первых функций сверять по CFG, VIR-Low и SSA.
const SAMPLE: usize = 50;

fn each_image(mut check: impl FnMut(&str, Database, ImageInput)) {
    for path in IMAGES {
        if !std::path::Path::new(path).exists() {
            vect_image::test_input::missing(format_args!("{path}: not present on this host"));
            continue;
        }
        let (db, img) = open(&std::fs::read(path).unwrap()).unwrap();
        check(path, db, img);
    }
}

/// Входы ядер, построенные так же, как их строит `vect-cli` (и запросы).
struct Direct {
    dis: Disassembler,
    seeds: Vec<u64>,
    bounds: Vec<(u64, u64)>,
    /// Куски функций — те же, что у запроса (`function_chunks`).
    chunks: vect_analysis::FunctionChunks,
    /// Ячейки IAT и экспорты `TerminateProcess` / `GetCurrentProcess` —
    /// модель завершения своего процесса ([`SelfTerminate`]), как у запроса.
    exit: [Vec<u64>; 4],
    /// Функции, которые не возвращаются (`noreturn_functions` — вход, как
    /// `chunks`), и ячейки noreturn-импортов.
    noreturn: Vec<u64>,
    noreturn_slots: Vec<u64>,
    /// Стопы хвостовых вызовов (`tail_stop_starts`): найденные функции и
    /// начала записей `.pdata`, по возрастанию.
    stops: Vec<u64>,
}

impl Direct {
    fn of(
        image: &Image,
        chunks: &vect_analysis::FunctionChunks,
        noreturn: &[u64],
        found: &[u64],
    ) -> Self {
        let dis = Disassembler::new(image.bits()).unwrap();
        let bounds = image.function_bounds_slice().iter().map(|b| (b.start, b.end)).collect();
        let mut seeds: Vec<u64> = image.exports_slice().iter().map(|e| e.addr).collect();
        seeds.extend(image.entry_point());
        // C3: семена из таблиц загрузчика; C4: `.pdata`-старты без
        // фрагментов-цепочек. `discover_functions` больше не сеет из
        // bounds сам — сеем здесь, чтобы `functions()` и прямой прогон
        // строили одно и то же множество.
        // Точки возобновления (EH-continuation, longjmp) — не начала (R7).
        seeds.extend(
            image.seed_entries().iter().filter(|s| s.kind.starts_a_function()).map(|s| s.addr),
        );
        seeds.extend(
            image.function_bounds_slice().iter().filter(|b| b.parent.is_none()).map(|b| b.start),
        );
        let sorted = |mut v: Vec<u64>| {
            v.sort_unstable();
            v.dedup();
            v
        };
        let slots = |keep: fn(&str) -> bool| {
            sorted(
                image
                    .imports_slice()
                    .iter()
                    .filter(|i| i.name.as_deref().is_some_and(keep))
                    .map(|i| i.iat_addr)
                    .collect(),
            )
        };
        let entries = |keep: fn(&str) -> bool| {
            sorted(
                image
                    .exports_slice()
                    .iter()
                    .filter(|e| keep(&e.name) || e.aliases.iter().any(|a| keep(a)))
                    .map(|e| e.addr)
                    .collect(),
            )
        };
        let exit = [
            slots(is_terminate_import),
            slots(is_current_process_import),
            entries(is_terminate_import),
            entries(is_current_process_import),
        ];
        let noreturn_slots = slots(is_noreturn_import);
        Self {
            dis,
            seeds,
            bounds,
            chunks: chunks.clone(),
            exit,
            noreturn: noreturn.to_vec(),
            noreturn_slots,
            stops: sorted(
                found
                    .iter()
                    .copied()
                    .chain(image.function_bounds_slice().iter().map(|b| b.start))
                    .collect(),
            ),
        }
    }

    fn limit(&self, entry: u64) -> Option<u64> {
        self.bounds.iter().find(|(b, _)| *b == entry).map(|(_, e)| *e)
    }

    /// CFG функции, как его строит запрос `cfg`: до конца записи `.pdata`
    /// и по её кускам; не возвращаются noreturn-функции и импорты и
    /// `TerminateProcess` своего процесса.
    fn cfg(&self, image: &Image, entry: u64) -> vect_ir::Cfg {
        let extent = self.chunks.extent(entry, self.limit(entry)).tail_calls_at(entry, &self.stops);
        let [terminate, current_process, terminate_entries, current_entries] = &self.exit;
        let exits = NoReturnTargets {
            functions: &self.noreturn,
            slots: &self.noreturn_slots,
            self_exit: (!terminate.is_empty() || !terminate_entries.is_empty()).then_some(
                SelfTerminate {
                    terminate,
                    current_process,
                    terminate_entries,
                    current_entries,
                    code: image,
                    bits: image.bits(),
                },
            ),
        };
        vect_analysis::recover_cfg_in(image, &self.dis, entry, extent, &exits, &|| false)
            .expect("a stop that never fires")
    }

    /// Таблица снятий по Low, ядрами: каждая константная цель `Call` из
    /// `found` поднимается заново, и её `stack_effect` — запись по адресу
    /// вызова (нули не хранятся); снятия импортов и `call reg` — доказанные
    /// выводом из баланса стека — то, что делает запрос `call_purges`.
    ///
    /// Цель с хвостовыми переходами (её CFG уходит прямым переходом на
    /// адрес, который блок не начинает) снимает, как цель хвоста: это
    /// наследование оракул не пересказывает (пересказ проверял бы код сам
    /// собой) — берёт `stack_effect` базы как вход, а смысл наследования
    /// судят тесты с независимыми ожидаемыми значениями (`purge.rs`,
    /// `purge_infer_test`, `tail_call_test`). Цель без хвостов — ядро
    /// `stack_effect` по её собственным `ret`, как прежде.
    fn purges(
        &self,
        db: &vect_db::Database,
        img: vect_db::ImageInput,
        image: &Image,
        lifter: &X86Lifter,
        low: &LiftedFunc,
        found: &[u64],
    ) -> ImageHashMap<u64, u32> {
        let mut out = ImageHashMap::default();
        let (mut unknown, mut reshaping) = (Vec::new(), Vec::new());
        // Снятие импорта по его объявлению — тоже вход (судят тесты
        // `import_sig` и `import_purge`).
        let declared = vect_db::queries::purge_sites(db, img, low).by_name;
        out.extend(declared.iter().filter(|&(_, &p)| p != 0).map(|(&at, &p)| (at, p)));
        for (id, op) in low.ir.ops() {
            let at = low.ir.addr_of(id);
            if declared.contains_key(&at) {
                continue;
            }
            if op.code == OpCode::CallInd {
                unknown.push(at);
                continue;
            }
            let Some(t) = op.inputs.first().filter(|t| t.space == Space::Const) else { continue };
            if op.code != OpCode::Call {
                continue;
            }
            if found.binary_search(&t.offset).is_err() {
                unknown.push(at);
                continue;
            }
            let cfg = self.cfg(image, t.offset);
            let callee = lift_function(image, &self.dis, &cfg, lifter);
            let guard = image.guard_slots_at(t.offset);
            let callee = apply_guard_calls(callee, &guard.check, &guard.dispatch, &|at| {
                jump_slot(image, image.bits(), at)
            });
            let starts = |a: u64| cfg.block_at(a).is_some_and(|b| cfg.block(b).start == a);
            let tails = callee.ir.ops().any(|(_, o)| {
                matches!(o.code, OpCode::Branch | OpCode::CBranch)
                    && o.inputs
                        .first()
                        .is_some_and(|x| x.space == Space::Const && !starts(x.offset))
            });
            let effect = if tails {
                vect_db::queries::stack_effect(db, img, Function::new(db, t.offset))
            } else {
                stack_effect(&callee)
            };
            match effect {
                StackEffect::Purge(0) => {}
                StackEffect::Purge(p) => {
                    out.insert(at, p);
                }
                StackEffect::Reshapes => reshaping.push(at),
                StackEffect::Unknown => unknown.push(at),
            }
        }
        if let Some(inferred) = infer_call_purges(low, &out, &unknown, &reshaping) {
            out.extend(inferred.proven_purges().filter(|&(_, p)| p != 0));
        }
        out
    }
}

#[test]
fn functions_and_bounds_agree_with_the_cores() {
    each_image(|path, db, img| {
        let image: &Image = img.parsed(&db);
        let mut direct = Direct::of(
            image,
            vect_db::queries::function_chunks(&db, img),
            vect_db::queries::noreturn_functions(&db, img),
            functions(&db, img),
        );
        // F30c: тела помощников CRT rdex — затравки обнаружения (источник
        // `crt_helper`); ядро их не выводит, запрос сеет из `crt_facts`.
        direct.seeds.extend(&vect_db::crt_facts(&db, img).bodies);
        // И начала, которые доказывает карта rdex (цели переходников,
        // обработчики `UNWIND_INFO`; источник `rdex_map`).
        direct.seeds.extend(vect_db::map_seeds(&db, img));
        assert_eq!(function_bounds(&db, img), &direct.bounds, "{path}");
        // Бинарный поиск по `bounds_by_start` = прежний линейный `find`.
        let by_start = bounds_by_start(&db, img);
        assert!(by_start.windows(2).all(|w| w[0].0 < w[1].0), "{path}");
        for &(s, _) in &direct.bounds {
            let linear = direct.bounds.iter().find(|(b, _)| *b == s).map(|(_, e)| *e);
            let binary = by_start.binary_search_by_key(&s, |&(b, _)| b).ok().map(|i| by_start[i].1);
            assert_eq!(binary, linear, "{path}: {s:#x}");
        }
        // Куски функций — те же, что видит запрос (`function_chunks`).
        let chunks = vect_db::queries::function_chunks(&db, img);
        let expected = vect_analysis::discover_functions_checked(
            image,
            &direct.dis,
            &direct.seeds,
            &[],
            &direct.bounds,
            chunks,
        );
        assert!(!expected.is_empty(), "{path}: no functions found");
        // Поздние затравки `hole_prologue` (F24) ядро без них не выводит:
        // их функции — отдельный продукт, остальное — то же множество
        // (SysWOW64 `notepad.exe`: с функциями CRT в пробеле нашёлся
        // hot-patch пролог 0x40a8f8).
        let holes = vect_db::queries::hole_functions(&db, img);
        let found: Vec<u64> = functions(&db, img)
            .iter()
            .copied()
            .filter(|a| holes.binary_search(a).is_err())
            .collect();
        assert_eq!(found, expected, "{path}");
    });
}

#[test]
fn cfg_vir_low_and_vir_ssa_agree_with_the_cores_on_the_first_functions() {
    each_image(|path, db, img| {
        let image: &Image = img.parsed(&db);
        let direct = Direct::of(
            image,
            vect_db::queries::function_chunks(&db, img),
            vect_db::queries::noreturn_functions(&db, img),
            functions(&db, img),
        );
        let lifter = X86Lifter::new(image.bits());
        let started = std::time::Instant::now();
        let found = functions(&db, img);
        let sample: Vec<u64> = found.iter().copied().take(SAMPLE).collect();
        assert_eq!(sample.len(), SAMPLE, "{path}");
        let mut ssa_ok = 0usize;
        let mut purged = 0usize;
        for entry in sample {
            let f = Function::new(&db, entry);
            let expected_cfg = direct.cfg(image, entry);
            assert_eq!(cfg(&db, img, f), &expected_cfg, "{path}: cfg of {entry:#x}");
            let expected_low = lift_function(image, &direct.dis, &expected_cfg, &lifter);
            let guard = image.guard_slots_at(entry);
            let expected_low =
                apply_guard_calls(expected_low, &guard.check, &guard.dispatch, &|at| {
                    jump_slot(image, image.bits(), at)
                });
            assert_eq!(vir_low(&db, img, f), &expected_low, "{path}: vir_low of {entry:#x}");
            // Таблица снятий (B1, задача 3b) — тот же вход у запроса и у ядра.
            let expected_purges = direct.purges(&db, img, image, &lifter, &expected_low, found);
            assert_eq!(call_purges(&db, img, f), &expected_purges, "{path}: purges of {entry:#x}");
            purged += usize::from(!expected_purges.is_empty());
            // CS-3: SSA декомпиляции строится с таблицей сохранённых слотов
            // (`SsaFunc::call_keeps`, из сводок вызываемых) — ядро получает
            // ту же таблицу; саму таблицу судят оракулы и сверка транзитного
            // конвейера с мемо.
            let keeps =
                vir_ssa_raw(&db, img, f).as_ref().map(|s| s.call_keeps.clone()).unwrap_or_default();
            let expected_raw = build_ssa_with_keeps(
                &expected_low,
                &expected_cfg,
                &lifter.layout(),
                &expected_purges,
                &keeps,
            );
            assert_eq!(
                vir_ssa_raw(&db, img, f),
                &expected_raw,
                "{path}: vir_ssa_raw of {entry:#x}"
            );
            let expected_ssa = expected_raw.map(|mut ssa| {
                run_passes(&mut ssa);
                ssa
            });
            assert_eq!(vir_ssa(&db, img, f), &expected_ssa, "{path}: vir_ssa of {entry:#x}");
            ssa_ok += usize::from(expected_ssa.is_ok());
        }
        eprintln!(
            "{path}: {SAMPLE} functions, {ssa_ok} with SSA, {purged} with callee purges, in {:?}",
            started.elapsed()
        );
    });
}

#[test]
fn a_second_call_is_served_from_the_cache() {
    each_image(|path, db, img| {
        let entry = functions(&db, img)[0];
        let f = Function::new(&db, entry);
        vir_ssa(&db, img, f);
        let first = db.take_executed();
        assert!(first.iter().any(|n| n.starts_with("vir_ssa(")), "{path}: {first:?}");
        vir_ssa(&db, img, f);
        let second = db.take_executed();
        assert!(second.is_empty(), "{path}: recomputed {second:?}");
    });
}

#[test]
fn a_function_is_interned_by_its_entry() {
    each_image(|path, db, img| {
        let entry = functions(&db, img)[0];
        assert_eq!(Function::new(&db, entry), Function::new(&db, entry), "{path}");
        assert_ne!(Function::new(&db, entry), Function::new(&db, entry + 1), "{path}");
        assert_eq!(Function::new(&db, entry).entry(&db), entry, "{path}");
    });
}

/// LOG-1: раскладка найденных функций по источникам — разбиение: сумма рядов
/// равна числу функций; у 64-битного notepad большинство названо `.pdata`,
/// вход — одна функция; `open_stats` видит PE.
#[test]
fn discovery_sources_partition_the_found_functions() {
    each_image(|path, db, img| {
        let found = functions(&db, img).len();
        let s = vect_db::discovery_sources(&db, img);
        assert_eq!(s.total(), found, "{path}: {s:?}");
        // LST-3: источник у каждой функции — в порядке `functions`, и ряды
        // отчёта — их счёт.
        let each = vect_db::function_sources(&db, img);
        let starts: Vec<u64> = each.iter().map(|&(a, _)| a).collect();
        assert_eq!(&starts[..], &functions(&db, img)[..], "{path}");
        let pdata = each.iter().filter(|(_, k)| *k == vect_db::FunctionSource::Pdata).count();
        let calls = each.iter().filter(|(_, k)| k.key() == "call").count();
        assert_eq!((pdata, calls), (s.pdata, s.calls), "{path}: {s:?}");
        assert!(s.entry <= 1, "{path}: {s:?}");
        let image = img.parsed(&db);
        if image.bits() == 64 {
            assert!(s.pdata > found / 2, "{path}: {s:?}");
        }
        let o = vect_db::open_stats(image);
        assert_eq!(o.kind, vect_perf::ImageKind::Pe);
        assert_eq!((o.bits, o.modules, o.disk_modules), (image.bits(), 1, 0));
        assert_eq!(o.sections, image.sections().len());
    });
}

/// LOG-1: `functions_measured` отдаёт замер только тому вызову, в котором
/// поиск исполнился; второй вызов — из мемо, замера нет.
#[test]
fn functions_measured_reports_the_run_once() {
    each_image(|path, db, img| {
        let (found, run) = vect_db::queries::functions_measured(&db, img);
        assert!(!found.is_empty(), "{path}");
        let run = run.unwrap_or_else(|| panic!("{path}: the first call runs discovery"));
        assert!(run.wall > std::time::Duration::ZERO && run.paused.is_zero(), "{path}: {run:?}");
        let (again, none) = vect_db::queries::functions_measured(&db, img);
        assert_eq!(again, found, "{path}");
        assert!(none.is_none(), "{path}: memo hit is not a run");
    });
}
