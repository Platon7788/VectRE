//! `pdb_functions` и `pdb_modules` на PDB корпуса.
//!
//! `cond-x64-Od.pdb` закоммичен в `corpus/build`: семь функций `cond.c` плюс
//! CRT из `MSVCRT.lib`. Образ x64 с базой `0x1_4000_0000`.

use std::path::PathBuf;

use vect_symbols::{
    ArgClass, PdbArg, PdbConvention, PdbSignature, pdb_functions, pdb_modules,
    pdb_public_functions, pdb_signatures,
};

const BASE: u64 = 0x1_4000_0000;
const BASE32: u64 = 0x40_0000;

fn corpus_pdb(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("corpus")
        .join("build")
        .join(name);
    std::fs::read(&path)
        .unwrap_or_else(|e| panic!("{}: {e} — run `cargo xtask corpus`", path.display()))
}

#[test]
fn the_functions_of_cond_are_in_the_pdb_with_plausible_lengths() {
    let functions = pdb_functions(&corpus_pdb("cond-x64-Od.pdb"), BASE).unwrap();
    let main = functions.iter().find(|f| f.name == "main").expect("main is a procedure");
    assert!(main.addr > BASE && main.addr < BASE + 0x10_0000, "{main:x?}");
    // Шесть вызовов с аргументами из argc и сумма: не одна инструкция и не
    // страница.
    assert!((32..1024).contains(&main.len), "{main:x?}");
    for name in ["sign", "classify", "in_range", "either", "both_or_neither", "nested"] {
        let f = functions.iter().find(|f| f.name == name).unwrap_or_else(|| panic!("{name}"));
        assert!(f.len > 0 && f.len < 512, "{f:x?}");
    }
    // Отсортировано, без дублей.
    assert!(functions.windows(2).all(|w| w[0].addr < w[1].addr));
    // CRT тоже здесь: это `pdb_functions`, а не корпусная правда.
    assert!(functions.iter().any(|f| f.name.starts_with("__scrt_")));
}

#[test]
fn modules_carry_their_object_names_and_the_corpus_object_holds_exactly_its_functions() {
    let modules = pdb_modules(&corpus_pdb("cond-x64-Od.pdb"), BASE).unwrap();
    let cond = modules
        .iter()
        .find(|m| m.name.to_lowercase().ends_with("cond.obj"))
        .expect("cond.obj is a module");
    let mut names: Vec<&str> = cond.functions.iter().map(|f| f.name.as_str()).collect();
    names.sort_unstable();
    assert_eq!(
        names,
        ["both_or_neither", "classify", "either", "in_range", "main", "nested", "sign"]
    );
    // Объектный файл модуля из библиотеки — сама библиотека.
    let crt = modules.iter().find(|m| m.name.ends_with("exe_main.obj")).expect("CRT module");
    assert!(crt.object.to_lowercase().ends_with("msvcrt.lib"), "{}", crt.object);
    // Импорты — модули без процедур.
    assert!(modules.iter().any(|m| m.name.starts_with("Import:") && m.functions.is_empty()));
    // Всё вместе — те же адреса и длины, что у `pdb_functions`. Имена — не
    // обязательно: `/OPT:ICF` складывает одинаковые функции CRT в один адрес
    // (`_matherr` и `__scrt_initialize_winrt` — три байта `xor eax,eax;
    // ret`), и PDB перечисляет все имена; `pdb_functions` оставляет одно.
    let mut all: Vec<(u64, u32)> =
        modules.iter().flat_map(|m| &m.functions).map(|f| (f.addr, f.len)).collect();
    all.sort_unstable();
    all.dedup_by_key(|f| f.0);
    let flat: Vec<(u64, u32)> = pdb_functions(&corpus_pdb("cond-x64-Od.pdb"), BASE)
        .unwrap()
        .iter()
        .map(|f| (f.addr, f.len))
        .collect();
    assert_eq!(all, flat);
}

#[test]
fn a_32_bit_pdb_resolves_against_a_32_bit_base() {
    let functions = pdb_functions(&corpus_pdb("cond-x86-Od.pdb"), 0x40_0000).unwrap();
    let main = functions.iter().find(|f| f.name == "main").unwrap();
    assert!((0x40_1000..0x41_0000).contains(&main.addr), "{main:x?}");
}

#[test]
fn garbage_and_truncated_input_are_errors_not_panics() {
    assert!(pdb_functions(b"", BASE).is_err());
    assert!(pdb_functions(b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0", BASE).is_err());
    assert!(pdb_functions(&[0x4d; 8192], BASE).is_err());
    let whole = corpus_pdb("cond-x64-Od.pdb");
    for cut in [1usize, 55, 56, 4096, 4097, whole.len() / 3, whole.len() / 2] {
        let r = pdb_functions(&whole[..cut], BASE);
        assert!(r.is_err(), "cut at {cut}: {:?}", r.map(|v| v.len()));
    }
}

#[test]
fn public_functions_carry_main_without_a_length() {
    let publics = pdb_public_functions(&corpus_pdb("cond-x64-Od.pdb"), BASE).unwrap();
    let full = pdb_functions(&corpus_pdb("cond-x64-Od.pdb"), BASE).unwrap();
    let main = publics.iter().find(|f| f.name == "main").expect("main is public");
    assert_eq!(main.len, 0);
    assert_eq!(main.addr, full.iter().find(|f| f.name == "main").unwrap().addr);
    assert!(publics.windows(2).all(|w| w[0].addr < w[1].addr));
}

/// Потоки типов (TPI) и идентификаторов (IPI) упакованного PDB читаются до
/// конца: `xtask/src/msf.rs` переписывает MSF плотно, и стадия C будет
/// брать типы именно отсюда — это её ворота на переупаковщик. Счёт — по
/// сырым записям, без разбора каждой: `pdb2` не знает некоторых видов
/// записей новых MSVC, а здесь проверяется целостность потока, не словарь.
fn tpi_and_ipi_iterate_to_the_end(name: &str) -> (usize, usize) {
    use pdb2::FallibleIterator;
    let bytes = corpus_pdb(name);
    let mut pdb = pdb2::PDB::open(std::io::Cursor::new(&bytes[..])).unwrap();

    let types = pdb.type_information().unwrap();
    let mut iter = types.iter();
    let mut seen_types = 0usize;
    while let Some(item) =
        iter.next().unwrap_or_else(|e| panic!("{name}: TPI at {seen_types}: {e}"))
    {
        assert!(!item.is_empty(), "{name}: empty TPI record #{seen_types}");
        seen_types += 1;
    }
    assert_eq!(seen_types, types.len(), "{name}: TPI header promises {} records", types.len());

    let ids = pdb.id_information().unwrap();
    let mut iter = ids.iter();
    let mut seen_ids = 0usize;
    while let Some(item) = iter.next().unwrap_or_else(|e| panic!("{name}: IPI at {seen_ids}: {e}"))
    {
        assert!(!item.is_empty(), "{name}: empty IPI record #{seen_ids}");
        seen_ids += 1;
    }
    assert_eq!(seen_ids, ids.len(), "{name}: IPI header promises {} records", ids.len());
    (seen_types, seen_ids)
}

#[test]
fn type_and_id_streams_of_a_packed_lua_pdb_iterate_to_the_end() {
    let (types, ids) = tpi_and_ipi_iterate_to_the_end("lua-x64-O2.pdb");
    assert!(types > 1000, "lua has thousands of types, got {types}");
    assert!(ids > 0, "no ids");
}

#[test]
fn type_and_id_streams_of_a_packed_cond_pdb_iterate_to_the_end() {
    let (types, ids) = tpi_and_ipi_iterate_to_the_end("cond-x86-Od.pdb");
    assert!(types > 0, "no types");
    assert!(ids > 0, "no ids");
}

// --- Задача 6: правда о сигнатурах из PDB (TPI) ---

#[test]
fn the_signatures_of_calls_carry_counts_classes_and_returns() {
    let sigs = pdb_signatures(&corpus_pdb("calls-x64-Od.pdb"), BASE).unwrap();
    let by = |n: &str| sigs.iter().find(|s| s.name == n).unwrap_or_else(|| panic!("{n}"));
    // six(int×6) → long long: шесть Int 4, возврат Int 8.
    assert_eq!(by("six").args.len(), 6);
    assert!(by("six").args.iter().all(|a| *a == PdbArg { class: ArgClass::Int, size: 4 }));
    assert_eq!(by("six").ret, Some(PdbArg { class: ArgClass::Int, size: 8 }));
    // five(...) → char: возврат Int 1.
    assert_eq!(by("five").ret, Some(PdbArg { class: ArgClass::Int, size: 1 }));
    // zero(void): пустой список аргументов.
    assert_eq!(by("zero").args.len(), 0);
    // main(int argc, char **argv): второй аргумент — указатель шириной образа.
    assert_eq!(by("main").args[1], PdbArg { class: ArgClass::Int, size: 8 });
    // C-функция: __cdecl, не вариадическая, возвращает управление.
    assert_eq!(by("six").convention, PdbConvention::NearC);
    assert!(!by("six").variadic && !by("six").noreturn);
}

#[test]
fn double_parameters_are_float_eight() {
    // float.c: hypot2(double x, double y) → double; compare(double, double) → int.
    let sigs = pdb_signatures(&corpus_pdb("float-x64-Od.pdb"), BASE).unwrap();
    let by = |n: &str| sigs.iter().find(|s| s.name == n).unwrap_or_else(|| panic!("{n}"));
    assert_eq!(
        by("hypot2").args,
        vec![
            PdbArg { class: ArgClass::Float, size: 8 },
            PdbArg { class: ArgClass::Float, size: 8 },
        ]
    );
    assert_eq!(by("hypot2").ret, Some(PdbArg { class: ArgClass::Float, size: 8 }));
    // compare возвращает int — Float только у double-параметров, не у любого.
    assert_eq!(by("compare").ret, Some(PdbArg { class: ArgClass::Int, size: 4 }));
    assert_eq!(
        by("compare").args,
        vec![
            PdbArg { class: ArgClass::Float, size: 8 },
            PdbArg { class: ArgClass::Float, size: 8 },
        ]
    );
}

#[test]
fn x86_pointers_are_four_bytes() {
    // Та же char** в 32-битном образе — указатель в четыре байта, не восемь.
    let sigs = pdb_signatures(&corpus_pdb("calls-x86-Od.pdb"), BASE32).unwrap();
    let main = sigs.iter().find(|s| s.name == "main").expect("main");
    assert_eq!(main.args[1], PdbArg { class: ArgClass::Int, size: 4 });
}

#[test]
fn a_by_value_struct_is_a_forward_reference_of_size_zero() {
    // structs.c: scale(struct point p, int k) -> struct point. MSVC записывает
    // тип параметра и возврата как forward-reference на `struct point`
    // (fields: None, size 0); полное определение живёт под другим индексом, и
    // по брифу мы его по имени не догоняем — честная правда — Struct 0.
    // Задаче 7 это и есть основа для сверки класса Struct.
    for (name, base) in [("structs-x64-Od.pdb", BASE), ("structs-x86-Od.pdb", BASE32)] {
        let sigs = pdb_signatures(&corpus_pdb(name), base).unwrap();
        let scale = sigs.iter().find(|s| s.name == "scale").unwrap_or_else(|| panic!("{name}"));
        assert_eq!(scale.args[0], PdbArg { class: ArgClass::Struct, size: 0 }, "{name} arg0");
        assert_eq!(scale.args[1], PdbArg { class: ArgClass::Int, size: 4 }, "{name} arg1");
        assert_eq!(scale.ret, Some(PdbArg { class: ArgClass::Struct, size: 0 }), "{name} ret");
    }
}

#[test]
fn a_bare_char_pointer_takes_the_pointer_width_of_the_image() {
    // strings.c: to_upper(char *s) -> void. Голый указатель на базовый тип MSVC
    // кодирует примитивом с indirection (RChar + Near64/Near32), не LF_POINTER —
    // это единственный в корпусе путь, различающий разрядность указателя-
    // примитива: Near64 → 8, Near32 → 4. Перестановка разрядов в
    // `indirection_width` уронит именно эту проверку.
    let x64 = pdb_signatures(&corpus_pdb("strings-x64-Od.pdb"), BASE).unwrap();
    let x86 = pdb_signatures(&corpus_pdb("strings-x86-Od.pdb"), BASE32).unwrap();
    let up64 = x64.iter().find(|s| s.name == "to_upper").expect("to_upper x64");
    let up86 = x86.iter().find(|s| s.name == "to_upper").expect("to_upper x86");
    assert_eq!(up64.args, vec![PdbArg { class: ArgClass::Int, size: 8 }]);
    assert_eq!(up86.args, vec![PdbArg { class: ArgClass::Int, size: 4 }]);
    assert_eq!(up64.ret, None); // void
    assert_eq!(up86.ret, None);
}

#[test]
fn stdcall_and_fastcall_of_conv_are_the_near_std_and_near_fast_codes() {
    // conv.c: std3/std1 — `__stdcall`, fast1/fast3 — `__fastcall`, cdecl4 и
    // остальные — `__cdecl`. Замер задачи 7 на этом и поймал ошибку таблицы:
    // `CV_call_e` кодирует `NEAR_FAST` числом 0x04, а 0x02 — это
    // `NEAR_PASCAL`; `__fastcall` приходил в ворота как `Other(4)`, то есть
    // правда объявляла соглашение неизвестным там, где оно в PDB записано.
    // На x64 `__stdcall`/`__fastcall` компилятор игнорирует — все `NearC`.
    let x86 = pdb_signatures(&corpus_pdb("conv-x86-Od.pdb"), BASE32).unwrap();
    let x64 = pdb_signatures(&corpus_pdb("conv-x64-Od.pdb"), BASE).unwrap();
    let by = |sigs: &[PdbSignature], n: &str| {
        sigs.iter().find(|s| s.name == n).unwrap_or_else(|| panic!("{n}")).clone()
    };
    for n in ["std1", "std3"] {
        assert_eq!(by(&x86, n).convention, PdbConvention::NearStd, "{n} x86");
    }
    for n in ["fast1", "fast3"] {
        assert_eq!(by(&x86, n).convention, PdbConvention::NearFast, "{n} x86");
    }
    assert_eq!(by(&x86, "cdecl4").convention, PdbConvention::NearC);
    for n in ["std3", "fast3", "cdecl4"] {
        assert_eq!(by(&x64, n).convention, PdbConvention::NearC, "{n} x64");
    }
    // `die` помечен `__declspec(noreturn)` в обеих разрядностях.
    assert!(by(&x86, "die").noreturn && by(&x64, "die").noreturn);
    // `nothing(int *out, int v)` — void; `single(float, float)` — Float 4.
    assert_eq!(by(&x64, "nothing").ret, None);
    assert_eq!(by(&x64, "single").ret, Some(PdbArg { class: ArgClass::Float, size: 4 }));
    assert_eq!(
        by(&x64, "single").args,
        vec![
            PdbArg { class: ArgClass::Float, size: 4 },
            PdbArg { class: ArgClass::Float, size: 4 },
        ]
    );
}

/// SYM-1: база у самого потолка `u64` — процедуры, чей адрес за ним, не
/// функции образа и пропускаются; раньше `image_base + rva` паниковал в
/// debug и заворачивался в release.
#[test]
fn a_base_near_the_top_of_the_address_space_skips_what_overflows() {
    let pdb = corpus_pdb("cond-x64-Od.pdb");
    let base = u64::MAX - 0x1000;
    let functions = pdb_functions(&pdb, base).unwrap();
    assert!(functions.iter().all(|f| f.addr >= base), "{functions:?}");
    let publics = pdb_public_functions(&pdb, base).unwrap();
    assert!(publics.iter().all(|f| f.addr >= base));
    let signatures = pdb_signatures(&pdb, base).unwrap();
    assert!(signatures.iter().all(|s| s.addr >= base));
    // Та же база, что обычно, — те же функции, что до правки.
    assert!(!pdb_functions(&pdb, BASE).unwrap().is_empty());
}

/// `/OPT:ICF` folds the CRT's identical stubs (`__acrt_initialize`,
/// `__vcrt_initialize`, `__scrt_stub_for_acrt_initialize`: `return 1;`)
/// into one body whose RVA several public names reach; the PDB keeps a
/// procedure record for one of them. Whose declaration the body obeys is
/// unknown, so it has no prototype.
#[test]
fn a_body_folded_by_icf_has_no_prototype() {
    let bytes = corpus_pdb("traps-x86-Od.pdb");
    let tpi = vect_symbols::pdb_tpi(&bytes).unwrap();
    let functions = pdb_functions(&bytes, 0).unwrap();
    let folded = ["__scrt_stub_for_acrt_initialize", "__scrt_stub_for_acrt_thread_attach"];
    let rvas: Vec<u32> = functions
        .iter()
        .filter(|f| folded.contains(&f.name.as_str()))
        .map(|f| u32::try_from(f.addr).unwrap())
        .collect();
    assert!(!rvas.is_empty(), "no procedure record of a folded CRT stub");
    for rva in rvas {
        assert!(!tpi.prototypes().any(|(r, _)| r == rva), "{rva:#x}");
    }
    // An unfolded procedure keeps its prototype.
    let main = functions.iter().find(|f| f.name == "main").unwrap();
    assert!(tpi.prototypes().any(|(r, _)| u64::from(r) == main.addr));
}
