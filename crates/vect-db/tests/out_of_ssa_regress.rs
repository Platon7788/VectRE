//! DQ-2: напечатанный C, перекомпилированный `cl /Od`, против исходной
//! функции образа — на выбранных входах, не на случайных состояниях.
//!
//! Ревью 2026-09-25 (§3.1) нашло: `luaO_ceillog2` печатается `complete`, а
//! C даёт неверный ответ на 5 из 8 входов; `luaS_hash` падает. Причина —
//! выход из SSA в печати: φ не получает значение на входящем ребре, а
//! объявление `= 0` маскирует это. Здесь те же функции (x64 и x86 O2) и
//! синтетические классические ловушки выхода из SSA (Briggs et al. 1998;
//! Sreedhar 1999; Boissinot 2009): «swap» (две φ меняются местами),
//! «lost copy» (φ жива после цикла, пока следующее значение уже посчитано),
//! перенос нескольких значений через цикл и цикл из трёх копий.
//!
//! До DQ-1 красными были `luaO_ceillog2` (x64, x86), `luaS_hash@x64`, swap
//! и цикл из трёх копий; `lost copy`, сумма и `luaS_hash@x86` совпадали лишь
//! потому, что вход φ с пути от начала функции равен нулю, а печать
//! объявляла переменные `= 0`. После DQ-1 зелёные все, плюс 64-битные
//! варианты ловушек (настоящие копии, которые протяжка копий убирает).
//!
//! Харнесс — оракул 3 (`oracle3/mod.rs`): `decompile` → `cl /c /Od` → COFF →
//! `remu64`, против той же функции образа в `remu64`. Сравнивается EAX.
//! Секции образа мапятся рядом с объектом ([`run_coff_with_pe`]): C читает
//! глобалы образа по абсолютным адресам. Нет MSVC — тест сообщает и выходит.

mod common;
mod oracle3;
#[path = "helpers/pe_fixture.rs"]
mod pe_fixture;

use common::corpus::corpus_dir;
use oracle3::{
    compile_od, emit_c_fn_name, find_msvc, load_coff, run_coff_with_pe, run_pe_function,
};
use vect_db::queries::Function;
use vect_db::{decompile, open_with_pdb};
use vect_symbols::pdb_functions;
use vect_vir_interp::states::{DATA, State, states};

/// Вход функции: значения RCX, RDX, R8 (на x86 — первые три слова стека).
type Args = [u64; 3];

fn seed_with(args: Args) -> State {
    let mut st = states()[0].clone();
    st.gp[1] = args[0];
    st.gp[2] = args[1];
    st.gp[8] = args[2];
    st
}

fn no_cl(bits: u32) -> bool {
    if find_msvc(bits).is_some() {
        return false;
    }
    vect_image::test_input::missing(format_args!("MSVC ({bits}-bit) не найден, DQ-2 пропущен"));
    true
}

fn corpus_fn(bin: &str, name: &str) -> (Vec<u8>, u64) {
    let exe = corpus_dir().join("build").join(bin);
    let pe = std::fs::read(&exe).unwrap_or_else(|e| panic!("{}: {e}", exe.display()));
    let pdb = std::fs::read(exe.with_extension("pdb")).unwrap();
    let base = vect_image::Image::open(&pe).unwrap().base();
    let addr = pdb_functions(&pdb, base)
        .unwrap()
        .into_iter()
        .find(|f| f.name.trim_start_matches('_') == name)
        .unwrap_or_else(|| panic!("{name}: нет в PDB {bin}"))
        .addr;
    (pe, addr)
}

/// Перекомпилировать C функции `addr` и сравнить EAX с образом на `inputs`.
/// Ответ — список расхождений (пусто — совпало везде) и напечатанный C.
fn recompiled_mismatches(
    pe: &[u8],
    pdb: Option<&[u8]>,
    addr: u64,
    bits: u32,
    inputs: &[Args],
) -> (Vec<String>, String) {
    let (db, img) = open_with_pdb(pe, pdb).unwrap();
    let d = decompile(&db, img, Function::new(&db, addr));
    let text = d.value.text.clone();
    let obj = compile_od(&text, bits).unwrap_or_else(|e| panic!("cl:\n{text}\n{e}"));
    let coff = load_coff(&obj).unwrap_or_else(|e| panic!("coff: {e}"));
    let entry = coff.symbol(&emit_c_fn_name(addr)).unwrap_or_else(|e| panic!("{e}"));
    let mut bad = Vec::new();
    for args in inputs {
        let st = seed_with(*args);
        let ours = run_coff_with_pe(&coff, entry, bits, &st, pe);
        let orig = run_pe_function(pe, addr, bits, &st);
        match (ours, orig) {
            (Ok((a, da)), Ok((b, db))) if a as u32 == b as u32 && da == db => {}
            (Ok((a, da)), Ok((b, db))) => {
                let at = da.iter().zip(&db).position(|(x, y)| x != y);
                bad.push(format!(
                    "{args:x?}: C={:#x} образ={:#x}, данные: {at:x?}",
                    a as u32, b as u32
                ));
            }
            (a, b) => bad.push(format!(
                "{args:x?}: C={} образ={}",
                a.map(|(r, _)| format!("{:#x}", r as u32)).unwrap_or_else(|e| e.to_string()),
                b.map(|(r, _)| format!("{:#x}", r as u32)).unwrap_or_else(|e| e.to_string())
            )),
        }
    }
    (bad, text)
}

fn assert_recompiled_matches(pe: &[u8], addr: u64, bits: u32, inputs: &[Args], who: &str) {
    let (bad, text) = recompiled_mismatches(pe, None, addr, bits, inputs);
    assert!(
        bad.is_empty(),
        "{who}: перекомпилированный C расходится с образом на {} из {} входов:\n{}\n{text}",
        bad.len(),
        inputs.len(),
        bad.join("\n")
    );
}

// ── lua: функции из ревью ──────────────────────────────────────────────────

/// Входы ревью: 2, 5, 100, 256 расходились; 257, 1000, 70000 совпадали.
const CEILLOG2_INPUTS: [u64; 8] = [1, 2, 5, 100, 256, 257, 1000, 70000];

fn ceillog2_inputs() -> Vec<Args> {
    CEILLOG2_INPUTS.iter().map(|&x| [x, 0, 0]).collect()
}

/// `luaS_hash(str, l, seed)`: `str` — в странице DATA (её байты — хэшируемая
/// строка), длины 0..40, разные seed.
fn hash_inputs() -> Vec<Args> {
    let str_at = DATA + 0x100;
    [(0, 0), (1, 7), (3, 0x1234_5678), (7, 0xdead_beef), (16, 1), (33, 0x55), (40, 0)]
        .iter()
        .map(|&(l, seed)| [str_at, l, seed])
        .collect()
}

#[test]
fn luao_ceillog2_x64_o2_recompiled_c_matches_the_image() {
    if no_cl(64) {
        return;
    }
    let (pe, addr) = corpus_fn("lua-x64-O2.exe", "luaO_ceillog2");
    assert_recompiled_matches(&pe, addr, 64, &ceillog2_inputs(), "luaO_ceillog2@x64-O2");
}

#[test]
fn luao_ceillog2_x86_o2_recompiled_c_matches_the_image() {
    if no_cl(32) {
        return;
    }
    let (pe, addr) = corpus_fn("lua-x86-O2.exe", "luaO_ceillog2");
    assert_recompiled_matches(&pe, addr, 32, &ceillog2_inputs(), "luaO_ceillog2@x86-O2");
}

#[test]
fn luas_hash_x64_o2_recompiled_c_matches_the_image() {
    if no_cl(64) {
        return;
    }
    let (pe, addr) = corpus_fn("lua-x64-O2.exe", "luaS_hash");
    assert_recompiled_matches(&pe, addr, 64, &hash_inputs(), "luaS_hash@x64-O2");
}

#[test]
fn luas_hash_x86_o2_recompiled_c_matches_the_image() {
    if no_cl(32) {
        return;
    }
    let (pe, addr) = corpus_fn("lua-x86-O2.exe", "luaS_hash");
    assert_recompiled_matches(&pe, addr, 32, &hash_inputs(), "luaS_hash@x86-O2");
}

/// With the PDB's types: what the declared struct does not name is an address
/// computed from the parameter, in bytes — not in elements of the struct.
#[test]
fn a_struct_pointer_read_from_its_stack_slot_counts_bytes() {
    if no_cl(32) {
        return;
    }
    let bin = "lua-x86-Od.exe";
    let (pe, addr) = corpus_fn(bin, "reprepstate");
    let pdb = std::fs::read(corpus_dir().join("build").join(bin).with_extension("pdb")).unwrap();
    let object = [vect_vir_interp::states::DATA + 0x100, 0, 0];
    let (bad, text) = recompiled_mismatches(&pe, Some(&pdb), addr, 32, &[object]);
    assert!(bad.is_empty(), "{}\n{text}", bad.join("\n"));
}

// ── Синтетика: классические ловушки выхода из SSA ─────────────────────────
//
// Байты собраны iced (x64, Win64: n = RCX, ответ — EAX). Образ — фикстура
// PE с одной функцией в начале `.text`.

fn synthetic(text: &[u8]) -> (Vec<u8>, u64) {
    let pe = pe_fixture::x64().with_text(text.to_vec()).build();
    let addr = pe_fixture::PREFERRED_BASE_64 + u64::from(pe_fixture::TEXT_RVA);
    (pe, addr)
}

fn small_n() -> Vec<Args> {
    (0..8).map(|n| [n, 0, 0]).collect()
}

/// «Swap»: `x, y = y, x` каждую итерацию; после протяжки копий — две φ,
/// каждая берёт другую. Последовательные копии на ребре теряют одно значение.
///
/// ```text
///     mov eax, 1 ; mov edx, 2 ; test ecx, ecx ; jz done
/// L:  mov r8d, eax ; mov eax, edx ; mov edx, r8d ; sub ecx, 1 ; jnz L
/// done: shl eax, 4 ; add eax, edx ; ret
/// ```
const SWAP: &[u8] = &[
    0xB8, 0x01, 0x00, 0x00, 0x00, 0xBA, 0x02, 0x00, 0x00, 0x00, 0x85, 0xC9, 0x74, 0x0D, 0x41, 0x89,
    0xC0, 0x89, 0xD0, 0x44, 0x89, 0xC2, 0x83, 0xE9, 0x01, 0x75, 0xF3, 0xC1, 0xE0, 0x04, 0x01, 0xD0,
    0xC3,
];

/// «Lost copy»: φ `x` читается после цикла, а на обратном ребре уже живо
/// `x + 1`. Слияние φ с её аргументом без проверки интерференции вернёт
/// `x + 1`.
///
/// ```text
///     xor eax, eax
/// L:  mov edx, eax ; add eax, 1 ; cmp eax, ecx ; jb L
///     mov eax, edx ; ret
/// ```
const LOST_COPY: &[u8] = &[
    0x31, 0xC0, 0x89, 0xC2, 0x05, 0x01, 0x00, 0x00, 0x00, 0x39, 0xC8, 0x72, 0xF5, 0x89, 0xD0, 0xC3,
];

/// Две переменные через цикл и φ на выходе, чей вход с пути `n == 0` — из
/// начала функции (как `luaO_ceillog2`).
///
/// ```text
///     xor eax, eax ; mov edx, 1 ; test ecx, ecx ; jz done
/// L:  add eax, edx ; add edx, 1 ; cmp edx, ecx ; jbe L
/// done: ret
/// ```
const SUM: &[u8] = &[
    0x31, 0xC0, 0xBA, 0x01, 0x00, 0x00, 0x00, 0x85, 0xC9, 0x74, 0x09, 0x01, 0xD0, 0x83, 0xC2, 0x01,
    0x39, 0xCA, 0x76, 0xF7, 0xC3,
];

/// Цикл из трёх копий: `(x, y, z) = (y, z, x)` — параллельная копия с
/// циклом длины 3, последовательно без временной не выразима.
///
/// ```text
///     mov eax, 1 ; mov edx, 2 ; mov r8d, 3 ; test ecx, ecx ; jz done
/// L:  mov r9d, eax ; mov eax, edx ; mov edx, r8d ; mov r8d, r9d ; sub ecx, 1 ; jnz L
/// done: imul eax, eax, 100 ; imul edx, edx, 10 ; add eax, edx ; add eax, r8d ; ret
/// ```
const ROTATE3: &[u8] = &[
    0xB8, 0x01, 0x00, 0x00, 0x00, 0xBA, 0x02, 0x00, 0x00, 0x00, 0x41, 0xB8, 0x03, 0x00, 0x00, 0x00,
    0x85, 0xC9, 0x74, 0x10, 0x41, 0x89, 0xC1, 0x89, 0xD0, 0x44, 0x89, 0xC2, 0x45, 0x89, 0xC8, 0x83,
    0xE9, 0x01, 0x75, 0xF0, 0x6B, 0xC0, 0x64, 0x6B, 0xD2, 0x0A, 0x01, 0xD0, 0x44, 0x01, 0xC0, 0xC3,
];

/// 64-битные варианты: `mov r64, r64` — настоящие копии, протяжка копий их
/// убирает, и φ ссылаются друг на друга напрямую (у 32-битных `mov` есть
/// `zext`, и High сохраняет временную машины). Ловушки выхода из SSA — здесь.
const SWAP64: &[u8] = &[
    0xB8, 0x01, 0x00, 0x00, 0x00, 0xBA, 0x02, 0x00, 0x00, 0x00, 0x85, 0xC9, 0x74, 0x0E, 0x49, 0x89,
    0xC0, 0x48, 0x89, 0xD0, 0x4C, 0x89, 0xC2, 0x83, 0xE9, 0x01, 0x75, 0xF2, 0xC1, 0xE0, 0x04, 0x01,
    0xD0, 0xC3,
];

/// `xor eax, eax ; L: mov rdx, rax ; add rax, 1 ; cmp rax, rcx ; jb L ;
/// mov rax, rdx ; ret`.
const LOST_COPY64: &[u8] = &[
    0x31, 0xC0, 0x48, 0x89, 0xC2, 0x48, 0x05, 0x01, 0x00, 0x00, 0x00, 0x48, 0x39, 0xC8, 0x72, 0xF2,
    0x48, 0x89, 0xD0, 0xC3,
];

const ROTATE3_64: &[u8] = &[
    0xB8, 0x01, 0x00, 0x00, 0x00, 0xBA, 0x02, 0x00, 0x00, 0x00, 0x41, 0xB8, 0x03, 0x00, 0x00, 0x00,
    0x85, 0xC9, 0x74, 0x11, 0x49, 0x89, 0xC1, 0x48, 0x89, 0xD0, 0x4C, 0x89, 0xC2, 0x4D, 0x89, 0xC8,
    0x83, 0xE9, 0x01, 0x75, 0xEF, 0x6B, 0xC0, 0x64, 0x6B, 0xD2, 0x0A, 0x01, 0xD0, 0x44, 0x01, 0xC0,
    0xC3,
];

#[test]
fn phi_swap_of_true_copies_recompiled_c_matches_the_machine_code() {
    if no_cl(64) {
        return;
    }
    let (pe, addr) = synthetic(SWAP64);
    assert_recompiled_matches(&pe, addr, 64, &small_n(), "swap64");
}

#[test]
fn lost_copy_of_true_copies_recompiled_c_matches_the_machine_code() {
    if no_cl(64) {
        return;
    }
    let (pe, addr) = synthetic(LOST_COPY64);
    assert_recompiled_matches(&pe, addr, 64, &small_n(), "lost copy64");
}

#[test]
fn rotation_of_true_copies_recompiled_c_matches_the_machine_code() {
    if no_cl(64) {
        return;
    }
    let (pe, addr) = synthetic(ROTATE3_64);
    assert_recompiled_matches(&pe, addr, 64, &small_n(), "rotate3_64");
}

#[test]
fn phi_swap_recompiled_c_matches_the_machine_code() {
    if no_cl(64) {
        return;
    }
    let (pe, addr) = synthetic(SWAP);
    assert_recompiled_matches(&pe, addr, 64, &small_n(), "swap");
}

#[test]
fn lost_copy_recompiled_c_matches_the_machine_code() {
    if no_cl(64) {
        return;
    }
    let (pe, addr) = synthetic(LOST_COPY);
    assert_recompiled_matches(&pe, addr, 64, &small_n(), "lost copy");
}

#[test]
fn loop_carried_sum_recompiled_c_matches_the_machine_code() {
    if no_cl(64) {
        return;
    }
    let (pe, addr) = synthetic(SUM);
    assert_recompiled_matches(&pe, addr, 64, &small_n(), "sum");
}

#[test]
fn copy_rotation_of_three_recompiled_c_matches_the_machine_code() {
    if no_cl(64) {
        return;
    }
    let (pe, addr) = synthetic(ROTATE3);
    assert_recompiled_matches(&pe, addr, 64, &small_n(), "rotate3");
}
