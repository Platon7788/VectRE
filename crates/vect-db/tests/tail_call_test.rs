//! Хвостовые вызовы без `.pdata` (x86): прямой `jmp` на начало известной
//! функции кончает CFG вызывающего ([`vect_db::tail_stop_starts`]), а
//! снятие, невозврат и печать берут цель как вызов.
//!
//! `lua-x86-O2` `lstop` (`lua.c`): `lua_sethook(L, NULL, 0, 0);
//! luaL_error(L, "interrupted!");` — компилятор кончает её `jmp luaL_error`.
//! Прежде спуск забирал тело `luaL_error` с её `va_start`, и печать `lstop`
//! отказывала на чужом `va_start`.

mod common;
#[path = "helpers/pe_fixture.rs"]
mod pe_fixture;
use common::corpus::corpus_dir;

use vect_analysis::StackEffect;
use vect_db::queries::{Function, call_purges, cfg, functions, is_noreturn, stack_effect};
use vect_db::{decompile, signature};
use vect_decomp::Convention;
use vect_symbols::pdb_functions;

/// Открытый `lua-x86-O2` и адрес функции по имени PDB.
fn lua_x86() -> Option<(vect_db::Database, vect_db::ImageInput, impl Fn(&str) -> u64)> {
    let exe = corpus_dir().join("build").join("lua-x86-O2.exe");
    let Ok(file) = std::fs::read(&exe) else {
        vect_image::test_input::missing(format_args!("{}: not built", exe.display()));
        return None;
    };
    let (db, img) = vect_db::open(&file).unwrap();
    let base = img.parsed(&db).base();
    let pdb = std::fs::read(exe.with_extension("pdb")).unwrap();
    let names: Vec<(String, u64)> =
        pdb_functions(&pdb, base).unwrap().into_iter().map(|f| (f.name, f.addr)).collect();
    let addr = move |name: &str| {
        names
            .iter()
            .find(|(n, _)| n.trim_start_matches('_') == name)
            .map(|&(_, a)| a)
            .unwrap_or_else(|| panic!("no {name} in the PDB"))
    };
    Some((db, img, addr))
}

#[test]
fn lstop_ends_in_a_tail_call_to_lual_error() {
    let Some((db, img, addr)) = lua_x86() else { return };
    let (lstop, error) = (addr("lstop"), addr("luaL_error"));
    assert_eq!(lstop, 0x422e00, "the corpus build moved");
    assert!(vect_db::is_tail_stop(&db, img, error));
    assert!(functions(&db, img).binary_search(&error).is_ok());
    let f = Function::new(&db, lstop);

    // CFG: тело `luaL_error` не своё; хвостовой блок без преемников.
    let g = cfg(&db, img, f);
    let error_end =
        cfg(&db, img, Function::new(&db, error)).blocks().map(|(_, b)| b.end).max().unwrap();
    assert!(
        g.blocks().all(|(_, b)| b.end <= error || b.start >= error_end),
        "lstop absorbed luaL_error: {:x?}",
        g.blocks().map(|(_, b)| (b.start, b.end)).collect::<Vec<_>>()
    );

    // Невозврат — по цели хвоста (`luaL_error` возвращает `lua_error`, а тот
    // не возвращается); сигнатура говорит то же.
    assert!(is_noreturn(&db, img, Function::new(&db, error)));
    assert!(is_noreturn(&db, img, f));
    assert!(signature(&db, img, f).value.noreturn);

    // Снятие — по цели: у `luaL_error` нет `ret` (не возвращается), и у
    // `lstop` его не прочесть так же.
    assert_eq!(stack_effect(&db, img, f), stack_effect(&db, img, Function::new(&db, error)));
    assert_eq!(stack_effect(&db, img, f), StackEffect::Unknown);

    // Печать: вызов цели с её аргументами, без машинной передачи.
    let c = decompile(&db, img, f);
    let text = &c.value.text;
    assert!(c.done, "{:?}\n{text}", c.diagnostics);
    assert!(!text.contains("__vect_transfer"), "{text}");
    let call = format!("sub_{error:X}(");
    let line = text
        .lines()
        .find(|l| l.starts_with(" ") && l.contains(&call))
        .unwrap_or_else(|| panic!("{text}"));
    assert!(line.contains("aInterrupted"), "{text}");
}

/// `stdcall`-переходник без своего `ret`: `fwd` пишет свой третий аргумент
/// и уходит `jmp g`, `g` снимает `ret 0Ch`. Снятие `fwd` — 12 (по цели),
/// и сигнатура говорит то же, что снятие и точки вызова: `stdcall`, 12,
/// три стековых параметра (прежде — `cdecl` со снятием 0).
#[test]
fn a_stdcall_forwarder_takes_its_purge_and_convention_from_the_tail_target() {
    #[rustfmt::skip]
    let mut text = vec![
        0x6A, 0x03, 0x6A, 0x02, 0x6A, 0x01, // main: push 3; push 2; push 1
        0xE8, 0x15, 0x00, 0x00, 0x00,       // +06: call fwd (+20)
        0x6A, 0x00, 0x6A, 0x00, 0x6A, 0x00, // +0B: push 0 x3
        0xE8, 0x2A, 0x00, 0x00, 0x00,       // +11: call g (+40)
        0xC3,                               // +16: ret
    ];
    text.resize(0x20, 0xCC);
    #[rustfmt::skip]
    text.extend([
        0xC7, 0x44, 0x24, 0x0C, 0x05, 0x00, 0x00, 0x00, // fwd: mov dword [esp+0Ch], 5
        0xE9, 0x13, 0x00, 0x00, 0x00,                   // +28: jmp g (+40)
    ]);
    text.resize(0x40, 0xCC);
    #[rustfmt::skip]
    text.extend([
        0x8B, 0x44, 0x24, 0x04, // g: mov eax, [esp+4]
        0x03, 0x44, 0x24, 0x08, //    add eax, [esp+8]
        0x03, 0x44, 0x24, 0x0C, //    add eax, [esp+0Ch]
        0xC2, 0x0C, 0x00,       //    ret 0Ch
    ]);
    let mut file = pe_fixture::x86().with_text(text).build();
    let pe = u32::from_le_bytes(file[0x3C..0x40].try_into().unwrap()) as usize;
    file[pe + 0x28..pe + 0x2C].copy_from_slice(&pe_fixture::TEXT_RVA.to_le_bytes());
    let (db, img) = vect_db::open(&file).expect("open fixture");
    let main = img.parsed(&db).base() + u64::from(pe_fixture::TEXT_RVA);
    let (fwd, g) = (main + 0x20, main + 0x40);
    assert_eq!(functions(&db, img), &[main, fwd, g]);
    assert_eq!(stack_effect(&db, img, Function::new(&db, g)), StackEffect::Purge(12));
    assert_eq!(stack_effect(&db, img, Function::new(&db, fwd)), StackEffect::Purge(12));
    assert_eq!(call_purges(&db, img, Function::new(&db, main)).get(&(main + 6)), Some(&12));
    let sig = signature(&db, img, Function::new(&db, fwd)).value.clone();
    assert_eq!(sig.purge, 12, "{sig:?}");
    assert_eq!(sig.convention, Convention::Stdcall, "{sig:?}");
    assert_eq!(sig.params.len(), 3, "{sig:?}");
}
