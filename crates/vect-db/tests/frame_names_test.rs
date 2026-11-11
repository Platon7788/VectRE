//! LST-4: имена кадра (`var_N`) — только где смещение доказано. На x86 за
//! вызовом через ячейку (импорт stdcall: очистку стека знает только
//! вызываемый) снятие выводится из баланса стека (`purge_infer`); где оно
//! не доказано, SP взят в предположении «не чистит», и кадр, который после
//! этого не сошёлся, своим смещениям за вызовом не верит, до вызова — верит.

#[path = "helpers/pe_fixture.rs"]
mod pe_fixture;

use vect_db::queries::{Function, functions};

/// Форма вызовов кадра.
#[derive(Clone, Copy)]
enum Calls {
    /// `push 1; call [slot]` — снятие выводится из баланса `ret` (4).
    One,
    /// `push 1; call [slot]; add esp,4` — `cdecl`, очистка за вызовом.
    Cdecl,
    /// `push 1; call [slot]; push 2; call [slot]` — одно уравнение на два
    /// снятия: только догадка, в SSA не идёт.
    Two,
}

/// `sub esp,8; mov [esp+4],ecx; <calls>; mov eax,[esp+4]; add esp,8; ret`
/// — `slot` в секции данных. Второе — смещение операнда за вызовами.
fn image(calls: Calls) -> (Vec<u8>, u64) {
    let base = pe_fixture::PREFERRED_BASE_32;
    let slot = (base + u64::from(pe_fixture::PDATA_RVA)) as u32;
    let mut t = vec![0x83, 0xEC, 0x08, 0x89, 0x4C, 0x24, 0x04];
    let call = |t: &mut Vec<u8>, arg: u8| {
        t.extend_from_slice(&[0x6A, arg, 0xFF, 0x15]);
        t.extend_from_slice(&slot.to_le_bytes());
    };
    call(&mut t, 1);
    match calls {
        Calls::One => {}
        Calls::Cdecl => t.extend_from_slice(&[0x83, 0xC4, 0x04]),
        Calls::Two => call(&mut t, 2),
    }
    let after = t.len() as u64;
    t.extend_from_slice(&[0x8B, 0x44, 0x24, 0x04, 0x83, 0xC4, 0x08, 0xC3]);
    (pe_fixture::x86().with_text(t).build(), after)
}

fn named(file: &[u8]) -> (u64, Vec<u64>) {
    let (db, img) = vect_db::open(file).expect("open fixture");
    let entry = img.parsed(&db).base() + u64::from(pe_fixture::TEXT_RVA);
    assert!(functions(&db, img).contains(&entry));
    let refs = vect_db::frame_refs(&db, img, Function::new(&db, entry));
    (entry, refs.ops.iter().map(|o| o.addr - entry).collect())
}

#[test]
fn an_unbalanced_x86_frame_names_nothing_after_an_unknown_purge() {
    // Два снятия под одним уравнением `ret` — не доказаны: за вызовами кадр
    // не сходится, и `[esp+4]` там не называется.
    let (file, after) = image(Calls::Two);
    let (_, ops) = named(&file);
    assert!(ops.contains(&3), "before the calls: named {ops:?}");
    assert!(!ops.contains(&after), "after the calls: not proven {ops:?}");
}

#[test]
fn a_purge_proven_by_the_ret_balance_or_a_cleanup_names_the_operand_after_the_call() {
    // Один импорт (stdcall): баланс `ret` доказывает снятие 4
    // (`purge_infer`), кадр сходится. `cdecl`: очистка `add esp,4`.
    for calls in [Calls::One, Calls::Cdecl] {
        let (file, after) = image(calls);
        let (_, ops) = named(&file);
        assert!(ops.contains(&3) && ops.contains(&after), "{ops:?}");
    }
}
