//! F24 `hole_prologue`: функция, которую никто не зовёт из найденного кода,
//! находится по строгому прологу за заполнителем — поздней затравкой, после
//! обхода; функция, до которой обход дошёл, своим источником остаётся
//! обход; мусор с прологом не проходит проверку кода; ответ не зависит от
//! прогона.

#[path = "helpers/pe_fixture.rs"]
mod pe_fixture;

use vect_db::FunctionSource;
use vect_db::queries::{functions, hole_functions};

// mov edi,edi; push ebp; mov ebp,esp; pop ebp; ret
const HOT: [u8; 7] = [0x8B, 0xFF, 0x55, 0x8B, 0xEC, 0x5D, 0xC3];

/// `.text`: f (+0, вход) зовёт g (+0x10); h (+0x20) никто не зовёт; мусор
/// (+0x30) с прологом и `aaa`.
fn text() -> Vec<u8> {
    // f: push ebp; mov ebp,esp; call g; pop ebp; ret
    let mut t = vec![0x55, 0x8B, 0xEC, 0xE8];
    t.extend((0x10_i32 - 8).to_le_bytes());
    t.extend([0x5D, 0xC3]);
    t.resize(0x10, 0xCC);
    t.extend(HOT);
    t.resize(0x20, 0xCC);
    t.extend(HOT);
    t.resize(0x30, 0xCC);
    // push ebp; mov ebp,esp; aaa; ret — `aaa` компилятор не выпускает.
    t.extend([0x55, 0x8B, 0xEC, 0x37, 0xC3]);
    t
}

fn image() -> Vec<u8> {
    let mut file = pe_fixture::x86().with_text(text()).build();
    let pe = u32::from_le_bytes(file[0x3C..0x40].try_into().unwrap()) as usize;
    file[pe + 0x28..pe + 0x2C].copy_from_slice(&pe_fixture::TEXT_RVA.to_le_bytes());
    file
}

#[test]
fn an_uncalled_function_behind_padding_is_found_late_and_named_so() {
    let (db, img) = vect_db::open(&image()).expect("open fixture");
    let text = img.parsed(&db).base() + u64::from(pe_fixture::TEXT_RVA);
    let (f, g, h) = (text, text + 0x10, text + 0x20);
    assert_eq!(functions(&db, img), &[f, g, h], "not the junk at +0x30");
    assert_eq!(hole_functions(&db, img), &[h]);
    let sources = vect_db::function_sources(&db, img);
    assert_eq!(
        sources,
        vec![(f, FunctionSource::Entry), (g, FunctionSource::Call), (h, FunctionSource::Holes)]
    );
    assert_eq!(FunctionSource::Holes.key(), "hole_prologue");
    assert_eq!(vect_db::discovery_sources(&db, img).holes, 1);
}

#[test]
fn late_seeds_give_the_same_answer_on_every_run() {
    let runs: Vec<(Vec<u64>, Vec<u64>)> = (0..3)
        .map(|_| {
            let (db, img) = vect_db::open(&image()).expect("open fixture");
            (functions(&db, img).clone(), hole_functions(&db, img).clone())
        })
        .collect();
    assert!(runs.windows(2).all(|w| w[0] == w[1]), "{runs:x?}");
}
