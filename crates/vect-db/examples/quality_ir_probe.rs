//! Controlled real-image Low/SSA/High witnesses; no native target execution.
use std::fmt::Write as _;
use std::path::Path;

use vect_analysis::oracle2::{FUEL, Outcome, STACK, compare_one, seed_machine};
use vect_db::queries::{Function, image_map, vir_low, vir_ssa};
use vect_ir::Varnode;
use vect_vir_interp::states::{DATA, State, states};
use vect_vir_interp::{Machine, Stop};

const STOP: u64 = 0x20_0000;

fn word(state: &mut State, offset: usize, value: u64, width: usize) {
    state.page[offset..offset + width].copy_from_slice(&value.to_le_bytes()[..width]);
}

fn arguments(state: &mut State, bits: u32, args: &[u64]) {
    let width = (bits / 8) as usize;
    let sp = (STACK - DATA) as usize;
    word(state, sp, STOP, width);
    if bits == 32 {
        for (i, &arg) in args.iter().enumerate() {
            word(state, sp + (i + 1) * width, arg, width);
        }
    } else {
        for (&slot, &arg) in [1, 2, 8, 9].iter().zip(args) {
            state.gp[slot] = arg;
        }
    }
}

fn observe(machine: &Machine, ret_size: u16) -> (u64, Vec<u8>) {
    let result = machine.read(&Varnode::reg(0, ret_size)).unwrap();
    // The destination and source are both observed. Stack temporaries are
    // not observable source effects; Low/SSA additionally compare all memory.
    let bytes =
        (0..0x600).map(|i| machine.read(&Varnode::ram(DATA + i, 1)).unwrap() as u8).collect();
    (result, bytes)
}

fn main() {
    let args: Vec<_> = std::env::args().collect();
    assert_eq!(args.len(), 5, "quality_ir_probe <image> <hex VA> <append|peb> <out.tsv>");
    let addr = u64::from_str_radix(args[2].trim_start_matches("0x"), 16).unwrap();
    let (db, img) =
        vect_db::open_path_with_sidecar(Path::new(&args[1]), &vect_image::Cancel::none()).unwrap();
    db.set_telemetry(false);
    assert_eq!(vect_db::pdb_status(&db, img), &vect_db::PdbStatus::Accepted);
    let bits = img.parsed(&db).bits();
    let width = (bits / 8) as usize;
    let function = Function::new(&db, addr);
    let low = vir_low(&db, img, function);
    let ssa = vir_ssa(&db, img, function).as_ref().unwrap();
    let high = vect_db::high(&db, img, function);
    assert!(high.done, "{:?}", high.diagnostics);
    let map = image_map(&db, img);
    let mut table = String::from("case\treturn\tLow=SSA\tSSA=High\tHigh=reference\n");
    let mut count = 0;
    for (index, seed) in states().into_iter().enumerate() {
        for variant in 0..8 {
            let mut state = seed.clone();
            state.page.fill(0xCC);
            let (expected, ret_size) = match args[3].as_str() {
                "append" => {
                    let cap = [0, 1, 2, 8, 32, 64, 0xFFFF_FFFF, 0x8000_0000][variant];
                    let pos = (index % 24) as u64;
                    let len = index;
                    for i in 0..len {
                        state.page[0x400 + i] = ((i * 37 + index * 13) % 255 + 1) as u8;
                    }
                    state.page[0x400 + len] = 0;
                    arguments(&mut state, bits, &[DATA, cap, pos, DATA + 0x400]);
                    let mut expected = state.page[..0x600].to_vec();
                    let mut end = pos as usize;
                    if cap as u32 as i32 > 0 {
                        for i in 0..len {
                            if end >= cap as usize - 1 {
                                break;
                            }
                            expected[end] = state.page[0x400 + i];
                            end += 1;
                        }
                        expected[end] = 0;
                    }
                    ((end as u64, expected), 4)
                }
                "peb" => {
                    arguments(&mut state, bits, &[]);
                    state.fs_base = DATA + 0x100;
                    state.gs_base = DATA + 0x200;
                    let values = [
                        0,
                        1,
                        0x7FFF_FFFF,
                        0x8000_0000,
                        0xFFFF_FFFF,
                        0x1_0000_0001,
                        0x8000_0000_0000_0000,
                        u64::MAX,
                    ];
                    let value = values[variant] & if bits == 32 { 0xFFFF_FFFF } else { u64::MAX };
                    word(&mut state, if bits == 32 { 0x130 } else { 0x260 }, value, width);
                    ((value, state.page[..0x600].to_vec()), width as u16)
                }
                mode => panic!("unsupported witness {mode}"),
            };
            let pair = compare_one(low, ssa, bits, &state, Some(map), &Default::default());
            assert!(matches!(pair, Outcome::Same(Stop::Left(STOP))), "{index}/{variant}: {pair:?}");
            let mut m_ssa = seed_machine(&state, bits, Some(map));
            let mut m_high = seed_machine(&state, bits, Some(map));
            m_ssa.set_lazy_memory(false);
            m_high.set_lazy_memory(false);
            assert_eq!(m_ssa.run_ssa(ssa, low.entry, low.end, FUEL).unwrap(), Stop::Left(STOP));
            assert_eq!(
                vect_decomp::eval_high(&mut m_high, &high.value, low.entry, low.end).unwrap(),
                Stop::Left(STOP)
            );
            let a = observe(&m_ssa, ret_size);
            let b = observe(&m_high, ret_size);
            assert_eq!(a, b, "{index}/{variant}: SSA/High");
            assert_eq!(b, expected, "{index}/{variant}: High/reference");
            writeln!(table, "{index}/{variant}\t{:#x}\tSame\tSame\tSame", b.0).unwrap();
            count += 1;
        }
    }
    std::fs::write(&args[4], table).unwrap();
    println!(
        "bits={bits} addr={addr:#x} states={count} Low=SSA=High=reference; no SameError counted"
    );
}
