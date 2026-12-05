//! The block of a jump table (A6): it runs only when the selector is in
//! range, between the range check and the arm.
//!
//! The table's address and jump are not C, so the block is not printed as a
//! leaf; what the arms need of it is. Three shapes printed wrong C without a
//! mark: a value the arms read was dropped, an assignment ran on the
//! out-of-range path too, and the selector's variable was overwritten before
//! `switch` read it. The emitted C, compiled and run, must compute what the
//! machine does, or the function must say it is partial.
use super::*;

type Emit = fn(&mut CodeAssembler) -> Result<(), IcedError>;

/// Text offset of the table (4-byte absolute addresses).
const TABLE: u64 = 0x180;

/// `mov ecx, arg 0; head; ja arm 0; dispatch; arm…; tail; ret`: `head` ends
/// with the range check's `cmp`, `dispatch` with the table jump. Slot `i`
/// goes to arm `slots[i]`; arm 0 is the default.
fn table_pe(head: Emit, dispatch: Emit, arms: &[Emit], tail: Emit, slots: &[usize]) -> Vec<u8> {
    let mut a = CodeAssembler::new(32).unwrap();
    let mut labels: Vec<CodeLabel> = (0..=arms.len()).map(|_| a.create_label()).collect();
    a.mov(ecx, dword_ptr(esp + 4)).unwrap();
    head(&mut a).unwrap();
    a.ja(labels[0]).unwrap();
    dispatch(&mut a).unwrap();
    for (i, arm) in arms.iter().enumerate() {
        a.set_label(&mut labels[i]).unwrap();
        arm(&mut a).unwrap();
        a.jmp(labels[arms.len()]).unwrap();
    }
    a.set_label(&mut labels[arms.len()]).unwrap();
    tail(&mut a).unwrap();
    a.ret().unwrap();
    let done = a
        .assemble_options(ENTRY32, iced_x86::BlockEncoderOptions::RETURN_NEW_INSTRUCTION_OFFSETS)
        .unwrap();
    let mut text = done.inner.code_buffer.clone();
    assert!(text.len() <= TABLE as usize);
    text.resize(TABLE as usize, 0xCC);
    for &s in slots {
        text.extend((done.label_ip(&labels[s]).unwrap() as u32).to_le_bytes());
    }
    pe_fixture::x86().with_text(text).build()
}

/// The C must be `complete`, or may be marked for the table's block; complete
/// C compiled at /Od and /O2 must return and store what the machine does.
fn check(name: &str, pe: &[u8], bits: u32, complete: bool, model: fn(u32, u32) -> u32) {
    if find_msvc(bits).is_none() {
        vect_image::test_input::missing(format_args!("{name} witness requires MSVC x{bits}"));
        return;
    }
    let at = if bits == 32 { ENTRY32 } else { ENTRY };
    let (db, img) = open(pe).unwrap();
    let function = Function::new(&db, at);
    let query = decompile(&db, img, function);
    let (c, why) = (&query.value.text, &query.diagnostics);
    assert!(
        c.contains("switch ("),
        "{name}: no switch
{why:?}
{c}"
    );
    if !query.done {
        let marked = why.iter().any(|d| d.message.contains("the block of a jump table"));
        assert!(
            marked && !complete,
            "{name}: {why:?}
{c}"
        );
        return;
    }
    for opt in ["/Od", "/O2"] {
        let obj = compile_opt(c, bits, opt).unwrap_or_else(|e| {
            panic!(
                "{name} {opt}: {e}
{c}"
            )
        });
        let coff = load_coff(&obj).unwrap();
        let entry = coff.symbol(&emit_c_fn_name(at)).unwrap();
        for x in [0u32, 1, 2, 3, 4, 5, 100, u32::MAX] {
            for y in [0u32, 7, 0x1234_5678] {
                let mut seed = states()[0].clone();
                seed.gp[1] = u64::from(x);
                seed.gp[2] = u64::from(y);
                let original = run_pe_function(pe, at, bits, &seed).unwrap();
                let case = format!(
                    "{name} {opt} x={x:#x} y={y:#x}
{c}"
                );
                assert_eq!(original.0 as u32, model(x, y), "the machine: {case}");
                let compiled = oracle3::run_coff(&coff, entry, bits, &seed)
                    .unwrap_or_else(|e| panic!("{e}: {case}"));
                assert_eq!(compiled.0 as u32, model(x, y), "{case}");
                assert_eq!(compiled.1, original.1, "stored data: {case}");
            }
        }
    }
}

fn jump(a: &mut CodeAssembler) -> Result<(), IcedError> {
    a.jmp(dword_ptr(ecx * 4 + (ENTRY32 + TABLE) as i32))
}

/// `edx = arg 1 * 3` and the check of `ecx`.
fn triple(a: &mut CodeAssembler) -> Result<(), IcedError> {
    a.mov(edx, dword_ptr(esp + 8))?;
    a.imul_3(edx, edx, 3)?;
    a.cmp(ecx, 3)
}

/// The block computes `edx`; the arms read it, the out-of-range path does not.
#[test]
fn a_value_only_the_arms_read_is_computed() {
    let pe = table_pe(
        triple,
        |a| {
            a.lea(edx, dword_ptr(edx * 4 + 7))?;
            jump(a)
        },
        &[|a| a.xor(edx, edx), |a| a.lea(edx, dword_ptr(edx + edx * 8)), |a| a.add(edx, 5)],
        |a| a.mov(eax, edx),
        &[1, 2, 1, 2],
    );
    check("arms", &pe, 32, true, |x, y| {
        let e = y.wrapping_mul(12).wrapping_add(7);
        match x {
            0 | 2 => e.wrapping_mul(9),
            1 | 3 => e.wrapping_add(5),
            _ => 0,
        }
    });
}

/// The block changes `edx`, and the out-of-range path reads the old one.
#[test]
fn a_value_both_paths_read_is_not_the_old_one() {
    let pe = table_pe(
        triple,
        |a| {
            a.lea(edx, dword_ptr(edx * 4 + 7))?;
            jump(a)
        },
        &[|a| a.mov(eax, 3u32), |a| a.mov(eax, 5u32), |a| a.lea(eax, dword_ptr(edx + edx * 8))],
        |a| a.add(eax, edx),
        &[1, 2, 1, 2],
    );
    check("both", &pe, 32, false, |x, y| {
        let d = y.wrapping_mul(3);
        let e = d.wrapping_mul(4).wrapping_add(7);
        match x {
            0 | 2 => e.wrapping_add(5),
            1 | 3 => e.wrapping_mul(10),
            _ => d.wrapping_add(3),
        }
    });
}

/// A slot leads to the default block, whose `edx` is a copy made in the
/// table's block or, out of range, the head's.
#[test]
fn the_out_of_range_path_keeps_the_heads_value() {
    let pe = table_pe(
        |a| {
            a.mov(eax, dword_ptr(esp + 8))?;
            a.lea(eax, dword_ptr(eax + eax * 4))?;
            triple(a)
        },
        |a| {
            a.mov(edx, eax)?;
            jump(a)
        },
        &[|a| a.lea(eax, dword_ptr(eax + edx * 8)), |a| a.add(eax, 5), |a| a.add(eax, 9)],
        |a| a.add(eax, 1),
        &[1, 2, 0, 1],
    );
    check("default", &pe, 32, false, |x, y| {
        let five = y.wrapping_mul(5);
        match x {
            0 | 3 => five.wrapping_add(6),
            1 => five.wrapping_add(10),
            2 => five.wrapping_mul(9).wrapping_add(1),
            _ => five.wrapping_add(y.wrapping_mul(24)).wrapping_add(1),
        }
    });
}

/// `lea eax, [ecx-1]; cmp eax, 3`: C selects on `ecx`, which the block
/// changes after the check.
#[test]
fn the_selector_is_read_before_the_block_changes_it() {
    let pe = table_pe(
        |a| {
            a.mov(edx, dword_ptr(esp + 8))?;
            a.and(ecx, 15)?;
            a.lea(eax, dword_ptr(ecx - 1))?;
            a.cmp(eax, 3)
        },
        |a| {
            a.mov(ecx, edx)?;
            a.jmp(dword_ptr(eax * 4 + (ENTRY32 + TABLE) as i32))
        },
        &[
            |a| a.lea(eax, dword_ptr(edx + 3)),
            |a| a.lea(eax, dword_ptr(edx + 5)),
            |a| a.lea(eax, dword_ptr(edx + edx * 8)),
        ],
        |a| a.add(eax, ecx),
        &[1, 2, 0, 1],
    );
    check("selector", &pe, 32, false, |x, y| match x & 15 {
        1 | 4 => y.wrapping_mul(2).wrapping_add(5),
        2 => y.wrapping_mul(10),
        3 => y.wrapping_mul(2).wrapping_add(3),
        c => y.wrapping_add(3).wrapping_add(c),
    });
}

/// The same, changed by the head itself between the subtraction and the jump.
#[test]
fn the_selector_is_read_before_the_head_changes_it() {
    let pe = table_pe(
        |a| {
            a.mov(edx, dword_ptr(esp + 8))?;
            a.and(ecx, 15)?;
            a.lea(eax, dword_ptr(ecx - 1))?;
            a.lea(ecx, dword_ptr(ecx + edx * 2))?;
            a.cmp(eax, 3)
        },
        |a| a.jmp(dword_ptr(eax * 4 + (ENTRY32 + TABLE) as i32)),
        &[
            |a| a.lea(eax, dword_ptr(edx + 3)),
            |a| a.lea(eax, dword_ptr(edx + 5)),
            |a| a.lea(ecx, dword_ptr(ecx + ecx * 8)),
        ],
        |a| a.add(eax, ecx),
        &[1, 2, 0, 1],
    );
    check("head", &pe, 32, true, |x, y| {
        let s = x & 15;
        let c = s.wrapping_add(y.wrapping_mul(2));
        match s {
            1 | 4 => y.wrapping_add(5).wrapping_add(c),
            2 => c.wrapping_mul(9).wrapping_add(1),
            _ => y.wrapping_add(3).wrapping_add(c),
        }
    });
}

/// The block stores to memory: the arms run after it, the out-of-range path
/// without it.
#[test]
fn a_store_in_the_block_is_not_dropped() {
    let pe = table_pe(
        |a| {
            a.mov(edx, dword_ptr(esp + 8))?;
            a.cmp(ecx, 3)
        },
        |a| {
            a.mov(dword_ptr(DATA as i32 + 64), edx)?;
            jump(a)
        },
        &[|a| a.mov(eax, 3u32), |a| a.mov(eax, 5u32), |a| a.mov(eax, 9u32)],
        |a| a.add(eax, edx),
        &[1, 2, 0, 1],
    );
    check("store", &pe, 32, false, |x, y| {
        y.wrapping_add(match x {
            0 | 3 => 5,
            1 => 9,
            _ => 3,
        })
    });
}

/// x64: the selector's register is free once the slot is loaded, and the
/// block reuses it for a value the arms read.
#[test]
fn the_selectors_register_reused_by_the_block_selects_no_arm() {
    let mut a = CodeAssembler::new(64).unwrap();
    let mut arms: Vec<CodeLabel> = (0..4).map(|_| a.create_label()).collect();
    // `lea r8, [__ImageBase]`: the assembler takes no address outside.
    let mut image_base = vec![0x4C, 0x8D, 0x05];
    image_base.extend((-(pe_fixture::TEXT_RVA as i32) - 7).to_le_bytes());
    a.db(&image_base).unwrap();
    a.and(ecx, 15).unwrap();
    a.cmp(ecx, 3).unwrap();
    a.ja(arms[0]).unwrap();
    a.mov(eax, dword_ptr(r8 + rcx * 4 + pe_fixture::TEXT_RVA as i32 + TABLE as i32)).unwrap();
    a.add(rax, r8).unwrap();
    a.lea(ecx, dword_ptr(rdx + rdx * 2)).unwrap();
    a.jmp(rax).unwrap();
    for (i, add) in [3, 5, 9].into_iter().enumerate() {
        a.set_label(&mut arms[i]).unwrap();
        a.lea(eax, dword_ptr(rdx + add)).unwrap();
        a.jmp(arms[3]).unwrap();
    }
    a.set_label(&mut arms[3]).unwrap();
    a.add(eax, ecx).unwrap();
    a.ret().unwrap();
    let done = a
        .assemble_options(ENTRY, iced_x86::BlockEncoderOptions::RETURN_NEW_INSTRUCTION_OFFSETS)
        .unwrap();
    let mut text = done.inner.code_buffer.clone();
    text.resize(TABLE as usize, 0xCC);
    for s in [1, 2, 1, 2] {
        text.extend(
            ((done.label_ip(&arms[s]).unwrap() - pe_fixture::PREFERRED_BASE_64) as u32)
                .to_le_bytes(),
        );
    }
    let begin_rva = pe_fixture::TEXT_RVA;
    let body = pe_fixture::RuntimeFunction { begin_rva, end_rva: begin_rva + TABLE as u32 };
    let pe = pe_fixture::x64().with_text(text).with_pdata(vec![body]).build();
    check("x64", &pe, 64, false, |x, y| {
        y.wrapping_mul(4).wrapping_add(match x & 15 {
            0 | 2 => 5,
            1 | 3 => 9,
            _ => return y.wrapping_add(3).wrapping_add(x & 15),
        })
    });
}
