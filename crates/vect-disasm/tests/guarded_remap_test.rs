//! The shape of a compressed x86 switch is not proof of table contents or
//! control-flow ownership. These byte witnesses test the decoder only.
use vect_disasm::{Disassembler, GuardedRemap};

const A: u64 = 0x407959;
const B: u64 = 0x407980;
const CMP: &[u8] = &[0x83, 0xf8, 0x0e];
const JA: &[u8] = &[0x77, 0x22];
const MAP: &[u8] = &[0x0f, 0xb6, 0x80, 0x54, 0x7b, 0x40, 0];
const JUMP: &[u8] = &[0xff, 0x24, 0x85, 0x48, 0x7b, 0x40, 0];

fn find(bits: u32, at: u64, instructions: &[&[u8]]) -> Option<GuardedRemap> {
    let mut at = at;
    let mut parts = Vec::new();
    for &bytes in instructions {
        parts.push((at, bytes));
        at += bytes.len() as u64;
    }
    Disassembler::new(bits).unwrap().guarded_remapped_jump_table(&parts)
}

#[test]
fn exact_msvc_byte_maps_with_and_without_a_scheduled_push() {
    let a = find(
        32,
        A,
        &[
            &[0x83, 0xf8, 0x14],
            &[0x0f, 0x87, 0xb1, 0x01, 0x00, 0x00],
            &[0x0f, 0xb6, 0x80, 0x30, 0x7b, 0x40, 0],
            &[0x53], // push ebx: requires immutable table storage downstream
            &[0xff, 0x24, 0x85, 0x18, 0x7b, 0x40, 0],
        ],
    );
    assert_eq!(
        a,
        Some(GuardedRemap {
            table: 0x407b18,
            selector_table: 0x407b30,
            selectors: 21,
            guard: 0x40795c,
            fall: 0x407962,
        }),
    );
    assert_eq!(
        find(32, B, &[CMP, JA, MAP, JUMP]),
        Some(GuardedRemap {
            table: 0x407b48,
            selector_table: 0x407b54,
            selectors: 15,
            guard: 0x407983,
            fall: 0x407985,
        }),
    );
    assert_eq!(find(32, B, &[CMP, &[0x73, 0x22], MAP, JUMP]).map(|g| g.selectors), Some(14),);
}

#[test]
fn reg_width_map_width_and_control_flow_must_be_exact() {
    for seq in [
        [&[0x66, 0x83, 0xf8, 0x0e][..], JA, MAP, JUMP], // cmp ax
        [CMP, &[0x7f, 0x22], MAP, JUMP],                // signed jg
        [CMP, &[0x77, 0xfb], MAP, JUMP],                // default loops into cmp
        [CMP, &[0x77, 0x01], MAP, JUMP],                // default enters the map bytes
        [CMP, JA, &[0x0f, 0xbe, 0x80, 0x54, 0x7b, 0x40, 0], JUMP], // movsx
        [CMP, JA, &[0x0f, 0xb6, 0x81, 0x54, 0x7b, 0x40, 0], JUMP], // map through ecx
        [CMP, JA, &[0x3e, 0x0f, 0xb6, 0x80, 0x54, 0x7b, 0x40, 0], JUMP], // DS override
        [CMP, JA, MAP, &[0xff, 0x24, 0x8d, 0x48, 0x7b, 0x40, 0]], // jump through ecx
        [CMP, JA, MAP, &[0xff, 0xa4, 0x85, 0x48, 0x7b, 0x40, 0]], // extra base ebp
    ] {
        assert_eq!(find(32, B, &seq), None, "{seq:x?}");
    }
    assert_eq!(find(64, B, &[CMP, JA, MAP, JUMP]), None);
}

#[test]
fn arbitrary_writes_clobbers_and_other_control_do_not_qualify() {
    for adjacent in [
        &[0x89, 0x1d, 0x48, 0x7b, 0x40, 0][..], // mov [table], ebx
        &[0xb0, 0],                             // mov al, 0
        &[0x58],                                // pop eax
        &[0x66, 0x53],                          // push bx has an override
        &[0xeb, 0],                             // an intervening direct jump
    ] {
        assert_eq!(find(32, B, &[CMP, JA, MAP, adjacent, JUMP]), None);
    }
    assert_eq!(find(32, B, &[CMP, JA, &[0x53], MAP, JUMP]), None);
    let parts = [(B, CMP), (B + 3, JA), (B + 6, MAP), (B + 13, JUMP)];
    assert_eq!(Disassembler::new(32).unwrap().guarded_remapped_jump_table(&parts), None,);
}

#[test]
fn selector_range_cannot_wrap_or_exceed_the_proof_budget() {
    assert_eq!(find(32, B, &[&[0x83, 0xf8, 0xff], JA, MAP, JUMP]), None);
    assert_eq!(find(32, B, &[&[0x3d, 0, 0x10, 0, 0], JA, MAP, JUMP]), None);
    assert_eq!(find(32, B, &[CMP, JA, &[0x0f, 0xb6, 0x80, 0xf8, 0xff, 0xff, 0xff], JUMP]), None,);
    assert_eq!(find(32, B, &[CMP, JA, MAP, &[0xff, 0x24, 0x85, 0xfe, 0xff, 0xff, 0xff]]), None,);
}
