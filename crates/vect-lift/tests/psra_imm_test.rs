//! Legacy SSE2 arithmetic shifts use signed lanes and do not mask the count.

mod oracle;

use iced_x86::code_asm::{xmm2, xmm5, xmm11, xmm13};
use oracle::{Oracle, state};

// Little-endian lanes: [0x80000000, 0x7fffffff, 0xffffff80, 0x01000000].
// In particular, PSRAD 24 is [-128, 127, -1, 1], not an unsigned shift of
// either the four words or their assembled 128-bit register.
const DWORDS: u128 = 0x0100_0000_ffff_ff80_7fff_ffff_8000_0000;
// [0x8000, 0x7fff, 0xff80, 0x0100, 0x0001, 0xffff, 0x4000, 0xc001].
const WORDS: u128 = 0xc001_4000_ffff_0001_0100_ff80_7fff_8000;

fn psra_states(xmm: usize, lanes: u128) -> [state::State; 2] {
    let seeds = state::states();
    // Both cases have distinct nonzero neighboring XMMs. Run with both
    // values of every compared flag and make zeroing DATA observable.
    let mut clear = seeds[0].clone();
    clear.xmm[xmm] = lanes;
    let mut set = clear.clone();
    set.flags = seeds[7].flags;
    set.page.clone_from(&seeds[8].page);
    [clear, set]
}

fn require_psrad(bits: u32) {
    let (dst, index) = if bits == 32 { (xmm2, 2) } else { (xmm13, 13) };
    let mut oracle = Oracle::new(bits);
    for (state, st) in psra_states(index, DWORDS).iter().enumerate() {
        // Start with the actual Lua signed-byte expansion. Then cover
        // identity, both sides of the lane-width boundary, and max imm8.
        for count in [24_u32, 0, 31, 32, 255] {
            oracle.check_on_state(st, |a| a.psrad(dst, count)).unwrap_or_else(|e| {
                panic!("legacy PSRAD xmm, imm8; bits={bits}, count={count}, state={state}: {e:?}")
            });
        }
    }
}

fn require_psraw(bits: u32) {
    let (dst, index) = if bits == 32 { (xmm5, 5) } else { (xmm11, 11) };
    let mut oracle = Oracle::new(bits);
    for (state, st) in psra_states(index, WORDS).iter().enumerate() {
        // Count 32 also distinguishes packed saturation from a scalar
        // 5-bit mask, which would turn this signed shift into an identity.
        for count in [7_u32, 0, 15, 16, 32, 255] {
            oracle.check_on_state(st, |a| a.psraw(dst, count)).unwrap_or_else(|e| {
                panic!("legacy PSRAW xmm, imm8; bits={bits}, count={count}, state={state}: {e:?}")
            });
        }
    }
}

#[test]
fn psrad_imm8_preserves_signed_dword_lanes_in_32_bit_mode() {
    require_psrad(32);
}

#[test]
fn psrad_imm8_preserves_signed_dword_lanes_in_64_bit_mode() {
    require_psrad(64);
}

#[test]
fn psraw_imm8_preserves_signed_word_lanes_in_32_bit_mode() {
    require_psraw(32);
}

#[test]
fn psraw_imm8_preserves_signed_word_lanes_in_64_bit_mode() {
    require_psraw(64);
}
