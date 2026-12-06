//! Owned x64 fixtures for H1 structure analysis. The returned PE is just data.
use iced_x86::{IcedError, code_asm::*};

use super::hostile_pe::{TEXT_RVA, pe};

const ENTRY: u64 = 0x1_4000_0000 + TEXT_RVA as u64;
const MAX_N: u32 = 10_000;
pub const LOOP_DEPTH: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Topology {
    Diamonds,
    ConditionalChain,
    NestedLoops,
    FrameAddresses,
}

impl Topology {
    pub const ALL: [Self; 4] =
        [Self::Diamonds, Self::ConditionalChain, Self::NestedLoops, Self::FrameAddresses];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Diamonds => "diamonds",
            Self::ConditionalChain => "conditional-chain",
            Self::NestedLoops => "nested-loops",
            Self::FrameAddresses => "frame-addresses",
        }
    }

    pub fn build(self, n: u32) -> Vec<u8> {
        assert!(n <= MAX_N, "H1 fixture exceeds its {MAX_N} element limit");
        let mut a = CodeAssembler::new(64).expect("x64 assembler");
        match self {
            Self::Diamonds => diamonds(&mut a, n),
            Self::ConditionalChain => conditional_chain(&mut a, n),
            Self::NestedLoops => nested_loops(&mut a, n),
            Self::FrameAddresses => frame_addresses(&mut a, n),
        }
        .expect("owned H1 fixture instructions");
        let text = a.assemble(ENTRY).expect("owned H1 fixture labels");
        pe(true, &text, 0)
    }
}

fn diamonds(a: &mut CodeAssembler, n: u32) -> Result<(), IcedError> {
    a.xor(eax, eax)?;
    for _ in 0..n {
        let mut otherwise = a.create_label();
        let mut join = a.create_label();
        a.test(ecx, ecx)?;
        a.je(otherwise)?;
        a.add(eax, 1)?;
        a.jmp(join)?;
        a.set_label(&mut otherwise)?;
        a.xor(eax, 2)?;
        a.set_label(&mut join)?;
        // Both arms have rejoined before the next test of the input-derived value.
        a.inc(ecx)?;
    }
    a.ret()
}

fn conditional_chain(a: &mut CodeAssembler, n: u32) -> Result<(), IcedError> {
    let mut exit = a.create_label();
    a.xor(eax, eax)?;
    for i in 0..n {
        a.cmp(ecx, i)?;
        a.je(exit)?;
        a.inc(eax)?;
    }
    a.set_label(&mut exit)?;
    a.ret()
}

fn nested_loops(a: &mut CodeAssembler, n: u32) -> Result<(), IcedError> {
    // All four counters are Win64 volatile; ECX is left as the input.
    let counters = [edx, r8d, r9d, r10d];
    a.xor(eax, eax)?;
    let mut left = n as usize;
    while left != 0 {
        let depth = left.min(LOOP_DEPTH);
        counted(a, &counters[..depth])?;
        left -= depth;
    }
    a.ret()
}

fn counted(a: &mut CodeAssembler, counters: &[AsmRegister32]) -> Result<(), IcedError> {
    let Some((&count, inner)) = counters.split_first() else {
        return a.add(eax, ecx);
    };
    let mut body = a.create_label();
    a.mov(count, 2)?;
    a.set_label(&mut body)?;
    // Initialization of each inner counter is inside its parent's backedge.
    counted(a, inner)?;
    a.add(eax, count)?;
    a.dec(count)?;
    a.jnz(body)
}

fn frame_addresses(a: &mut CodeAssembler, n: u32) -> Result<(), IcedError> {
    const PAGE: i32 = 4096;
    const SHADOW: i32 = 32;
    const SLOT: i32 = 8;
    let n = n as i32;
    let bytes = SHADOW + SLOT * n;
    // At Win64 callee entry RSP is 8 mod 16. The outgoing shadow area
    // is reserved and the call site's RSP is 0 mod 16 after allocation.
    let frame = ((bytes + 15) & !15) + 8;
    let mut remaining = frame;
    while remaining > PAGE {
        // Touch each page before stepping to the next page of the allocation.
        a.sub(rsp, PAGE)?;
        a.mov(dword_ptr(rsp), 0)?;
        remaining -= PAGE;
    }
    a.sub(rsp, remaining)?;
    a.xor(eax, eax)?;
    let mut leaf = a.create_label();
    for i in 0..n {
        let off = SHADOW + SLOT * i;
        a.mov(dword_ptr(rsp + off), i + 1)?;
        a.lea(rcx, ptr(rsp + off))?;
        a.call(leaf)?;
    }
    a.add(rsp, frame)?;
    a.ret()?;
    a.set_label(&mut leaf)?;
    a.mov(eax, dword_ptr(rcx))?;
    a.ret()
}
