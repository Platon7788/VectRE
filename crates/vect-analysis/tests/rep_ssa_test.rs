//! REP has an exit before its register writes, not just a loop back edge.
mod oracle2;

use iced_x86::code_asm::*;
use oracle2::{Agreement, Oracle2};
use vect_analysis::run_passes;
use vect_ir::SsaFunc;

fn unchanged(_: &mut SsaFunc) {}
fn optimized(f: &mut SsaFunc) {
    run_passes(f);
    f.validate().expect("valid optimized SSA");
}

#[test]
fn rep_registers_and_flags_reach_the_successor_on_every_exit() {
    for bits in [32, 64] {
        for opcode in [0xa4, 0xa5, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf, 0xa6, 0xa7] {
            let widths: &[u16] = if opcode & 1 == 0 {
                &[1]
            } else if bits == 64 {
                &[2, 4, 8]
            } else {
                &[2, 4]
            };
            for &width in widths {
                for prefix in [0xf2, 0xf3] {
                    for count in [0, 1, 3] {
                        for backward in [false, true] {
                            for passes in [unchanged as fn(&mut SsaFunc), optimized] {
                                let result = Oracle2::new(bits).check(|a| {
                                    if backward { a.std()?; } else { a.cld()?; }
                                    a.mov(ecx, count)?;
                                    if bits == 64 {
                                        a.lea(rsi, ptr(rsp + 0x100))?;
                                        a.lea(rdi, ptr(rsp + 0x200))?;
                                    } else {
                                        a.lea(esi, ptr(esp + 0x100))?;
                                        a.lea(edi, ptr(esp + 0x200))?;
                                    }
                                    let mut bytes = vec![prefix];
                                    if width == 2 { bytes.push(0x66); }
                                    if width == 8 { bytes.push(0x48); }
                                    bytes.push(opcode);
                                    a.db(&bytes)?;
                                    // Observe both pointers, the count and comparison flags AFTER REP.
                                    a.setz(bl)?;
                                    a.setc(bh)?;
                                    if bits == 64 {
                                        a.mov(rax, rsi)?;
                                        a.xor(rax, rdi)?;
                                        a.add(rax, rcx)?;
                                    } else {
                                        a.mov(eax, esi)?;
                                        a.xor(eax, edi)?;
                                        a.add(eax, ecx)?;
                                    }
                                    a.ret()
                                }, passes).unwrap_or_else(|d| panic!("bits={bits} op={opcode:x} width={width} prefix={prefix:x} count={count} DF={backward}: {d}"));
                                assert!(
                                    result.iter().all(|a| matches!(a, Agreement::Same(_))),
                                    "execution must complete: {result:?}"
                                );
                            }
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn zero_count_rep_does_not_access_unmapped_memory() {
    for bits in [32, 64] {
        for passes in [unchanged as fn(&mut SsaFunc), optimized] {
            let result = Oracle2::new(bits)
                .check(
                    |a| {
                        a.mov(ecx, 0)?;
                        a.mov(esi, 0xdead_0000u32)?;
                        a.mov(edi, 0xbeef_0000u32)?;
                        a.rep().movsb()?;
                        if bits == 64 {
                            a.mov(rax, rsi)?;
                        } else {
                            a.mov(eax, esi)?;
                        }
                        a.ret()
                    },
                    passes,
                )
                .unwrap_or_else(|d| panic!("bits={bits}: {d}"));
            assert!(result.iter().all(|a| matches!(a, Agreement::Same(_))));
        }
    }
}
