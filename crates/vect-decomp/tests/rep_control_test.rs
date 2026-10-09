//! SSA continuations retain block identity through High and structuring.
mod common;
use common::{budget, build};
use iced_x86::code_asm::*;
use vect_analysis::oracle2::{FUEL, seed_machine};
use vect_decomp::{Abi, Frame, Signature, build_high, build_structure, eval_high, eval_structure};
use vect_ir::Varnode;
use vect_vir_interp::states::states;

#[test]
fn rep_exits_preserve_return_and_memory_through_high_and_structure() {
    for bits in [32, 64] {
        for op in [0xa4, 0xaa, 0xac, 0xae, 0xa6] {
            for prefix in [0xf2, 0xf3] {
                for count in [0, 1, 3] {
                    for backward in [false, true] {
                        let ssa = build(bits, |a| {
                            if backward {
                                a.std()?;
                            } else {
                                a.cld()?;
                            }
                            a.mov(ecx, count)?;
                            if bits == 64 {
                                a.lea(rsi, ptr(rsp + 0x100))?;
                                a.lea(rdi, ptr(rsp + 0x200))?;
                            } else {
                                a.lea(esi, ptr(esp + 0x100))?;
                                a.lea(edi, ptr(esp + 0x200))?;
                            }
                            a.db(&[prefix, op])?;
                            a.mov(eax, esi)?;
                            a.xor(eax, edi)?;
                            a.add(eax, ecx)?;
                            a.ret()
                        });
                        let abi = Abi::for_bits(bits);
                        let high = build_high(
                            &ssa,
                            &Frame::empty(),
                            &abi,
                            &Signature::bottom(&abi),
                            &[],
                            budget(),
                        );
                        assert!(high.done, "{:?}", high.diagnostics);
                        let tree = build_structure(&high.value, None, None, budget());
                        assert!(tree.done, "{:?}", tree.diagnostics);
                        for (i, st) in states().iter().enumerate() {
                            let mut s = seed_machine(st, bits, None);
                            let mut h = seed_machine(st, bits, None);
                            let mut t = seed_machine(st, bits, None);
                            let ssa_stop = s.run_ssa(&ssa, ssa.entry_addr, ssa.end, FUEL).unwrap();
                            let hs =
                                eval_high(&mut h, &high.value, ssa.entry_addr, ssa.end).unwrap();
                            let ts = eval_structure(
                                &mut t,
                                &tree.value,
                                &high.value,
                                ssa.entry_addr,
                                ssa.end,
                            )
                            .unwrap();
                            let context = format!(
                                "bits={bits} op={op:x} prefix={prefix:x} count={count} DF={backward} state={i}"
                            );
                            assert_eq!(ssa_stop, hs, "High stop: {context}");
                            assert_eq!(ssa_stop, ts, "structure stop: {context}");
                            assert_eq!(
                                s.read(&Varnode::reg(0, 4)),
                                h.read(&Varnode::reg(0, 4)),
                                "High EAX: {context}"
                            );
                            assert_eq!(
                                s.read(&Varnode::reg(0, 4)),
                                t.read(&Varnode::reg(0, 4)),
                                "structure EAX: {context}"
                            );
                            assert_eq!(s.overlay(), h.overlay(), "High memory: {context}");
                            assert_eq!(s.overlay(), t.overlay(), "structure memory: {context}");
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn a_rep_at_function_entry_uses_the_synthetic_entry_then_the_real_loop_head() {
    for bits in [32, 64] {
        let ssa = build(bits, |a| {
            a.rep().movsb()?;
            a.mov(eax, esi)?;
            a.xor(eax, edi)?;
            a.add(eax, ecx)?;
            a.ret()
        });
        assert!(ssa.synthetic_entry);
        let abi = Abi::for_bits(bits);
        let high = build_high(&ssa, &Frame::empty(), &abi, &Signature::bottom(&abi), &[], budget());
        assert!(high.done, "{:?}", high.diagnostics);
        let tree = build_structure(&high.value, None, None, budget());
        assert!(tree.done, "{:?}", tree.diagnostics);
        for count in [0, 1, 3] {
            let mut initial = states()[0].clone();
            initial.gp[1] = count;
            initial.gp[6] = vect_vir_interp::states::DATA + 0x100;
            initial.gp[7] = vect_vir_interp::states::DATA + 0x200;
            let mut s = seed_machine(&initial, bits, None);
            let mut h = seed_machine(&initial, bits, None);
            let mut t = seed_machine(&initial, bits, None);
            let expected = s.run_ssa(&ssa, ssa.entry_addr, ssa.end, FUEL).unwrap();
            assert_eq!(expected, eval_high(&mut h, &high.value, ssa.entry_addr, ssa.end).unwrap());
            assert_eq!(
                expected,
                eval_structure(&mut t, &tree.value, &high.value, ssa.entry_addr, ssa.end).unwrap()
            );
            assert_eq!(s.read(&Varnode::reg(0, 4)), h.read(&Varnode::reg(0, 4)));
            assert_eq!(s.read(&Varnode::reg(0, 4)), t.read(&Varnode::reg(0, 4)));
            assert_eq!(s.overlay(), h.overlay());
            assert_eq!(s.overlay(), t.overlay());
        }
    }
}
