//! Export exact generated code and every stage for independent compiler/emulator witnesses.
mod common;
use common::{Slice, budget, origin};
use iced_x86::code_asm::*;
use vect_analysis::{build_ssa, lift_function, recover_cfg, run_passes};
use vect_decomp::abi::RCX;
use vect_decomp::{
    Abi, Confidence, Param, ParamLoc, Return, Signature, ValueKind, analyze_frame, build_high,
    build_structure, emit_c, infer,
};
use vect_disasm::Disassembler;
use vect_lift::x86::X86Lifter;

fn assemble(a: &mut CodeAssembler, bits: u32, name: &str) -> Result<(), IcedError> {
    if name.starts_with("zero_") {
        let width: u16 = name.rsplit('_').next().unwrap().parse().unwrap();
        match (name.contains("sub"), width) {
            (false, 1) => a.xor(al, al)?,
            (true, 1) => a.sub(al, al)?,
            (false, 2) => a.xor(ax, ax)?,
            (true, 2) => a.sub(ax, ax)?,
            (false, 4) => a.xor(eax, eax)?,
            (true, 4) => a.sub(eax, eax)?,
            (false, 8) => a.xor(rax, rax)?,
            (true, 8) => a.sub(rax, rax)?,
            _ => unreachable!(),
        }
        if width == 1 {
            a.movzx(eax, al)?;
        }
        if width == 2 {
            a.movzx(eax, ax)?;
        }
        return a.ret();
    }
    if name == "fs" || name == "gs" {
        if bits == 32 {
            a.mov(eax, if name == "fs" { dword_ptr(0x30).fs() } else { dword_ptr(0x30).gs() })?;
        } else {
            a.mov(rax, if name == "fs" { qword_ptr(0x60).fs() } else { qword_ptr(0x60).gs() })?;
        }
        return a.ret();
    }
    if name == "truncate" {
        a.mov(rax, rcx)?;
        a.mov(eax, eax)?;
        a.movzx(eax, byte_ptr(rax))?;
        return a.ret();
    }
    let mut top = a.create_label();
    let mut end = a.create_label();
    if name == "home" {
        if bits == 64 {
            a.sub(rsp, 40)?;
            a.mov(qword_ptr(rsp + 48), rcx)?;
        } else {
            a.sub(esp, 8)?;
            a.mov(dword_ptr(esp + 12), ecx)?;
        }
    }
    a.xor(eax, eax)?;
    a.set_label(&mut top)?;
    if name == "home" {
        if bits == 64 {
            a.mov(rcx, qword_ptr(rsp + 48))?;
        } else {
            a.mov(ecx, dword_ptr(esp + 12))?;
        }
    }
    if bits == 64 {
        a.movzx(edx, byte_ptr(rcx))?;
    } else {
        a.movzx(edx, byte_ptr(ecx))?;
    }
    a.test(edx, edx)?;
    a.je(end)?;
    if name == "branch" {
        let mut skip = a.create_label();
        a.test(dl, 1)?;
        a.je(skip)?;
        a.add(eax, edx)?;
        a.set_label(&mut skip)?;
    } else {
        a.add(eax, edx)?;
    }
    if bits == 64 {
        a.inc(rcx)?;
    } else {
        a.inc(ecx)?;
    }
    if name == "home" {
        if bits == 64 {
            a.mov(qword_ptr(rsp + 48), rcx)?;
        } else {
            a.mov(dword_ptr(esp + 12), ecx)?;
        }
    }
    a.jmp(top)?;
    a.set_label(&mut end)?;
    if name == "home" {
        if bits == 64 {
            a.add(rsp, 40)?;
        } else {
            a.add(esp, 8)?;
        }
    }
    a.ret()
}

#[test]
fn pointers_loops_branches_homes_and_environment_export_all_stages() {
    for bits in [32, 64] {
        for name in [
            "loop",
            "branch",
            "home",
            "fs",
            "gs",
            "truncate",
            "zero_xor_1",
            "zero_xor_2",
            "zero_xor_4",
            "zero_xor_8",
            "zero_sub_1",
            "zero_sub_2",
            "zero_sub_4",
            "zero_sub_8",
        ] {
            if bits == 32 && (name == "truncate" || name.ends_with("_8")) {
                continue;
            }
            let mut a = CodeAssembler::new(bits).unwrap();
            assemble(&mut a, bits, name).unwrap();
            let bytes = a.assemble(origin(bits)).unwrap();
            let code = Slice { base: origin(bits), bytes };
            let dis = Disassembler::new(bits).unwrap();
            let cfg = recover_cfg(&code, &dis, code.base, None);
            let lifter = X86Lifter::new(bits);
            let low = lift_function(&code, &dis, &cfg, &lifter);
            assert!(low.is_complete(), "{bits} {name}: {:?}", low.refused);
            let mut ssa = build_ssa(&low, &cfg, &lifter.layout()).unwrap();
            run_passes(&mut ssa);
            ssa.validate().unwrap();
            let abi = Abi::for_bits(bits);
            let mut sig = Signature::bottom(&abi);
            let env = name == "fs" || name == "gs";
            if !env && !name.starts_with("zero_") {
                sig.params.push(Param {
                    index: 0,
                    loc: ParamLoc::Reg(RCX),
                    kind: ValueKind::Int,
                    size: abi.ptr,
                    confidence: Confidence::Confirmed,
                });
            }
            sig.ret = Some(Return {
                kind: ValueKind::Int,
                size: if env {
                    abi.ptr
                } else if name.ends_with("_8") {
                    8
                } else {
                    4
                },
                confidence: Confidence::Confirmed,
            });
            let frame = analyze_frame(&ssa, &abi, budget());
            assert!(frame.done, "{bits} {name}: {:?}", frame.diagnostics);
            let high = build_high(&ssa, &frame.value, &abi, &sig, &[], budget());
            assert!(high.done, "{bits} {name}: {:?}", high.diagnostics);
            let structure = build_structure(&high.value, Some(&ssa), None, budget());
            assert!(structure.done, "{bits} {name}: {:?}", structure.diagnostics);
            let raw = emit_c(&high.value, &structure.value, &sig, code.base, bits, None);
            let types = infer(&high.value);
            let typed = emit_c(&high.value, &structure.value, &sig, code.base, bits, Some(&types));
            assert!(raw.diagnostics.is_empty(), "{bits} {name}: {:?}", raw.diagnostics);
            assert!(typed.diagnostics.is_empty(), "{bits} {name}: {:?}", typed.diagnostics);
            let mut witnesses = String::new();
            for (index, mut state) in vect_vir_interp::states::states().into_iter().enumerate() {
                use vect_analysis::oracle2::{Outcome, compare_one, seed_machine};
                use vect_vir_interp::states::DATA;
                state.gp[1] = DATA + if name == "truncate" { 0x1_0000_0000 } else { 0 };
                let len = index.min(31);
                for (i, byte) in state.page[..len].iter_mut().enumerate() {
                    *byte = ((i * 37 + index * 13) % 255 + 1) as u8;
                }
                state.page[len] = 0;
                let expected = if env {
                    let base = if name == "fs" { state.fs_base } else { state.gs_base };
                    let offset = (base - DATA) as usize + if bits == 32 { 0x30 } else { 0x60 };
                    let value = (index as u64).wrapping_mul(0x1234_89AB_CDEF_1357);
                    let width = abi.ptr as usize;
                    state.page[offset..offset + width]
                        .copy_from_slice(&value.to_le_bytes()[..width]);
                    value & if bits == 32 { 0xFFFF_FFFF } else { u64::MAX }
                } else if name.starts_with("zero_") {
                    0
                } else if name == "truncate" {
                    u64::from(state.page[0])
                } else {
                    state.page[..len]
                        .iter()
                        .copied()
                        .filter(|x| name != "branch" || x & 1 != 0)
                        .map(u64::from)
                        .sum()
                };
                let outcome = compare_one(&low, &ssa, bits, &state, None, &Default::default());
                assert!(matches!(outcome, Outcome::Same(_)), "{bits}/{name}/{index}: {outcome:?}");
                let mut machine = seed_machine(&state, bits, None);
                vect_decomp::eval_high(&mut machine, &high.value, low.entry, low.end).unwrap();
                let result = machine
                    .read(&vect_ir::Varnode::reg(
                        0,
                        if env || name.ends_with("_8") { abi.ptr } else { 4 },
                    ))
                    .unwrap();
                assert_eq!(result, expected, "{bits}/{name}/{index}: High/reference");
                use std::fmt::Write as _;
                writeln!(witnesses, "{index}\t{expected:#x}\tLow=SSA\tHigh=reference").unwrap();
            }
            if let Some(root) = std::env::var_os("VECTRE_C_QUALITY_ARTIFACTS") {
                let path =
                    std::path::PathBuf::from(root).join("synthetic").join(format!("{name}-{bits}"));
                std::fs::create_dir_all(&path).unwrap();
                std::fs::write(path.join("original.bin"), &code.bytes).unwrap();
                std::fs::write(path.join("low.txt"), format!("{low:#?}")).unwrap();
                std::fs::write(path.join("ssa.txt"), format!("{ssa:#?}")).unwrap();
                std::fs::write(path.join("high.txt"), format!("{:#?}", high.value)).unwrap();
                std::fs::write(path.join("structure.txt"), format!("{:#?}", structure.value))
                    .unwrap();
                std::fs::write(path.join("signature.txt"), format!("{sig:#?}")).unwrap();
                std::fs::write(path.join("ir-witness.tsv"), witnesses).unwrap();
                std::fs::write(path.join("raw.c"), raw.text).unwrap();
                std::fs::write(path.join("typed.c"), typed.text).unwrap();
            }
        }
    }
}
