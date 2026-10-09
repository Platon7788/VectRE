//! Portable emitted C parameters are not the original function's calling ABI.
use super::*;
use vect_decomp::{ParamLoc, Signature};

/// Map the original x86 input locations to cdecl parameters of emitted C.
/// Original execution still receives the unmodified seed; GPR initialization
/// and DATA for the C execution are unchanged. Unsupported forms are errors.
pub fn run_coff_signature(
    image: &CoffImage,
    entry: u64,
    bits: u32,
    seed: &State,
    signature: &Signature,
) -> Result<(u64, Vec<u8>), String> {
    if bits != 32 {
        return run_coff(image, entry, bits, seed);
    }
    let args = physical_args(signature, seed)?;
    run_mapped_args(&image.sections, entry, bits, seed, Some(&args))
}

/// The same physical adapter with original PE globals mapped alongside COFF.
pub fn run_coff_signature_with_pe(
    image: &CoffImage,
    entry: u64,
    bits: u32,
    seed: &State,
    signature: &Signature,
    pe: &[u8],
) -> Result<(u64, Vec<u8>), String> {
    let original = Image::open(pe).map_err(|e| e.to_string())?;
    let mut sections = image.sections.clone();
    sections.extend(pe_sections(&original)?);
    let args = (bits == 32).then(|| physical_args(signature, seed)).transpose()?;
    run_mapped_args(&sections, entry, bits, seed, args.as_deref())
}

fn physical_args(signature: &Signature, seed: &State) -> Result<Vec<u32>, String> {
    let original_stack = [seed.gp[1], seed.gp[2], seed.gp[8], seed.gp[9]];
    let mut args = Vec::new();
    for p in &signature.params {
        if p.size == 0 || p.size > 8 {
            return Err(format!("x86 C adapter: unsupported parameter width {}", p.size));
        }
        match p.loc {
            ParamLoc::Reg(r) if p.size <= 4 && r.offset % 8 == 0 && r.offset / 8 < 16 => {
                args.push(seed.gp[(r.offset / 8) as usize] as u32);
            }
            ParamLoc::Stack { offset }
                if offset >= 4 && offset % 4 == 0 && offset + i64::from(p.size) < 0x800 =>
            {
                // Four original arguments are seeded; the rest of the mapped
                // stack is zero. A wide cdecl parameter occupies two words.
                let index = ((offset - 4) / 4) as usize;
                for word in 0..usize::from(p.size).div_ceil(4) {
                    args.push(original_stack.get(index + word).copied().unwrap_or(0) as u32);
                }
            }
            loc => return Err(format!("x86 C adapter: unsupported location {loc:?}")),
        }
    }
    Ok(args)
}

#[cfg(test)]
mod tests {
    use super::*;
    use vect_decomp::{Confidence, Param, ValueKind};

    #[test]
    fn physical_adapter_matches_machine_stack_input_and_rejects_flat_ordinal() {
        if find_msvc(32).is_none() {
            vect_image::test_input::missing(format_args!("physical adapter needs MSVC x86"));
            return;
        }
        let mut sig = Signature::bottom(&vect_decomp::Abi::for_bits(32));
        for (index, loc) in [
            ParamLoc::Reg(vect_ir::Varnode::reg(8, 4)),
            ParamLoc::Reg(vect_ir::Varnode::reg(16, 4)),
            ParamLoc::Stack { offset: 4 },
        ]
        .into_iter()
        .enumerate()
        {
            sig.params.push(Param {
                index,
                loc,
                kind: ValueKind::Int,
                size: 4,
                confidence: Confidence::Confirmed,
            });
        }
        let src = "unsigned int probe(unsigned int a0, unsigned int a1, unsigned int a2) { return a2 + 5; }";
        let coff = load_coff(&compile_od(src, 32).unwrap()).unwrap();
        let entry = coff.symbol("probe").unwrap();
        let mut flat_mismatches = 0;
        for seed in states::states().iter() {
            // mov eax,[esp+4]; add eax,5; ret. The oracle is also checked
            // against an independent arithmetic result, not just another IR.
            let machine =
                run_text(&[0x8b, 0x44, 0x24, 0x04, 0x83, 0xc0, 0x05, 0xc3], 32, seed).unwrap();
            let expected = (seed.gp[1] as u32).wrapping_add(5);
            assert_eq!(machine.0 as u32, expected);
            let adapted = run_coff_signature(&coff, entry, 32, seed, &sig).unwrap();
            assert_eq!(adapted, machine);
            flat_mismatches += usize::from(run_coff(&coff, entry, 32, seed).unwrap() != machine);
        }
        assert!(flat_mismatches > 0, "flat ordinal adapter must fail this fixture");
    }

    #[test]
    fn register_and_stack_slots_keep_distinct_physical_values() {
        let seed = &states::states()[0];
        let mut signature = Signature::bottom(&vect_decomp::Abi::for_bits(32));
        for (index, loc) in [
            ParamLoc::Reg(vect_ir::Varnode::reg(8, 4)),
            ParamLoc::Reg(vect_ir::Varnode::reg(16, 4)),
            ParamLoc::Stack { offset: 4 },
            ParamLoc::Stack { offset: 12 },
            ParamLoc::Stack { offset: 24 },
        ]
        .into_iter()
        .enumerate()
        {
            signature.params.push(Param {
                index,
                loc,
                kind: ValueKind::Int,
                size: 4,
                confidence: Confidence::Confirmed,
            });
        }
        assert_eq!(
            physical_args(&signature, seed).unwrap(),
            [seed.gp[1] as u32, seed.gp[2] as u32, seed.gp[1] as u32, seed.gp[8] as u32, 0,]
        );
        signature.params[0].size = 8;
        assert!(physical_args(&signature, seed).is_err());
    }
}
