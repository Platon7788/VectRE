//! Separate physical-return witness: initialize XMM and inspect actual XMM0.
use super::*;

const XMM: [RemuReg; 16] = [
    RemuReg::XMM0,
    RemuReg::XMM1,
    RemuReg::XMM2,
    RemuReg::XMM3,
    RemuReg::XMM4,
    RemuReg::XMM5,
    RemuReg::XMM6,
    RemuReg::XMM7,
    RemuReg::XMM8,
    RemuReg::XMM9,
    RemuReg::XMM10,
    RemuReg::XMM11,
    RemuReg::XMM12,
    RemuReg::XMM13,
    RemuReg::XMM14,
    RemuReg::XMM15,
];

#[derive(Debug, PartialEq, Eq)]
pub struct Observed {
    pub rax: u64,
    pub xmm0: u128,
    pub data: Vec<u8>,
}

pub fn run_pe(pe: &[u8], entry: u64, seed: &State) -> Result<Observed, String> {
    let image = Image::open(pe).map_err(|e| e.to_string())?;
    if image.bits() != 64 {
        return Err("witness requires x64".into());
    }
    run(&pe_sections(&image)?, entry, seed)
}

pub fn run_coff(image: &CoffImage, entry: u64, seed: &State) -> Result<Observed, String> {
    run(&image.sections, entry, seed)
}

fn run(sections: &[MappedSection], entry: u64, seed: &State) -> Result<Observed, String> {
    let mut engine = Engine::<OwnedMemory>::new(EngineMode::Mode64);
    map_bytes(&mut engine, DATA, &seed.page)?;
    map_bytes(&mut engine, STACK_PAGE, &vec![0; PAGE])?;
    map_bytes(&mut engine, RET_ADDR, &[0; 16])?;
    for section in sections {
        map_bytes(&mut engine, section.va, &section.bytes)?;
    }
    for (i, reg) in GP.iter().enumerate() {
        engine.reg_write(*reg, seed.gp[i]);
    }
    for (i, reg) in XMM.iter().enumerate() {
        engine.xmm_write(*reg, seed.xmm[i]);
    }
    engine.reg_write(RemuReg::RFLAGS, seed.flags | states::IF);
    let rsp = STACK - SHADOW - 8;
    engine.reg_write(RemuReg::RSP, rsp);
    engine.memory.write(rsp, &RET_ADDR.to_le_bytes()).map_err(|e| e.to_string())?;
    map_bytes(&mut engine, PROVIDER, &provider_page(seed, rsp))?;
    let stop = engine
        .emu_start_with_reason(entry, RET_ADDR, 0, FUEL, &mut NoHooks)
        .map_err(|e| e.to_string())?;
    returned_at(&engine, stop, entry).map_err(|e| format!("witness {e}"))?;
    if engine.reg_read(RemuReg::RSP) != rsp + 8 {
        return Err("witness returned with an unbalanced stack".into());
    }
    let mut data = vec![0; PAGE];
    engine.memory.read(DATA, &mut data).map_err(|e| e.to_string())?;
    Ok(Observed { rax: engine.reg_read(RemuReg::RAX), xmm0: engine.xmm_read(RemuReg::XMM0), data })
}
