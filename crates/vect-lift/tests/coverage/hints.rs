use super::*;

/// Подсказки: принимаются, как `nop`, и не дают ни одной операции.
pub(super) fn hints(bits: u32) -> Vec<(&'static str, Vec<u8>)> {
    let mut out = Vec::new();
    let mut add = |name: &'static str, f: &dyn Fn(&mut CodeAssembler) -> Result<(), IcedError>| {
        let mut a = CodeAssembler::new(bits).expect("assembler");
        f(&mut a).expect(name);
        out.push((name, a.assemble(0x1000).expect("encodes")));
    };
    if bits == 64 {
        add("prefetchw", &|a| a.prefetchw(byte_ptr(rax)));
        add("prefetcht0", &|a| a.prefetcht0(byte_ptr(rax)));
        add("prefetcht1", &|a| a.prefetcht1(byte_ptr(rax)));
        add("prefetcht2", &|a| a.prefetcht2(byte_ptr(rax)));
        add("prefetchnta", &|a| a.prefetchnta(byte_ptr(rax)));
    } else {
        add("prefetchw", &|a| a.prefetchw(byte_ptr(eax)));
        add("prefetcht0", &|a| a.prefetcht0(byte_ptr(eax)));
        add("prefetcht1", &|a| a.prefetcht1(byte_ptr(eax)));
        add("prefetcht2", &|a| a.prefetcht2(byte_ptr(eax)));
        add("prefetchnta", &|a| a.prefetchnta(byte_ptr(eax)));
    }
    add("pause", &|a| a.pause());
    add("lfence", &|a| a.lfence());
    add("mfence", &|a| a.mfence());
    add("sfence", &|a| a.sfence());
    add("endbr64", &|a| a.endbr64());
    add("endbr32", &|a| a.endbr32());
    out
}
