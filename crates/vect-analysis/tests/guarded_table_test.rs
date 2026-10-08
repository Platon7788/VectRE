//! Adjacent tables have no sentinel between them; only a proven guard bounds them.
use iced_x86::code_asm::*;
use std::borrow::Cow;
use vect_analysis::{CodeSource, recover_cfg};
use vect_disasm::{Disassembler, Flow};

const BASE: u64 = 0x401000;
struct Image(Vec<u8>);
impl CodeSource for Image {
    fn bytes_at(&self, addr: u64, len: usize) -> Option<Cow<'_, [u8]>> {
        let off = usize::try_from(addr.checked_sub(BASE)?).ok()?;
        self.0.get(off..off.checked_add(len)?).map(Cow::Borrowed)
    }
    fn is_executable(&self, addr: u64) -> bool {
        (BASE..BASE + self.0.len() as u64).contains(&addr)
    }
}

fn fixture(bypass: u8, narrow: bool, exclusive: bool) -> (Image, u64, Vec<u64>) {
    let mut a = CodeAssembler::new(32).unwrap();
    let mut default = a.create_label();
    let mut admitted = a.create_label();
    if narrow {
        a.cmp(byte_ptr(ebp - 32), 3).unwrap();
    } else {
        a.cmp(dword_ptr(ebp - 32), if exclusive { 4 } else { 3 }).unwrap();
    }
    if exclusive {
        a.jae(default).unwrap();
    } else {
        a.ja(default).unwrap();
    }
    a.set_label(&mut admitted).unwrap();
    a.mov(ecx, dword_ptr(ebp - 32)).unwrap();
    a.jmp(dword_ptr(ecx * 4 + 0x11111111u32)).unwrap();
    a.set_label(&mut default).unwrap();
    if bypass == 1 {
        a.test(edx, edx).unwrap();
        a.jnz(admitted).unwrap();
    }
    if bypass == 2 {
        a.jmp(dword_ptr(edx * 4 + 0x22222222u32)).unwrap();
    }
    a.ret().unwrap();
    for value in [10, 11, 20, 21] {
        a.mov(eax, value).unwrap();
        a.ret().unwrap();
    }
    a.db(&[0; 28]).unwrap(); // Four slots, then two slots of an adjacent table, then zero.
    let mut raw = a.assemble(BASE).unwrap();
    let mut targets: Vec<_> = [10u32, 11, 20, 21]
        .into_iter()
        .map(|v| {
            let mut needle = vec![0xb8];
            needle.extend(v.to_le_bytes());
            BASE + raw.windows(5).position(|w| w == needle).unwrap() as u64
        })
        .collect();
    let table = raw.len() - 28;
    let disp = raw.windows(4).position(|w| w == 0x11111111u32.to_le_bytes()).unwrap();
    raw[disp..disp + 4].copy_from_slice(&((BASE + table as u64) as u32).to_le_bytes());
    for (slot, target) in [0, 1, 0, 1, 2, 3].into_iter().enumerate() {
        raw[table + slot * 4..table + slot * 4 + 4]
            .copy_from_slice(&(targets[target] as u32).to_le_bytes());
    }
    if bypass == 2 {
        let disp = raw.windows(4).position(|w| w == 0x22222222u32.to_le_bytes()).unwrap();
        raw[disp..disp + 4].copy_from_slice(&((BASE + table as u64 + 16) as u32).to_le_bytes());
        let admitted = BASE + raw.windows(3).position(|w| w == [0x8b, 0x4d, 0xe0]).unwrap() as u64;
        raw[table + 16..table + 20].copy_from_slice(&(admitted as u32).to_le_bytes());
        targets[2] = admitted;
    }
    let dis = Disassembler::new(32).unwrap();
    let mut ip = BASE;
    let jump = loop {
        let i = dis.decode_at(&raw[(ip - BASE) as usize..], ip);
        if i.flow == Flow::IndirectJump {
            break ip;
        }
        ip = i.next_addr();
    };
    (Image(raw), jump, targets)
}

fn check(bypass: u8, narrow: bool, exclusive: bool, count: usize) {
    let (code, jump, targets) = fixture(bypass, narrow, exclusive);
    let cfg = recover_cfg(&code, &Disassembler::new(32).unwrap(), BASE, None);
    let (_, block) = cfg.blocks().find(|(_, b)| b.start <= jump && jump < b.end).unwrap();
    let mut actual: Vec<_> = block.succs.iter().map(|&s| cfg.block(s).start).collect();
    actual.sort_unstable();
    let mut expected = targets[..count].to_vec();
    expected.sort_unstable();
    assert_eq!(actual, expected);
}

#[test]
fn unsigned_inclusive_guard_excludes_the_neighbor_table() {
    check(0, false, false, 2);
}
#[test]
fn unsigned_exclusive_guard_excludes_the_neighbor_table() {
    check(0, false, true, 2);
}
#[test]
fn a_later_discovered_bypass_invalidates_the_cached_guard() {
    check(1, false, false, 4);
}
#[test]
fn a_byte_comparison_does_not_bound_a_dword_index() {
    check(0, true, false, 4);
}

#[test]
fn a_proven_guard_does_not_read_slots_of_the_neighbor_table() {
    struct Recording {
        image: Image,
        reads: std::cell::RefCell<Vec<(u64, usize)>>,
    }
    impl CodeSource for Recording {
        fn bytes_at(&self, addr: u64, len: usize) -> Option<Cow<'_, [u8]>> {
            self.reads.borrow_mut().push((addr, len));
            self.image.bytes_at(addr, len)
        }
        fn is_executable(&self, addr: u64) -> bool {
            self.image.is_executable(addr)
        }
    }
    let (image, _, _) = fixture(0, false, false);
    let table = BASE + image.0.len() as u64 - 28;
    let source = Recording { image, reads: Default::default() };
    recover_cfg(&source, &Disassembler::new(32).unwrap(), BASE, None);
    let reads = source.reads.borrow();
    assert!(reads.iter().any(|&(addr, len)| addr == table && len == 4));
    assert!(reads.iter().all(|&(addr, _)| addr < table + 16), "overread: {reads:x?}");
}

#[test]
fn an_indirect_table_entry_also_invalidates_the_cached_guard() {
    check(2, false, false, 4);
}
