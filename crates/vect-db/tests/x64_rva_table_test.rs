//! Exact native RVA jump-table certificates for the checked-in MSVC switch fixtures.

use std::{borrow::Cow, path::Path};
use vect_analysis::{CodeSource, recover_cfg};
use vect_db::queries::{Function, cfg};
use vect_db::{Database, ImageInput, open, patch};
use vect_disasm::{Disassembler, Flow};
use vect_image::Image;

fn fixture(opt: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../corpus/build")
        .join(format!("switch-x64-{opt}.exe"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn targets(db: &Database, img: ImageInput, entry: u64, site: u64) -> Option<Vec<u64>> {
    let base = img.parsed(db).base();
    cfg(db, img, Function::new(db, base + entry))
        .complete_indirects()
        .iter()
        .find(|proof| proof.at == base + site)
        .map(|proof| proof.targets.iter().map(|addr| addr - base).collect())
}

#[test]
fn linked_msvc_x64_switch_tables_have_exact_certificates() {
    // Fixture/PDB procedure entry, native jump and independently enumerated
    // targets. The last row uses a byte selector map before the DWORD slots.
    const CASES: &[(&str, u64, u64, &[u64])] = &[
        (
            "Od",
            0x1070,
            0x109a,
            &[0x109c, 0x10a3, 0x10aa, 0x10b1, 0x10b8, 0x10bf, 0x10c6, 0x10cd, 0x10d4, 0x10db],
        ),
        ("Od", 0x1250, 0x127a, &[0x127c, 0x1283, 0x128a, 0x1291]),
        (
            "O2",
            0x1030,
            0x1049,
            &[0x104b, 0x1051, 0x1057, 0x105d, 0x1063, 0x1069, 0x106f, 0x1075, 0x107b, 0x1081],
        ),
        ("O2", 0x1150, 0x1171, &[0x1173, 0x1179, 0x117f, 0x1185]),
    ];
    let mut errors = Vec::new();
    for (opt, entry, site, expected) in CASES {
        let (db, img) = open(&fixture(opt)).unwrap();
        let base = img.parsed(&db).base();
        let flow = cfg(&db, img, Function::new(&db, base + entry));
        let dispatch = flow.block_at(base + site).expect("fixture jump is decoded");
        assert!(!flow.block(dispatch).succs.is_empty(), "old recovery should report hints");
        let actual = targets(&db, img, *entry, *site);
        if actual.as_deref() != Some(*expected) {
            errors.push(format!(
                "switch-x64-{opt} at {site:#x}: expected {expected:x?}; got {actual:x?}"
            ));
        }
    }
    assert!(errors.is_empty(), "{}", errors.join("\n"));
}

#[test]
fn a_warm_compressed_table_certificate_tracks_slot_and_selector_edits() {
    const ENTRY: u64 = 0x1150;
    const JUMP: u64 = 0x1171;
    const SLOT: u64 = 0x118c;
    const SELECTORS: u64 = 0x11b0;
    const STOCK: &[u64] = &[0x1173, 0x1179, 0x117f, 0x1185];

    let bytes = fixture("O2");
    let (mut db, img) = open(&bytes).unwrap();
    let image = img.parsed(&db);
    let base = image.base();
    let original_slot = image.bytes_at(base + SLOT, 4).unwrap().into_owned();
    let next_slot = image.bytes_at(base + SLOT + 4, 4).unwrap().into_owned();
    let original_selectors = image.bytes_at(base + SELECTORS, 2).unwrap().into_owned();
    assert_eq!(original_slot, 0x1173u32.to_le_bytes());
    assert_eq!(next_slot, 0x1179u32.to_le_bytes());
    assert_eq!(original_selectors, [2, 2]);

    // Mutate only analysis overlays in memory, never the input executable.
    // The compressed fixture keeps both ranges on the code page; this checks
    // correct answers through the resident query, not separate-page tracking.
    assert_eq!(targets(&db, img, ENTRY, JUMP).as_deref(), Some(STOCK));
    for (rva, replacement, original, expected) in [
        (SLOT, next_slot.as_slice(), original_slot.as_slice(), &[0x1179, 0x117f, 0x1185][..]),
        (SELECTORS, &[3, 3], original_selectors.as_slice(), &[0x1173, 0x1179, 0x1185][..]),
    ] {
        patch(&mut db, base + rva, replacement).unwrap();
        let warm = targets(&db, img, ENTRY, JUMP);
        assert_eq!(warm.as_deref(), Some(expected), "patched data at {rva:#x}");

        let (mut cold, fresh) = open(&bytes).unwrap();
        patch(&mut cold, base + rva, replacement).unwrap();
        assert_eq!(warm, targets(&cold, fresh, ENTRY, JUMP), "warm/cold data at {rva:#x}");

        patch(&mut db, base + rva, original).unwrap();
        assert_eq!(targets(&db, img, ENTRY, JUMP).as_deref(), Some(STOCK), "restore {rva:#x}");
    }
}

/// A disposable read-only view over an owned image with one negative fact.
/// No file is changed and no guest executes.
struct Control<'a> {
    image: &'a Image,
    patch: Option<(u64, &'a [u8])>,
    unreadable: Option<u64>,
    writable: Option<u64>,
    module: bool,
    foreign_byte: Option<u64>,
}

impl CodeSource for Control<'_> {
    fn bytes_at(&self, addr: u64, len: usize) -> Option<Cow<'_, [u8]>> {
        let end = addr.checked_add(len as u64)?;
        if self.unreadable.is_some_and(|hole| (addr..end).contains(&hole)) {
            return None;
        }
        let bytes = self.image.bytes_at(addr, len)?;
        if let Some((patch, payload)) = self.patch {
            let lo = addr.max(patch);
            let hi = end.min(patch.checked_add(payload.len() as u64)?);
            if lo < hi {
                let mut bytes = bytes.into_owned();
                bytes[(lo - addr) as usize..(hi - addr) as usize]
                    .copy_from_slice(&payload[(lo - patch) as usize..(hi - patch) as usize]);
                return Some(Cow::Owned(bytes));
            }
        }
        Some(bytes)
    }

    fn is_executable(&self, addr: u64) -> bool {
        self.image.is_executable(addr)
    }

    fn is_read_only(&self, addr: u64, len: u64) -> bool {
        addr.checked_add(len)
            .is_some_and(|end| self.writable.is_none_or(|byte| !(addr..end).contains(&byte)))
            && self.image.is_read_only(addr, len)
    }

    fn module_of(&self, addr: u64) -> Option<u64> {
        if self.foreign_byte == Some(addr) {
            return Some(addr);
        }
        self.module.then(|| CodeSource::module_of(self.image, addr)).flatten()
    }
}

#[test]
fn x64_certifier_refuses_incomplete_storage_or_control_flow() {
    let (db, img) = vect_db::open(&fixture("O2")).unwrap();
    let image = img.parsed(&db);
    let base = image.base();
    let dis = Disassembler::new(64).unwrap();
    let control = || Control {
        image,
        patch: None,
        unreadable: None,
        writable: None,
        module: true,
        foreign_byte: None,
    };
    let dense = |view: &Control<'_>| recover_cfg(view, &dis, base + 0x1030, Some(base + 0x1090));
    assert!(dense(&control()).indirect_targets_complete(base + 0x1049));
    assert_eq!(&*image.bytes_at(base + 0x1033, 1).unwrap(), &[0x77]); // JA rel8
    assert_eq!(&*image.bytes_at(base + 0x1035, 3).unwrap(), &[0x48, 0x63, 0xc1]); // MOVSXD rax,ecx
    let mut bypass = [0xe9, 0, 0, 0, 0];
    let displacement = 0x1035i32 - (0x104b + 5);
    bypass[1..].copy_from_slice(&displacement.to_le_bytes());
    for (name, view) in [
        ("signed guard", Control { patch: Some((base + 0x1033, &[0x7f])), ..control() }),
        ("different selector", Control { patch: Some((base + 0x1037, &[0xc2])), ..control() }),
        ("missing module", Control { module: false, ..control() }),
        ("writable table", Control { writable: Some(base + 0x1090), ..control() }),
        ("missing slot", Control { unreadable: Some(base + 0x1090 + 9 * 4), ..control() }),
        (
            "alternate entry after guard",
            Control { patch: Some((base + 0x104b, &bypass)), ..control() },
        ),
        (
            "unknown indirect sibling",
            Control { patch: Some((base + 0x104b, &[0xff, 0xe0])), ..control() },
        ),
    ] {
        assert!(!dense(&view).indirect_targets_complete(base + 0x1049), "accepted {name}");
        eprintln!("UNR-CERT-CONTROL\t{name}\tno-certificate");
    }
    let sparse = |view: &Control<'_>| recover_cfg(view, &dis, base + 0x1150, Some(base + 0x118c));
    assert!(sparse(&control()).indirect_targets_complete(base + 0x1171));
    for (name, view) in [
        ("missing remap selector", Control { unreadable: Some(base + 0x119c + 21), ..control() }),
        ("writable remap selector", Control { writable: Some(base + 0x119c + 21), ..control() }),
    ] {
        assert!(!sparse(&view).indirect_targets_complete(base + 0x1171), "accepted {name}");
        eprintln!("UNR-CERT-CONTROL\t{name}\tno-certificate");
    }
}

#[test]
fn x64_certifier_keeps_the_certificate_with_an_unknown_indirect_call() {
    let (db, img) = vect_db::open(&fixture("O2")).unwrap();
    let image = img.parsed(&db);
    let base = image.base();
    let dis = Disassembler::new(64).unwrap();
    // Replace one ordinary case body, in this non-executed view only, with
    // an unknown function-pointer call followed by a normal return.
    let patch = [0xff, 0xd0, 0x90, 0x90, 0x90, 0xc3];
    let view = Control {
        image,
        patch: Some((base + 0x104b, &patch)),
        unreadable: None,
        writable: None,
        module: true,
        foreign_byte: None,
    };
    let flow = recover_cfg(&view, &dis, base + 0x1030, Some(base + 0x1090));
    let dispatch = flow.block_at(base + 0x1049).expect("the guarded jump is still decoded");
    let case = flow.block_at(base + 0x104b).expect("the patched case is still decoded");
    assert_eq!(flow.block(case).start, base + 0x104b);
    assert!(flow.block(dispatch).succs.contains(&case), "the patched case is still a case");
    assert_eq!(dis.decode_at(&patch, base + 0x104b).flow, Flow::IndirectCall);
    // F3: one rule with x86. The whole CFG rests on a call returning to its
    // next instruction or not at all; a call adds no entry into the guard.
    assert!(
        flow.indirect_targets_complete(base + 0x1049),
        "a call in a case body does not decide the certificate"
    );
}

#[test]
fn x64_certifier_keeps_the_certificate_with_a_call_to_an_untraversed_local_helper() {
    let (db, img) = open(&fixture("O2")).unwrap();
    let image = img.parsed(&db);
    let base = image.base();
    let dis = Disassembler::new(64).unwrap();
    let case = base + 0x104b;
    let helper = base + 0x108d;
    let end = base + 0x1090;
    let mut bytes =
        image.bytes_at(case, usize::try_from(end - case).unwrap()).unwrap().into_owned();
    assert_eq!(&bytes[..6], &[0xb8, 10, 0, 0, 0, 0xc3]);
    let nop = usize::try_from(helper - case).unwrap();
    assert_eq!(&bytes[nop..], &[0x0f, 0x1f, 0]);
    bytes[nop] = 0xc3; // A local helper in the unused alignment bytes.
    bytes[0] = 0xe8;
    let rel = i32::try_from(helper - (case + 5)).unwrap();
    bytes[1..5].copy_from_slice(&rel.to_le_bytes());

    let call = dis.decode_at(&bytes, case);
    assert_eq!(call.flow, Flow::Call);
    assert_eq!(call.target, Some(helper));
    let view = Control {
        image,
        patch: Some((case, &bytes)),
        unreadable: None,
        writable: None,
        module: true,
        foreign_byte: None,
    };
    let flow = recover_cfg(&view, &dis, base + 0x1030, Some(end));
    let dispatch = flow.block_at(base + 0x1049).expect("the guarded jump is still decoded");
    let case_block = flow.block_at(case).expect("the patched case is still decoded");
    assert_eq!(flow.block(case_block).start, case);
    assert!(flow.block(dispatch).succs.contains(&case_block));
    assert!(flow.block_at(helper).is_none(), "native recovery did not traverse the local call");
    assert!(
        flow.indirect_targets_complete(base + 0x1049),
        "a call outside the guard does not decide the certificate"
    );

    // A call whose target lies inside the guarded sequence is an entry.
    let rel =
        i32::try_from(i64::try_from(base + 0x1049).unwrap() - i64::try_from(case + 5).unwrap())
            .unwrap();
    bytes[1..5].copy_from_slice(&rel.to_le_bytes());
    assert_eq!(dis.decode_at(&bytes, case).target, Some(base + 0x1049));
    let view = Control {
        image,
        patch: Some((case, &bytes)),
        unreadable: None,
        writable: None,
        module: true,
        foreign_byte: None,
    };
    let flow = recover_cfg(&view, &dis, base + 0x1030, Some(end));
    assert!(
        !flow.indirect_targets_complete(base + 0x1049),
        "a call into the guarded sequence enters it"
    );
}

#[test]
fn x64_certifier_refuses_interior_bytes_owned_by_another_module() {
    let (db, img) = open(&fixture("O2")).unwrap();
    let image = img.parsed(&db);
    let base = image.base();
    let dis = Disassembler::new(64).unwrap();
    for (rva, size) in [(0x118c, 16), (0x119c, 22)] {
        let start = base + rva;
        let view = Control {
            image,
            patch: None,
            unreadable: None,
            writable: None,
            module: true,
            foreign_byte: Some(start + 1),
        };
        assert!(view.is_read_only(start, size));
        assert_eq!(view.module_of(start), Some(base));
        assert_eq!(view.module_of(start + size - 1), Some(base));
        assert_ne!(view.module_of(start + 1), Some(base));
        let flow = recover_cfg(&view, &dis, base + 0x1150, Some(base + 0x118c));
        let dispatch = flow.block_at(base + 0x1171).expect("the guarded jump is still decoded");
        assert!(!flow.block(dispatch).succs.is_empty());
        assert!(
            !flow.indirect_targets_complete(base + 0x1171),
            "read-only storage at {rva:#x} has a different owner inside its span"
        );
    }
}
