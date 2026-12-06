//! Independent llvm-pdbutil witness on the MSVC Lua x86 /Od fixture.
use vect_symbols::{PdbCodeOffset, pdb_source_map};

const LUA: &[u8] = include_bytes!("../../../corpus/build/lua-x86-Od.pdb");
const LDUMP_HASH: [u8; 32] = [
    0x3c, 0x05, 0x40, 0x2c, 0x5e, 0x28, 0x2e, 0x06, 0xc2, 0x21, 0x8f, 0x24, 0x69, 0xb1, 0xf3, 0x8e,
    0x1b, 0x84, 0xc7, 0x83, 0xb9, 0x38, 0x7a, 0xec, 0x77, 0x40, 0xc6, 0x0b, 0x28, 0x7d, 0x82, 0xc9,
];

#[test]
fn exact_module_provenance_keeps_both_icf_aliases() {
    let target = "/target/corpus-obj/lua-x86-od/ldump.obj";
    let data = pdb_source_map(LUA, |module, object| {
        [&module, &object]
            .into_iter()
            .all(|s| s.replace('\\', "/").to_ascii_lowercase().ends_with(target))
    })
    .expect("native provenance");
    assert_eq!(data.machine, 0x14c);
    assert_eq!(data.sections[0].rva, 0x1000);
    assert_eq!(data.units.len(), 1);
    let module = &data.units[0];
    assert_eq!(module.ordinal, 9);
    let ldump =
        module.files.iter().find(|f| f.path.replace('\\', "/").ends_with("/src/ldump.c")).unwrap();
    assert_eq!(ldump.sha256, Some(LDUMP_HASH));
    let aliases: Vec<_> = module
        .procedures
        .iter()
        .filter(|p| matches!(p.name.as_str(), "dumpInteger" | "dumpNumber"))
        .collect();
    assert_eq!(aliases.len(), 2);
    for (proc, name, record) in
        [(aliases[0], "dumpInteger", 1384), (aliases[1], "dumpNumber", 1504)]
    {
        assert_eq!((proc.name.as_str(), proc.record, proc.code_size), (name, record, 23));
        assert_eq!(proc.entry, PdbCodeOffset { section: 1, offset: 62608 });
        assert_eq!(proc.files.as_slice(), std::slice::from_ref(ldump));
    }
}

#[test]
fn unselected_modules_do_not_supply_procedures() {
    let data = pdb_source_map(LUA, |_, _| false).expect("valid PDB");
    assert_eq!(data.machine, 0x14c);
    assert!(data.units.is_empty());
}
