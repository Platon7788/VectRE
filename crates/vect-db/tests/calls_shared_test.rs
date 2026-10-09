//! The shared call-site scan must preserve the independent analysis kernel.
use vect_analysis::direct_call_targets;
use vect_db::queries::{Function, cfg, disassembler, functions};
use vect_db::{PageSource, call_sites, direct_calls, open};

#[test]
fn shared_xrefs_match_the_original_decoder_scan_on_both_bitnesses() {
    let mut checked = 0;
    for name in ["calls-x86-Od.exe", "calls-x64-Od.exe"] {
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build").join(name);
        if !vect_image::test_input::present(&path) {
            continue;
        }
        let bytes = std::fs::read(path).unwrap();
        let (db, img) = open(&bytes).unwrap();
        let dis = disassembler(img.parsed(&db).bits());
        for &addr in functions(&db, img) {
            let f = Function::new(&db, addr);
            let mut expected =
                direct_call_targets(&PageSource::new(&db, img), &dis, cfg(&db, img, f));
            expected.sort_unstable();
            expected.dedup();
            let targets = direct_calls(&db, img, f);
            assert_eq!(targets, &expected, "{name} {addr:#x}");
            let sites = call_sites(&db, img, f);
            assert!(sites.windows(2).all(|w| (w[0].1, w[0].0) < (w[1].1, w[1].0)));
            assert!(sites.iter().all(|(_, target)| targets.binary_search(target).is_ok()));
            checked += 1;
        }
    }
    if checked == 0 {
        vect_image::test_input::missing("no x86/x64 call fixture function was checked");
    }
}
