//! Plain-C and copy metrics for reviewing structure_size.recorded changes.
use vect_db::queries::Function;
use vect_db::{high, open, signature, structure};

fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    assert_eq!(args.len(), 3, "<PE> <hex VA> <output prefix>");
    let bytes = std::fs::read(&args[0]).expect("read PE");
    let addr = u64::from_str_radix(args[1].trim_start_matches("0x"), 16).expect("VA");
    let (db, img) = open(&bytes).expect("open PE");
    let f = Function::new(&db, addr);
    let h = high(&db, img, f);
    let tree = structure(&db, img, f);
    let sig = signature(&db, img, f);
    let c =
        vect_decomp::emit_c(&h.value, &tree.value, &sig.value, addr, img.parsed(&db).bits(), None);
    std::fs::write(format!("{}.c", args[2]), &c.text).expect("write C");
    std::fs::write(format!("{}.tree", args[2]), format!("{:#?}", tree.value)).expect("write tree");
    println!(
        "addr={addr:#x} high_done={} tree_done={} copied={} bytes={} params={:?}",
        h.done,
        tree.done,
        vect_decomp::copy_stats(&h.value, &tree.value).copied(),
        c.text.len(),
        sig.value.params,
    );
}
