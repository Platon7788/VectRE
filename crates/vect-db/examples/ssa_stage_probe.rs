//! Pinpoint an image oracle2 mismatch to construction or an individual pass.
use vect_analysis::oracle2::compare_one;
use vect_analysis::{eliminate_dead, fold_conditions, propagate_copies};
use vect_db::{
    open,
    queries::{Function, call_purges, image_map, vir_low, vir_ssa_raw},
};

fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    assert!((2..=4).contains(&args.len()), "<PE> <hex VA> [output prefix] [value index]");
    let prefix = args.get(2);
    let bytes = std::fs::read(&args[0]).expect("read PE");
    let addr = u64::from_str_radix(args[1].trim_start_matches("0x"), 16).expect("VA");
    let (db, img) = open(&bytes).expect("open PE");
    let f = Function::new(&db, addr);
    let low = vir_low(&db, img, f);
    let mut ssa = vir_ssa_raw(&db, img, f).as_ref().expect("SSA").clone();
    let image = image_map(&db, img);
    let purges = call_purges(&db, img, f);
    let state = &vect_vir_interp::states::states()[0];
    for stage in ["raw", "copies", "conditions", "dead"] {
        match stage {
            "copies" => propagate_copies(&mut ssa),
            "conditions" => fold_conditions(&mut ssa),
            "dead" => {
                eliminate_dead(&mut ssa);
            }
            _ => {}
        }
        println!(
            "{stage}: {:?}",
            compare_one(low, &ssa, img.parsed(&db).bits(), state, Some(image), purges)
        );
        if stage == "raw"
            && let Some(index) = args.get(3).map(|v| v.parse::<usize>().expect("value index"))
        {
            println!("reported value: {:?}", ssa.values.get(index));
            for block in &ssa.blocks {
                for phi in &block.phis {
                    if phi.output.index() == index
                        || phi.args.iter().any(|(_, v)| v.index() == index)
                    {
                        println!("phi @ {:#x}: {phi:?}", block.start);
                    }
                }
                for op in &block.ops {
                    if op.output.is_some_and(|v| v.index() == index)
                        || op
                            .inputs
                            .iter()
                            .any(|v| matches!(v, vect_ir::Operand::Value(v) if v.index() == index))
                    {
                        println!("op in {:#x}: {op:?}", block.start);
                    }
                }
            }
        }
        if (stage == "raw" || stage == "dead")
            && let Some(prefix) = prefix
        {
            std::fs::write(format!("{prefix}-{stage}-debug.txt"), format!("{ssa:#?}"))
                .expect("write SSA debug");
        }
    }
    println!("verdict32: {:?}", vect_db::ssa_verdict(&db, img, f, 32));
}
