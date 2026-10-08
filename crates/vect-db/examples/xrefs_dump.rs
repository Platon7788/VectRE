//! Export the query's actual CFG scope for an independent instruction decoder.
use std::fmt::Write as _;
use vect_db::queries::{Function, cfg, functions};
use vect_db::{call_graph, call_sites, direct_calls, open};

fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    assert_eq!(args.len(), 2, "<PE> <output TSV>");
    let bytes = std::fs::read(&args[0]).expect("read PE");
    let (db, img) = open(&bytes).expect("open PE");
    let mut text = String::new();
    let found = functions(&db, img);
    for &addr in found {
        let f = Function::new(&db, addr);
        writeln!(text, "F\t{addr}").unwrap();
        for (_, b) in cfg(&db, img, f).blocks() {
            writeln!(text, "B\t{addr}\t{}\t{}", b.start, b.end).unwrap();
        }
        for &(site, target) in call_sites(&db, img, f) {
            writeln!(text, "S\t{addr}\t{site}\t{target}").unwrap();
        }
        for &target in direct_calls(&db, img, f) {
            writeln!(text, "T\t{addr}\t{target}").unwrap();
        }
    }
    let graph = call_graph(&db, img);
    for (caller, callees) in &graph.callees {
        for callee in callees {
            writeln!(text, "G\t{caller}\t{callee}").unwrap();
        }
    }
    for (callee, callers) in &graph.callers {
        for caller in callers {
            writeln!(text, "I\t{callee}\t{caller}").unwrap();
        }
    }
    std::fs::write(&args[1], text).expect("write TSV");
    println!("{} functions exported", found.len());
}
