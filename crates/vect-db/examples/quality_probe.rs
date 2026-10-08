//! Explicit stage/size evidence on an owner-supplied image; never executes it.
use std::path::Path;
use std::time::Instant;
use vect_db::queries::Function;

fn main() {
    let args: Vec<_> = std::env::args().collect();
    assert_eq!(args.len(), 4, "quality_probe <image> <hex VA> <artifact directory>");
    let addr = u64::from_str_radix(args[2].trim_start_matches("0x"), 16).unwrap();
    let output = Path::new(&args[3]);
    std::fs::create_dir_all(output).unwrap();
    let started = Instant::now();
    let (db, img) = if std::env::var_os("VECTRE_PROBE_NO_PDB").is_some() {
        vect_db::open(&std::fs::read(&args[1]).unwrap()).unwrap()
    } else {
        vect_db::open_path_with_sidecar(Path::new(&args[1]), &vect_image::Cancel::none()).unwrap()
    };
    db.set_telemetry(false);
    eprintln!("open_ms={} pdb={:?}", started.elapsed().as_millis(), vect_db::pdb_status(&db, img));
    let function = Function::new(&db, addr);
    let high = vect_db::high(&db, img, function);
    let structure = vect_db::structure(&db, img, function);
    let sig = vect_db::signature(&db, img, function);
    std::fs::write(
        output.join("low.txt"),
        format!("{:#?}", vect_db::queries::vir_low(&db, img, function)),
    )
    .unwrap();
    std::fs::write(
        output.join("ssa.txt"),
        format!("{:#?}", vect_db::queries::vir_ssa(&db, img, function)),
    )
    .unwrap();
    std::fs::write(output.join("high.txt"), format!("{:#?}", high.value)).unwrap();
    std::fs::write(output.join("signature.txt"), format!("{:#?}", sig.value)).unwrap();
    let bindings: Vec<_> = sig
        .value
        .params
        .iter()
        .map(|p| {
            let loc = match p.loc {
                vect_decomp::ParamLoc::Reg(r) => format!(r#"{{"register":{}}}"#, r.offset),
                vect_decomp::ParamLoc::Stack { offset } => format!(r#"{{"stack":{offset}}}"#),
            };
            // Numeric fields and fixed keys; no textual identity is serialized here.
            format!(r#"{{"index":{},"size":{},"loc":{loc}}}"#, p.index, p.size)
        })
        .collect();
    std::fs::write(output.join("bindings.json"), format!("[{}]\n", bindings.join(","))).unwrap();
    std::fs::write(
        output.join("types.txt"),
        format!("{:#?}", vect_db::types(&db, img, function).value),
    )
    .unwrap();
    let before = vect_decomp::copy_stats(&high.value, &structure.value);
    let abi = vect_db::abi_of(&db, img);
    let ret = sig.value.ret.and_then(|r| match r.kind {
        vect_decomp::ValueKind::Int => Some(abi.ret_int),
        vect_decomp::ValueKind::Float => abi.ret_float,
    });
    let lower = vect_decomp::out_of_ssa::out_of_ssa(&high.value, &structure.value, &abi, ret, addr);
    let after = vect_decomp::copy_stats(&lower.high, &structure.value);
    std::fs::write(output.join("lowered-high.txt"), format!("{:#?}", lower.high)).unwrap();
    let report = format!(
        "addr={addr:#x}\nhigh_done={} high_vars={} high_stmts={} regions={}\npre={before:?}\npost={after:?}\nlower={:?}\nlower_diagnostics={:?}\n",
        high.done,
        high.value.vars.len(),
        high.value.blocks.iter().map(|b| b.stmts.len()).sum::<usize>(),
        structure.value.regions.len(),
        lower.stats,
        lower.diagnostics
    );
    std::fs::write(output.join("stages.txt"), report).unwrap();
    std::fs::write(output.join("structure.txt"), format!("{:#?}", structure.value)).unwrap();
    let mut nodes = String::new();
    for (i, region) in structure.value.regions.iter().enumerate() {
        use std::fmt::Write as _;
        let _ = writeln!(nodes, "{i}\t{region:?}");
    }
    std::fs::write(output.join("nodes.tsv"), nodes).unwrap();
    let c = vect_db::decompile(&db, img, function);
    std::fs::write(output.join("current.c"), &c.value.text).unwrap();
    std::fs::write(
        output.join("diagnostics.txt"),
        format!(
            "done={} bytes={} total_ms={}\n{:#?}",
            c.done,
            c.value.text.len(),
            started.elapsed().as_millis(),
            c.diagnostics
        ),
    )
    .unwrap();
    eprintln!(
        "done={} C_bytes={} total_ms={}",
        c.done,
        c.value.text.len(),
        started.elapsed().as_millis()
    );
}
