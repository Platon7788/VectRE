//! `lift_function` на настоящем образе.
//!
//! Живёт в `vect-cli`, а не в `vect-analysis/tests`, по ruling R1 стадии A3:
//! `impl CodeSource for Image` — в `vect-image`, которая уже зависит от
//! `vect-analysis` в `[dependencies]`; заведи `vect-analysis` `[dev-dependencies]
//! vect-image`, получился бы цикл зависимостей на этот же крейт. `vect-cli`
//! видит оба крейта в обычных `[dependencies]` — цикла нет.

use std::path::Path;

use vect_analysis::{lift_function, recover_cfg};
use vect_disasm::Disassembler;
use vect_image::Image;
use vect_lift::x86::X86Lifter;

const PATH: &str = r"C:\Windows\System32\notepad.exe";

#[test]
fn every_function_of_a_real_image_lifts_without_panic() {
    // Как census_test: пропускается, если образа нет на хосте.
    if !Path::new(PATH).exists() {
        eprintln!("skipping {PATH}: not present on this host");
        return;
    }
    let file = std::fs::read(PATH).expect("readable");
    let image = Image::open(&file).expect("valid PE");
    let dis = Disassembler::new(image.bits()).expect("32 or 64");
    let lifter = X86Lifter::new(image.bits());
    let bounds: Vec<(u64, u64)> =
        image.function_bounds().iter().map(|b| (b.start, b.end)).collect();

    let mut complete = 0;
    for &(start, end) in &bounds {
        let cfg = recover_cfg(&image, &dis, start, Some(end));
        let lifted = lift_function(&image, &dis, &cfg, &lifter);
        complete += usize::from(lifted.is_complete());
    }
    assert_eq!(complete, bounds.len(), "A2c обещала ноль отказов");
}
