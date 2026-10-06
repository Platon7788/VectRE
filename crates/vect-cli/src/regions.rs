//! `vectre regions` (MEM-1b): области кода образа и решение о каждой —
//! правдоподобие (`vect_db::region_plausibility`: перекрытие блоков, входы
//! внутрь инструкций, редкие опкоды, веер вызовов) и, с `--project`,
//! решение пользователя из `.vectre`. Исключённая область не участвует в
//! межпроцедурном анализе (сигнатуры, вызывающие).

use anyhow::Result;

use crate::project_cmd::{apply_seeds, load_project};

pub(crate) fn run(path: &str, project: Option<&str>) -> Result<()> {
    let view = load_project(project, path)?;
    let (mut db, img) = crate::open(path)?;
    apply_seeds(&mut db, img, view.as_ref());
    let all = vect_db::region_plausibility(&db, img);
    println!("{path}: {} executable regions", all.len());
    for r in all.iter() {
        let state = if r.excluded { "EXCLUDED" } else { "analysed" };
        println!("  {} {:#x}-{:#x} {state} (policy {})", r.name, r.start, r.end, r.policy.key());
        println!("    {}", r.evidence);
    }
    let n = all.iter().filter(|r| r.excluded).count();
    if n > 0 {
        println!("{n} region(s) excluded from interprocedural analysis");
    }
    Ok(())
}

/// Строка переписи (`vectre census`): сколько функций образа лежит в
/// исключённых областях; ни одной — ничего.
pub(crate) fn census_note(db: &vect_db::Database, img: vect_db::ImageInput) -> Option<String> {
    let found = vect_db::queries::functions(db, img);
    let excluded =
        found.iter().filter(|&&f| vect_db::excluded_region(db, img, f).is_some()).count();
    (excluded > 0).then(|| {
        format!(
            "  в областях, исключённых из межпроцедурного анализа: {excluded} функций \
             (`vectre regions`)\n"
        )
    })
}
