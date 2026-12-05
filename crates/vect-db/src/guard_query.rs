//! The Control Flow Guard slots of an image, for the lift
//! ([`vect_analysis::apply_guard_calls`]).

use vect_analysis::LiftedFunc;
use vect_image::GuardSlots;
use vect_ir::ImageHashMap;

use crate::{Db, ImageInput, PageSource};

/// The guard slots of each module, by its base. A PE file is one module.
#[salsa::tracked(returns(ref))]
fn guard_slots(db: &dyn Db, img: ImageInput) -> ImageHashMap<u64, GuardSlots> {
    let image = img.parsed(db);
    let bases = image.modules().iter().map(|m| m.base);
    let bases = bases.chain(image.modules().is_empty().then_some(0));
    bases.map(|base| (base, image.guard_slots_at(base))).filter(|(_, s)| !s.is_empty()).collect()
}

/// The Low of the function at `entry` without its guard calls.
pub(crate) fn without_guard_calls(
    db: &dyn Db,
    img: ImageInput,
    entry: u64,
    low: LiftedFunc,
) -> LiftedFunc {
    let base = img.parsed(db).module_at(entry).map_or(0, |m| m.base);
    match guard_slots(db, img).get(&base) {
        Some(s) => {
            let guards = |slot: &u64| s.check.contains(slot) || s.dispatch.contains(slot);
            let jump = |at| jump_slot(db, img, at, &guards);
            vect_analysis::apply_guard_calls(low, &s.check, &s.dispatch, &jump)
        }
        None => low,
    }
}

/// The slot of the `jmp [slot]` at `at`, when `wanted` takes it. The file says
/// first whether there is one: only then does the answer depend on the page,
/// so a patch wakes no caller of any other function there.
pub(crate) fn jump_slot(
    db: &dyn Db,
    img: ImageInput,
    at: u64,
    wanted: &dyn Fn(&u64) -> bool,
) -> Option<u64> {
    let image = img.parsed(db);
    let bits = image.bits();
    vect_analysis::jump_slot(&**image, bits, at).filter(wanted)?;
    vect_analysis::jump_slot(&PageSource::new(db, img), bits, at).filter(wanted)
}
