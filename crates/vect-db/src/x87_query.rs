//! What a call does to the x87 stack ([`vect_analysis::apply_x87_calls`]).

use vect_analysis::{CodeSource as _, LiftedFunc};
use vect_ir::ImageHashMap;
use vect_lift::x86::X87Helper;

use crate::queries::Function;
use crate::{Db, ImageInput, PageSource};

/// Whether `f` takes values from its caller's x87 stack: a compiler helper
/// like `_ftol2`. What else it does to the stack is not known.
#[salsa::tracked]
fn takes_x87<'db>(db: &'db dyn Db, img: ImageInput, f: Function<'db>) -> bool {
    let pages = PageSource::new(db, img);
    vect_lift::x86::takes_x87(f.entry(db), &|at, len| {
        // The end of the readable bytes may be nearer than an instruction's
        // greatest length.
        (1..=len)
            .rev()
            .find_map(|n| pages.bytes_at(at, n))
            .map_or_else(Vec::new, |b| b.into_owned())
    })
}

/// The C runtime's x87 helpers of an image, by address and by import slot.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Helpers {
    direct: ImageHashMap<u64, X87Helper>,
    slots: ImageHashMap<u64, X87Helper>,
}

#[salsa::tracked(returns(ref))]
fn helpers(db: &dyn Db, img: ImageInput) -> Helpers {
    if img.parsed(db).bits() == 64 {
        return Helpers::default();
    }
    let table = |list: &[(u64, String, bool)]| {
        list.iter()
            .filter_map(|(at, what, proven)| Some((*at, X87Helper::new(what, *proven)?)))
            .collect()
    };
    let facts = crate::crt_facts(db, img);
    Helpers { direct: table(&facts.x87), slots: table(&facts.x87_slots) }
}

/// `low` with its calls' effect on the x87 stack and the condition codes as
/// their readers find them.
pub(crate) fn with_x87_calls(db: &dyn Db, img: ImageInput, low: LiftedFunc) -> LiftedFunc {
    let helpers = helpers(db, img);
    let slot = |slot: u64| helpers.slots.get(&slot).copied();
    let direct = |at: u64| {
        helpers.direct.get(&at).copied().or_else(|| {
            let wanted = |s: &u64| helpers.slots.contains_key(s);
            (!helpers.slots.is_empty())
                .then(|| crate::guard_query::jump_slot(db, img, at, &wanted))
                .flatten()
                .and_then(slot)
        })
    };
    let low = match helpers.direct.is_empty() && helpers.slots.is_empty() {
        true => low,
        false => vect_analysis::apply_x87_helpers(low, &direct, &slot),
    };
    let takes = |target| *takes_x87(db, img, Function::new(db, target));
    vect_analysis::apply_x87_status(vect_analysis::apply_x87_calls(low, &takes))
}
