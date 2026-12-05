//! C++ EH facts for the common C view. No independent metadata decoder.

use vect_decomp::c_print::{CCatch, CExceptionNotes, CTryBlock};

use crate::queries::{Function, cfg};
use crate::{Db, ImageInput};

mod inline_cleanup;

const SHOW_TRY: usize = 8;
const SHOW_CATCH: usize = 8;
const SHOW_CONTINUATION: usize = 4;

pub(crate) fn c_exception_notes(
    db: &dyn Db,
    img: ImageInput,
    f: Function<'_>,
) -> Option<CExceptionNotes> {
    let image = img.parsed(db);
    let pe = image.pe()?;
    // Dump reconstruction and code-page edits do not describe the same PE
    // that rdex would scan here. Do not retain facts from an old observation.
    if pe.is_64_bit() || img.code_patched(db) {
        return None;
    }
    let base = image.base();
    let rva = u32::try_from(f.entry(db).checked_sub(base)?).ok()?;
    if !pe.is_code_rva(rva) {
        return None;
    }
    let frame = rdex::facts::x86_cxx_frame(pe, rva);
    let _ = crate::cancel::poll(db);
    let frame = match frame {
        Ok(Some(frame)) => frame,
        Ok(None) => return None,
        Err(_) => return Some(CExceptionNotes::Unreadable),
    };
    if frame.try_blocks.is_empty() {
        const SHOW_CLEANUP: usize = 16;
        let actions = || frame.unwind_map.iter().filter_map(|entry| entry.action.action_rva());
        if actions().any(|action| action == 0 || !pe.is_code_rva(action)) {
            return Some(CExceptionNotes::Unreadable);
        }
        let total = actions().count();
        return (total != 0).then(|| CExceptionNotes::Cleanup {
            entries: actions().take(SHOW_CLEANUP).map(|rva| base + u64::from(rva)).collect(),
            omitted: total.saturating_sub(SHOW_CLEANUP),
            bookkeeping: inline_cleanup::prove(image, cfg(db, img, f), &frame).unwrap_or_default(),
        });
    }
    // The v3 reader validates pointer representation; it does not require the
    // raw catch field to name code. Never present a null/data pointer as a catch.
    if frame
        .try_blocks
        .iter()
        .flat_map(|b| &b.handlers)
        .any(|h| h.handler_rva == 0 || !pe.is_code_rva(h.handler_rva))
    {
        return Some(CExceptionNotes::Unreadable);
    }
    Some(CExceptionNotes::Try {
        omitted: frame.try_blocks.len().saturating_sub(SHOW_TRY),
        blocks: frame
            .try_blocks
            .iter()
            .take(SHOW_TRY)
            .map(|block| CTryBlock {
                states: (block.try_low, block.try_high),
                catch_high: block.catch_high,
                catches: block
                    .handlers
                    .iter()
                    .take(SHOW_CATCH)
                    .map(|handler| CCatch {
                        entry: base + u64::from(handler.handler_rva),
                        catch_all: handler.is_catch_all(),
                        continuations: handler
                            .continuations
                            .iter()
                            .take(SHOW_CONTINUATION)
                            .map(|&rva| base + u64::from(rva))
                            .collect(),
                        omitted: handler.continuations.len().saturating_sub(SHOW_CONTINUATION),
                    })
                    .collect(),
                omitted: block.handlers.len().saturating_sub(SHOW_CATCH),
            })
            .collect(),
    })
}
