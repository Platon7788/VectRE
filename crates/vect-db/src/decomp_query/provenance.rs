//! Completeness and diagnostic provenance of inputs consumed by L2 stages.

use vect_decomp::Partial;
use vect_ir::ImageHashSet;

/// Preserve the original address and reason; a shared dependency appears once.
pub(super) fn inherit<T, U>(output: &mut Partial<T>, input: &Partial<U>) {
    inherit_all(output, std::iter::once((input.done, input.diagnostics.as_slice())));
}

/// Merge a call fan once, without quadratic rescanning or message-key copies.
pub(super) fn inherit_all<'a, T>(
    output: &mut Partial<T>,
    inputs: impl IntoIterator<Item = (bool, &'a [vect_decomp::Diagnostic])>,
) {
    let additions = {
        let mut seen: ImageHashSet<_> =
            output.diagnostics.iter().map(|d| (&d.kind, d.addr, d.message.as_str())).collect();
        let mut additions = Vec::new();
        for (done, diagnostics) in inputs {
            output.done &= done;
            for diagnostic in diagnostics {
                if seen.insert((&diagnostic.kind, diagnostic.addr, diagnostic.message.as_str())) {
                    additions.push(diagnostic.clone());
                }
            }
        }
        additions
    };
    output.diagnostics.extend(additions);
}
