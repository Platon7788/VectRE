//! Real C runtime closure for emitted memcpy calls, without a CRT dependency.

/// Append the definition so existing `cl_od_obj` callers still enter the first
/// function's .text. Volatile byte accesses keep /O2 from rewriting this loop
/// as a recursive call to the memcpy implementation itself.
pub(super) fn with_memcpy(source: &str) -> String {
    format!("{source}\n{MEMCPY}")
}

const MEMCPY: &str = r#"
#include <stddef.h>
#include <string.h>
#pragma function(memcpy)
void *memcpy(void *destination, const void *source, size_t length) {
    volatile unsigned char *out = (volatile unsigned char *)destination;
    const volatile unsigned char *in = (const volatile unsigned char *)source;
    for (size_t i = 0; i < length; ++i) out[i] = in[i];
    return destination;
}
"#;

#[cfg(test)]
mod tests {
    use super::super::*;

    #[test]
    fn real_memcpy_preserves_source_surroundings_and_destination_return_pointer() {
        let source = r#"
#include <stdint.h>
#include <string.h>
uintptr_t probe(uintptr_t destination, uintptr_t source, uintptr_t length) {
    return (uintptr_t)memcpy((void *)destination, (const void *)source, (size_t)length);
}
"#;
        for bits in [32, 64] {
            if find_msvc(bits).is_none() {
                vect_image::test_input::missing(format_args!(
                    "MSVC {bits} absent for real memcpy runtime contract"
                ));
                continue;
            }
            for opt in ["/Od", "/O2"] {
                let object = compile_opt(source, bits, opt).unwrap();
                let coff = load_coff(&object).unwrap_or_else(|error| {
                    let file = object::File::parse(object.as_slice()).unwrap();
                    for symbol in file.symbols() {
                        eprintln!(
                            "{} {:?} {:#x}",
                            symbol.name().unwrap_or("?"),
                            symbol.section(),
                            symbol.address()
                        );
                    }
                    panic!("{bits} {opt}: {error}")
                });
                // Check both the emitted call and the runtime function itself:
                // compiler inlining of probe cannot mask a broken closure.
                for name in ["probe", "memcpy"] {
                    let entry = coff.symbol(name).unwrap();
                    for length in [0, 1, 7, 31, 64] {
                        let mut seed = states::states()[0].clone();
                        seed.page.fill(0xC5);
                        for (i, byte) in seed.page[0x200..0x240].iter_mut().enumerate() {
                            *byte = (i as u8).wrapping_mul(17).wrapping_add(3);
                        }
                        seed.gp[1] = DATA + 0x100;
                        seed.gp[2] = DATA + 0x200;
                        seed.gp[8] = length as u64;
                        let mut expected = seed.page.clone();
                        expected[0x100..0x100 + length]
                            .copy_from_slice(&seed.page[0x200..0x200 + length]);
                        let (ret, page) = run_coff(&coff, entry, bits, &seed).unwrap();
                        let ret = if bits == 32 { u64::from(ret as u32) } else { ret };
                        assert_eq!(ret, DATA + 0x100, "{bits} {opt} {name} len={length}");
                        assert_eq!(page, expected, "{bits} {opt} {name} len={length}");
                    }
                }
            }
        }
    }
}
