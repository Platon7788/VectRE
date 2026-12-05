//! The C runtime the compiled text may call: `memcpy` and `memset`, real
//! code in an object of its own. It is no part of the text under test, so it
//! declares nothing for it and cannot clash with its declarations.
use super::*;

/// The runtime object of a `bits`-bit link, compiled once per process.
pub(super) fn object(bits: u32) -> Result<&'static [u8], String> {
    static OBJECTS: [OnceLock<Result<Vec<u8>, String>>; 2] = [OnceLock::new(), OnceLock::new()];
    let object = OBJECTS[usize::from(bits == 64)].get_or_init(|| compile_od(RUNTIME, bits));
    object.as_deref().map_err(Clone::clone)
}

/// Volatile byte accesses keep the compiler from rewriting a loop as a call
/// to the function itself.
const RUNTIME: &str = r#"
#include <stddef.h>
void *memcpy(void *destination, const void *source, size_t length) {
    volatile unsigned char *out = (volatile unsigned char *)destination;
    const volatile unsigned char *in = (const volatile unsigned char *)source;
    for (size_t i = 0; i < length; ++i) out[i] = in[i];
    return destination;
}
void *memset(void *destination, int value, size_t length) {
    volatile unsigned char *out = (volatile unsigned char *)destination;
    for (size_t i = 0; i < length; ++i) out[i] = (unsigned char)value;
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
                let coff =
                    load_coff(&object).unwrap_or_else(|error| panic!("{bits} {opt}: {error}"));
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
