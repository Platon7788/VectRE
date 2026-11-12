//! x86 MSVC 64-bit arithmetic helpers for compiled `.obj` files.
//!
//! `cl` for x86 lowers `uint64_t` multiplication and shifts by a variable
//! count to calls into the CRT (`llmul.asm`, `llshl.asm`, `llshr.asm`,
//! `ullshr.asm`). The harness links no CRT, so it maps these four with the
//! documented contracts:
//!
//! - `__allmul(a, b)`: both operands on the stack (low word first), result in
//!   EDX:EAX, the callee pops 16 bytes; the low 64 bits of the product (equal
//!   for signed and unsigned operands).
//! - `__allshl` / `__aullshr` / `__allshr`: value in EDX:EAX, count in CL,
//!   result in EDX:EAX; a count of 64 or more gives 0 (the arithmetic shift:
//!   the sign fill).
//!
//! Division helpers are not provided: the printer refuses a 64-bit x86
//! division (DIV/IDIV trap on quotient overflow).

/// Where the helpers are mapped (x86 only).
pub(super) const CRT32: u64 = 0x5_2000;

const ALLMUL: &[u8] = &[
    0x53, // push ebx
    0x8B, 0x44, 0x24, 0x08, // mov eax, [esp+8]      ; a.lo
    0xF7, 0x64, 0x24, 0x10, // mul dword [esp+16]    ; a.lo * b.lo
    0x8B, 0xC8, // mov ecx, eax
    0x8B, 0xDA, // mov ebx, edx
    0x8B, 0x44, 0x24, 0x08, // mov eax, [esp+8]
    0x0F, 0xAF, 0x44, 0x24, 0x14, // imul eax, [esp+20] ; a.lo * b.hi
    0x03, 0xD8, // add ebx, eax
    0x8B, 0x44, 0x24, 0x0C, // mov eax, [esp+12]     ; a.hi
    0x0F, 0xAF, 0x44, 0x24, 0x10, // imul eax, [esp+16] ; a.hi * b.lo
    0x03, 0xD8, // add ebx, eax
    0x8B, 0xC1, // mov eax, ecx
    0x8B, 0xD3, // mov edx, ebx
    0x5B, // pop ebx
    0xC2, 0x10, 0x00, // ret 16
];

const AULLSHR: &[u8] = &[
    0x80, 0xF9, 0x40, // cmp cl, 64
    0x73, 0x15, // jae zero (+21 -> 26)
    0x80, 0xF9, 0x20, // cmp cl, 32
    0x73, 0x06, // jae more (+6 -> 16)
    0x0F, 0xAD, 0xD0, // shrd eax, edx, cl
    0xD3, 0xEA, // shr edx, cl
    0xC3, // ret
    // more (16):
    0x8B, 0xC2, // mov eax, edx
    0x33, 0xD2, // xor edx, edx
    0x80, 0xE1, 0x1F, // and cl, 31
    0xD3, 0xE8, // shr eax, cl
    0xC3, // ret
    // zero (26):
    0x33, 0xC0, // xor eax, eax
    0x33, 0xD2, // xor edx, edx
    0xC3, // ret
];

const ALLSHL: &[u8] = &[
    0x80, 0xF9, 0x40, // cmp cl, 64
    0x73, 0x15, // jae zero (+21 -> 26)
    0x80, 0xF9, 0x20, // cmp cl, 32
    0x73, 0x06, // jae more (+6 -> 16)
    0x0F, 0xA5, 0xC2, // shld edx, eax, cl
    0xD3, 0xE0, // shl eax, cl
    0xC3, // ret
    // more (16):
    0x8B, 0xD0, // mov edx, eax
    0x33, 0xC0, // xor eax, eax
    0x80, 0xE1, 0x1F, // and cl, 31
    0xD3, 0xE2, // shl edx, cl
    0xC3, // ret
    // zero (26):
    0x33, 0xC0, // xor eax, eax
    0x33, 0xD2, // xor edx, edx
    0xC3, // ret
];

const ALLSHR: &[u8] = &[
    0x80, 0xF9, 0x40, // cmp cl, 64
    0x73, 0x16, // jae fill (+22 -> 27)
    0x80, 0xF9, 0x20, // cmp cl, 32
    0x73, 0x06, // jae more (+6 -> 16)
    0x0F, 0xAD, 0xD0, // shrd eax, edx, cl
    0xD3, 0xFA, // sar edx, cl
    0xC3, // ret
    // more (16):
    0x8B, 0xC2, // mov eax, edx
    0xC1, 0xFA, 0x1F, // sar edx, 31
    0x80, 0xE1, 0x1F, // and cl, 31
    0xD3, 0xF8, // sar eax, cl
    0xC3, // ret
    // fill (27):
    0xC1, 0xFA, 0x1F, // sar edx, 31
    0x8B, 0xC2, // mov eax, edx
    0xC3, // ret
];

/// `(symbol, code)` in mapping order; each starts at a 64-byte boundary.
const HELPERS: [(&str, &[u8]); 4] =
    [("__allmul", ALLMUL), ("__aullshr", AULLSHR), ("__allshl", ALLSHL), ("__allshr", ALLSHR)];
const STRIDE: usize = 64;

/// Address of a helper by its COFF symbol name.
pub(super) fn helper(name: &str) -> Option<u64> {
    HELPERS.iter().position(|(n, _)| *n == name).map(|i| CRT32 + (i * STRIDE) as u64)
}

/// The helper section bytes (`int3` padding).
pub(super) fn bytes() -> Vec<u8> {
    let mut out = vec![0xCCu8; HELPERS.len() * STRIDE];
    for (i, (_, code)) in HELPERS.iter().enumerate() {
        out[i * STRIDE..i * STRIDE + code.len()].copy_from_slice(code);
    }
    out
}
