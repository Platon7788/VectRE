//! Callees as the original machine code: the compiled caller is linked
//! against the functions of its image, so a caller is judged on its own text
//! and not on the text of everything it reaches. The text must declare a
//! callee as the machine calls it: nothing adapts the arguments.
use std::cell::RefCell;

use iced_x86::code_asm::*;

use super::coff::link;
use super::*;

/// Where the jumps to the callees are mapped.
const JUMPS: u64 = 0x5_3000;

/// What a callee's name in the text (`sub_401000`, `fclose`) stands for.
pub enum Callee {
    Function(u64),
    /// The import of this IAT cell.
    Import(u64),
}

/// Link `object` with its callees taken from the image by `callee`.
pub fn link_to_image(
    object: &[u8],
    bits: u32,
    callee: &dyn Fn(&str) -> Option<Callee>,
) -> Result<CoffImage, String> {
    let jumps: RefCell<(Vec<u8>, HashMap<String, u64>)> = RefCell::default();
    let externs = |symbol: &str| {
        let name = if bits == 32 { undecorated(symbol) } else { symbol };
        let mut jumps = jumps.borrow_mut();
        if let Some(&at) = jumps.1.get(name) {
            return Some(at);
        }
        let at = JUMPS + jumps.0.len() as u64;
        let code = jump(callee(name)?, bits, at).ok()?;
        jumps.0.extend(code);
        let padded = jumps.0.len().next_multiple_of(16);
        jumps.0.resize(padded, 0xCC);
        jumps.1.insert(name.to_owned(), at);
        Some(at)
    };
    let mut image = link(&[object], &externs)?;
    let bytes = jumps.into_inner().0;
    image.sections.push(MappedSection { name: ".jumps".into(), va: JUMPS, bytes });
    Ok(image)
}

fn jump(callee: Callee, bits: u32, at: u64) -> Result<Vec<u8>, IcedError> {
    let mut a = CodeAssembler::new(bits)?;
    match callee {
        // The image lies beyond a 32-bit displacement.
        Callee::Function(entry) if bits == 64 => {
            a.mov(rax, entry)?;
            a.jmp(rax)?;
        }
        Callee::Function(entry) => a.jmp(entry)?,
        Callee::Import(slot) if bits == 64 => {
            a.mov(rax, slot)?;
            a.jmp(qword_ptr(rax))?;
        }
        Callee::Import(slot) => a.jmp(dword_ptr(slot))?,
    }
    a.assemble(at)
}
