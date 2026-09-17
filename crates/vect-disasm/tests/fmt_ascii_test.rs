#[test]
fn nasm_ebp_minus_is_ascii_hyphen() {
    use iced_x86::{Decoder, DecoderOptions, Formatter, Instruction, NasmFormatter};
    let bytes = [0x89u8, 0x45, 0xFC];
    let mut decoder = Decoder::with_ip(32, &bytes, 0x1000, DecoderOptions::NONE);
    let mut insn = Instruction::default();
    decoder.decode_out(&mut insn);
    let mut text = String::new();
    NasmFormatter::new().format(&insn, &mut text);
    eprintln!("FMT={text:?}");
    assert!(text.chars().all(|c| c == '-' || c.is_ascii()), "non-ascii in {text:?}");
}
