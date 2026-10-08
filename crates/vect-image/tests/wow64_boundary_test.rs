//! x86, x64 and native-WOW64 dump views cannot silently share a decoder.
#[path = "common/minidump.rs"]
mod minidump;
#[path = "common/wow64.rs"]
mod wow64;
use minidump::DumpFile;
use vect_disasm::Disassembler;
use vect_image::Image;

#[test]
fn accepted_guest_and_native_views_use_the_recorded_machine_mode() {
    for (bits, is_wow64, first_len, first_text) in
        [(32, true, 1, "dec eax"), (32, false, 1, "dec eax"), (64, false, 3, "inc rax")]
    {
        let file = DumpFile::write(&wow64::fixture(bits, is_wow64));
        let image = Image::open_path(&file.0).unwrap();
        assert_eq!(image.bits(), bits);
        assert_eq!(image.bytes_at(wow64::BASE, 4).as_deref(), Some(wow64::CODE));
        let first = Disassembler::new(image.bits()).unwrap().decode_at(wow64::CODE, wow64::BASE);
        assert_eq!(first.len, first_len);
        assert_eq!(first.text, first_text);
        let meta = image.dump_meta().unwrap();
        assert!(meta.thread_ids.is_empty());
        assert!(meta.call_stacks.is_empty());
        assert!(meta.exception.is_none(), "missing context is not a zero-valued context");
    }
}

#[test]
fn a_native_wow64_view_without_guest_registers_is_refused_by_name() {
    let file = DumpFile::write(&wow64::fixture(64, true));
    let error = Image::open_path(&file.0).err().expect("must not analyze guest code as x64");
    let message = error.to_string();
    assert!(message.contains("WoW64") && message.contains("wow64cpu.dll"), "{message}");
    assert!(message.contains("32-bit"), "{message}");
}
