use vect_decomp::abi::{Abi, Convention, RCX, RSP, xmm};
use vect_lift::x86::regfile;

#[test]
fn every_abi_register_is_a_slot_of_the_lifter_layout() {
    let layout = regfile::layout();
    for bits in [32, 64] {
        let abi = Abi::for_bits(bits);
        let all = abi
            .int_args
            .iter()
            .chain(abi.fastcall_args)
            .chain(abi.float_args)
            .chain(abi.nonvolatile)
            .copied()
            .chain([abi.sp, abi.fp, abi.ret_int])
            .chain(abi.ret_hi)
            .chain(abi.ret_float);
        for vn in all {
            assert_eq!(layout.slot_of(vn), Some(vn), "{bits}: {vn} is not a whole slot");
        }
    }
    assert_eq!(xmm(3), regfile::xmm(3));
    assert_eq!(RSP, regfile::varnode_of(iced_x86::Register::RSP).unwrap());
    assert_eq!(RCX, regfile::varnode_of(iced_x86::Register::RCX).unwrap());
    assert_eq!(vect_decomp::abi::FS_BASE, regfile::FS_BASE);
    assert_eq!(vect_decomp::abi::GS_BASE, regfile::GS_BASE);
    assert_eq!(vect_decomp::abi::DF, regfile::DF);
}

#[test]
fn names_follow_the_bitness() {
    assert_eq!(Abi::for_bits(64).name(RCX), Some("rcx"));
    assert_eq!(Abi::for_bits(32).name(RCX), Some("ecx"));
    assert_eq!(Abi::for_bits(64).name(xmm(5)), Some("xmm5"));
    assert_eq!(Abi::for_bits(64).name(regfile::CF), None);
}

#[test]
fn stack_argument_offsets_round_trip() {
    let win = Abi::for_bits(64);
    assert_eq!(win.stack_arg_offset(Convention::Win64, 3), None);
    assert_eq!(win.stack_arg_offset(Convention::Win64, 4), Some(40));
    assert_eq!(win.stack_arg_index(Convention::Win64, 48), Some(5));
    assert_eq!(win.stack_arg_index(Convention::Win64, 16), Some(1)); // домашний слот rdx
    assert_eq!(win.stack_arg_index(Convention::Win64, 0), None); // адрес возврата
    let x86 = Abi::for_bits(32);
    assert_eq!(x86.stack_arg_offset(Convention::Cdecl, 2), Some(12));
    assert_eq!(x86.stack_arg_offset(Convention::Fastcall, 1), None);
    assert_eq!(x86.stack_arg_offset(Convention::Fastcall, 2), Some(4));
    assert_eq!(x86.stack_arg_index(Convention::Fastcall, 8), Some(3));
    assert_eq!(x86.stack_arg_index(Convention::Cdecl, 6), None); // не кратно ptr
}
