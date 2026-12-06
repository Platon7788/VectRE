//! Fixture encodings for instructions represented as opaque intrinsics.

use iced_x86::code_asm::*;

/// Инструкции, которые стадия отдаёт в `INTRINSIC`: по одной кодировке на
/// мнемонику из `intrinsic::is_intrinsic`, плюс вторые формы там, где
/// ширина приёмника меняет кодировку.
///
/// Отдельная таблица, а не строки в `covered`: интринсик — не подъём, и
/// перепись обязана считать его отдельно, иначе доля «честно поднятого»
/// росла бы от узлов, за которыми нет семантики.
pub(super) fn intrinsics(bits: u32) -> Vec<(&'static str, Vec<u8>)> {
    let mut out = Vec::new();
    let mut add = |name: &'static str, f: &dyn Fn(&mut CodeAssembler) -> Result<(), IcedError>| {
        let mut a = CodeAssembler::new(bits).expect("assembler");
        f(&mut a).expect(name);
        out.push((name, a.assemble(0x1000).expect("encodes")));
    };

    add("cpuid", &|a| a.cpuid());
    add("rdtsc", &|a| a.rdtsc());
    add("rdtscp", &|a| a.rdtscp());
    add("xgetbv", &|a| a.xgetbv());
    add("int3", &|a| a.int3());
    add("int", &|a| a.int(0x29));

    add("addsd", &|a| a.addsd(xmm0, xmm1));
    add("subsd", &|a| a.subsd(xmm0, xmm1));
    add("mulsd", &|a| a.mulsd(xmm0, xmm1));
    add("divsd", &|a| a.divsd(xmm0, xmm1));
    add("sqrtsd", &|a| a.sqrtsd(xmm0, xmm1));
    add("minsd", &|a| a.minsd(xmm0, xmm1));
    add("maxsd", &|a| a.maxsd(xmm0, xmm1));
    add("addss", &|a| a.addss(xmm0, xmm1));
    add("subss", &|a| a.subss(xmm0, xmm1));
    add("mulss", &|a| a.mulss(xmm0, xmm1));
    add("divss", &|a| a.divss(xmm0, xmm1));
    add("sqrtss", &|a| a.sqrtss(xmm0, xmm1));
    add("comisd", &|a| a.comisd(xmm0, xmm1));
    add("ucomisd", &|a| a.ucomisd(xmm0, xmm1));
    add("comiss", &|a| a.comiss(xmm0, xmm1));
    add("ucomiss", &|a| a.ucomiss(xmm0, xmm1));
    add("cvtsi2sd r32", &|a| a.cvtsi2sd(xmm0, eax));
    add("cvtsi2ss r32", &|a| a.cvtsi2ss(xmm0, eax));
    add("cvttsd2si r32", &|a| a.cvttsd2si(eax, xmm0));
    add("cvtsd2si r32", &|a| a.cvtsd2si(eax, xmm0));
    add("cvttss2si r32", &|a| a.cvttss2si(eax, xmm0));
    add("cvtss2si r32", &|a| a.cvtss2si(eax, xmm0));
    add("cvtss2sd", &|a| a.cvtss2sd(xmm0, xmm1));
    add("cvtsd2ss", &|a| a.cvtsd2ss(xmm0, xmm1));
    add("cmpsd xmm", &|a| a.cmpsd_3(xmm0, xmm1, 0));
    add("cmpss xmm", &|a| a.cmpss(xmm0, xmm1, 0));
    // Формы с памятью: у скалярных ширина памяти сверяется с дорожкой, и
    // без них таблица не проверяла бы, что сверка не отказывает верному —
    // в частности, что целый источник `cvtsi2s*` дорожкой не считается.
    if bits == 64 {
        add("addsd m64", &|a| a.addsd(xmm0, qword_ptr(rax)));
        add("mulss m32", &|a| a.mulss(xmm0, dword_ptr(rax)));
        add("comisd m64", &|a| a.comisd(xmm0, qword_ptr(rax)));
        add("cvtsi2sd m32", &|a| a.cvtsi2sd(xmm0, dword_ptr(rax)));
        add("cvtsi2ss m32", &|a| a.cvtsi2ss(xmm0, dword_ptr(rax)));
        add("cvtsi2sd m64", &|a| a.cvtsi2sd(xmm0, qword_ptr(rax)));
        add("cvtsi2ss m64", &|a| a.cvtsi2ss(xmm0, qword_ptr(rax)));
        add("cvttsd2si m64", &|a| a.cvttsd2si(eax, qword_ptr(rax)));
        add("cvtss2si m32", &|a| a.cvtss2si(rax, dword_ptr(rax)));
        add("cvtss2sd m32", &|a| a.cvtss2sd(xmm0, dword_ptr(rax)));
        add("cvtsd2ss m64", &|a| a.cvtsd2ss(xmm0, qword_ptr(rax)));
    } else {
        add("addsd m64", &|a| a.addsd(xmm0, qword_ptr(eax)));
        add("mulss m32", &|a| a.mulss(xmm0, dword_ptr(eax)));
        add("comisd m64", &|a| a.comisd(xmm0, qword_ptr(eax)));
        add("cvtsi2sd m32", &|a| a.cvtsi2sd(xmm0, dword_ptr(eax)));
        add("cvtsi2ss m32", &|a| a.cvtsi2ss(xmm0, dword_ptr(eax)));
        add("cvttsd2si m64", &|a| a.cvttsd2si(eax, qword_ptr(eax)));
        add("cvtss2si m32", &|a| a.cvtss2si(eax, dword_ptr(eax)));
        add("cvtss2sd m32", &|a| a.cvtss2sd(xmm0, dword_ptr(eax)));
        add("cvtsd2ss m64", &|a| a.cvtsd2ss(xmm0, qword_ptr(eax)));
    }

    // Слово управления SSE: адрес через регистр стека, потому по режимам.
    if bits == 64 {
        add("stmxcsr", &|a| a.stmxcsr(dword_ptr(rsp + 8)));
        add("ldmxcsr", &|a| a.ldmxcsr(dword_ptr(rsp + 8)));
    } else {
        add("stmxcsr", &|a| a.stmxcsr(dword_ptr(esp + 8)));
        add("ldmxcsr", &|a| a.ldmxcsr(dword_ptr(esp + 8)));
    }

    add("addpd", &|a| a.addpd(xmm0, xmm1));
    add("mulpd", &|a| a.mulpd(xmm0, xmm1));
    add("subpd", &|a| a.subpd(xmm0, xmm1));
    add("addps", &|a| a.addps(xmm0, xmm1));
    add("mulps", &|a| a.mulps(xmm0, xmm1));
    add("subps", &|a| a.subps(xmm0, xmm1));
    add("psrldq", &|a| a.psrldq(xmm0, 4));
    add("pslldq", &|a| a.pslldq(xmm0, 4));
    add("psrlq", &|a| a.psrlq(xmm0, 4));
    add("psllq", &|a| a.psllq(xmm0, 4));
    add("psrld", &|a| a.psrld(xmm0, 4));
    add("pslld", &|a| a.pslld(xmm0, 4));
    add("psrlw", &|a| a.psrlw(xmm0, 4));
    add("psllw", &|a| a.psllw(xmm0, 4));
    add("pshufd", &|a| a.pshufd(xmm0, xmm1, 0x1b));
    add("pshufb", &|a| a.pshufb(xmm0, xmm1));
    add("shufps", &|a| a.shufps(xmm0, xmm1, 0x1b));
    add("shufpd", &|a| a.shufpd(xmm0, xmm1, 1));
    add("punpcklbw", &|a| a.punpcklbw(xmm0, xmm1));
    add("punpcklwd", &|a| a.punpcklwd(xmm0, xmm1));
    add("punpckldq", &|a| a.punpckldq(xmm0, xmm1));
    add("punpcklqdq", &|a| a.punpcklqdq(xmm0, xmm1));
    add("punpckhbw", &|a| a.punpckhbw(xmm0, xmm1));
    add("punpckhwd", &|a| a.punpckhwd(xmm0, xmm1));
    add("punpckhdq", &|a| a.punpckhdq(xmm0, xmm1));
    add("punpckhqdq", &|a| a.punpckhqdq(xmm0, xmm1));
    add("pcmpeqb", &|a| a.pcmpeqb(xmm0, xmm1));
    add("pcmpeqw", &|a| a.pcmpeqw(xmm0, xmm1));
    add("pcmpeqd", &|a| a.pcmpeqd(xmm0, xmm1));
    add("pcmpgtb", &|a| a.pcmpgtb(xmm0, xmm1));
    add("pcmpgtw", &|a| a.pcmpgtw(xmm0, xmm1));
    add("pcmpgtd", &|a| a.pcmpgtd(xmm0, xmm1));
    add("pmovmskb", &|a| a.pmovmskb(eax, xmm0));
    add("movmskps", &|a| a.movmskps(eax, xmm0));
    add("movmskpd", &|a| a.movmskpd(eax, xmm0));
    add("paddb", &|a| a.paddb(xmm0, xmm1));
    add("paddw", &|a| a.paddw(xmm0, xmm1));
    add("paddd", &|a| a.paddd(xmm0, xmm1));
    add("paddq", &|a| a.paddq(xmm0, xmm1));
    add("psubb", &|a| a.psubb(xmm0, xmm1));
    add("psubw", &|a| a.psubw(xmm0, xmm1));
    add("psubd", &|a| a.psubd(xmm0, xmm1));
    add("psubq", &|a| a.psubq(xmm0, xmm1));
    add("cvtdq2pd", &|a| a.cvtdq2pd(xmm0, xmm1));
    add("cvtdq2ps", &|a| a.cvtdq2ps(xmm0, xmm1));
    add("cvtps2pd", &|a| a.cvtps2pd(xmm0, xmm1));
    add("cvtpd2ps", &|a| a.cvtpd2ps(xmm0, xmm1));
    add("unpckhpd", &|a| a.unpckhpd(xmm0, xmm1));
    add("unpcklpd", &|a| a.unpcklpd(xmm0, xmm1));
    add("unpckhps", &|a| a.unpckhps(xmm0, xmm1));
    add("unpcklps", &|a| a.unpcklps(xmm0, xmm1));
    add("pextrb", &|a| a.pextrb(eax, xmm0, 1u32));
    add("pextrw", &|a| a.pextrw(eax, xmm0, 1u32));
    add("pextrd", &|a| a.pextrd(eax, xmm0, 1u32));
    add("pinsrb", &|a| a.pinsrb(xmm0, eax, 1u32));
    add("pinsrw", &|a| a.pinsrw(xmm0, eax, 1u32));
    add("pinsrd", &|a| a.pinsrd(xmm0, eax, 1u32));

    // `mov r/m, sreg` — три кода одной честной мнемоники `Mov`, отобранные
    // диспетчером по `Code` раньше неё; здесь все три ширины приёмника.
    add("mov r16, sreg", &|a| a.mov(ax, ds));
    if bits == 64 {
        add("mov m16, sreg", &|a| a.mov(word_ptr(rsp + 8), fs));
    } else {
        add("mov m16, sreg", &|a| a.mov(word_ptr(esp + 8), fs));
    }
    add("mov r32, sreg", &|a| a.mov(eax, gs));
    if bits == 64 {
        add("paddq m128", &|a| a.paddq(xmm0, xmmword_ptr(rax)));
        add("cvtdq2pd m64", &|a| a.cvtdq2pd(xmm0, qword_ptr(rax)));
    } else {
        add("paddq m128", &|a| a.paddq(xmm0, xmmword_ptr(eax)));
        add("cvtdq2pd m64", &|a| a.cvtdq2pd(xmm0, qword_ptr(eax)));
    }

    // Формы с 64-битным общим регистром — другая кодировка, другой
    // интринсик; в 32-битном режиме их нет.
    if bits == 64 {
        add("cvtsi2sd r64", &|a| a.cvtsi2sd(xmm0, rax));
        add("cvtsi2ss r64", &|a| a.cvtsi2ss(xmm0, rax));
        add("cvttsd2si r64", &|a| a.cvttsd2si(rax, xmm0));
        add("cvtsd2si r64", &|a| a.cvtsd2si(rax, xmm0));
        add("cvttss2si r64", &|a| a.cvttss2si(rax, xmm0));
        add("cvtss2si r64", &|a| a.cvtss2si(rax, xmm0));
        add("mov r64, sreg", &|a| a.mov(rax, fs));
        add("pextrq", &|a| a.pextrq(rax, xmm0, 1u32));
        add("pinsrq", &|a| a.pinsrq(xmm0, rax, 1u32));
    }

    out
}
