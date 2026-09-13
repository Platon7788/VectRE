//! Сколько мнемоник лифтер поднимает — числом, а не на ощупь.
//!
//! Перепись существует, чтобы расширение покрытия в A2b было измеримым: без
//! неё «стало лучше» проверяется впечатлением.

use iced_x86::code_asm::*;
use iced_x86::{Decoder, DecoderOptions, Instruction};
use vect_ir::{FuncIr, OpCode};
use vect_lift::Lifter;
use vect_lift::x86::X86Lifter;

/// Инструкции, которые стадия обязана поднимать честно — по одной форме на
/// каждую мнемонику честных веток диспетчера в `x86/mod.rs`, в обоих
/// режимах, и по нескольку там, где форма меняет кодировку или путь
/// (`imul` трёх арностей, память против регистра у SSE, `lock`).
///
/// Таблица растёт только вместе с диспетчером: мнемоника, добавленная туда
/// и не названная здесь, — обещание, которого никто не проверил; названная
/// здесь и не поднятая — красный тест. К закрытию A2b сверено: все сто
/// двадцать шесть мнемоник честных веток названы; условные переходы
/// диспетчер отбирает по `flow_control()`, строковую `cmpsd` — по `Code`,
/// и в списке они есть, хотя `Mnemonic::` их не называет.
fn covered(bits: u32) -> Vec<(&'static str, Vec<u8>)> {
    let mut out = Vec::new();
    let mut add = |name: &'static str, f: &dyn Fn(&mut CodeAssembler) -> Result<(), IcedError>| {
        let mut a = CodeAssembler::new(bits).expect("assembler");
        f(&mut a).expect(name);
        out.push((name, a.assemble(0x1000).expect("encodes")));
    };

    if bits == 64 {
        add("mov", &|a| a.mov(rbx, rax));
        add("add", &|a| a.add(rax, rcx));
        add("sub", &|a| a.sub(rax, rcx));
        add("adc", &|a| a.adc(rax, rcx));
        add("sbb", &|a| a.sbb(rax, rcx));
        add("cmp", &|a| a.cmp(rax, rcx));
        add("and", &|a| a.and(rax, rcx));
        add("or", &|a| a.or(rax, rcx));
        add("xor", &|a| a.xor(rax, rcx));
        add("test", &|a| a.test(rax, rcx));
        add("inc", &|a| a.inc(rax));
        add("dec", &|a| a.dec(rax));
        add("neg", &|a| a.neg(rax));
        add("not", &|a| a.not(rax));
        add("shl", &|a| a.shl(rax, 1u32));
        add("shr", &|a| a.shr(rax, 1u32));
        add("sar", &|a| a.sar(rax, 1u32));
        add("rol", &|a| a.rol(rax, 1u32));
        add("ror", &|a| a.ror(rax, 1u32));
        add("rcl", &|a| a.rcl(rax, 1u32));
        add("rcr", &|a| a.rcr(rax, 1u32));
        add("lea", &|a| a.lea(rax, qword_ptr(rsp + 8)));
        add("movzx", &|a| a.movzx(rax, cl));
        add("movsx", &|a| a.movsx(rax, cl));
        add("push", &|a| a.push(rax));
        add("pop", &|a| a.pop(rax));
        add("pushfq", &|a| a.pushfq());
        add("popfq", &|a| a.popfq());
        add("ret", &|a| a.ret());
        add("leave", &|a| a.leave());
        add("cbw", &|a| a.cbw());
        add("cwde", &|a| a.cwde());
        add("cwd", &|a| a.cwd());
        add("cdq", &|a| a.cdq());
        add("xchg", &|a| a.xchg(rax, rcx));
        add("xadd", &|a| a.xadd(rax, rcx));
        add("bswap", &|a| a.bswap(rax));
        add("cmpxchg", &|a| a.cmpxchg(rax, rcx));
        add("cmpxchg m, r", &|a| a.cmpxchg(qword_ptr(rsp + 8), rcx));
        add("cmpxchg8b", &|a| a.cmpxchg8b(qword_ptr(rsp + 8)));
        // `cmpxchg16b` требует `REX.W`: как `cdqe`/`cqo`, в 32-битном режиме
        // этой кодировки не существует.
        add("cmpxchg16b", &|a| a.cmpxchg16b(xmmword_ptr(rsp + 16)));
        // `imul` — три формы с разной арностью, и одной строкой перепись
        // засвидетельствовала бы только одну из них.
        add("imul", &|a| a.imul(rcx));
        add("imul r, r/m", &|a| a.imul_2(rax, rcx));
        add("imul r, r/m, imm", &|a| a.imul_3(rax, rcx, 0x1234i32));
        add("mul", &|a| a.mul(rcx));
        add("div", &|a| a.div(rcx));
        add("idiv", &|a| a.idiv(rcx));
        // Мнемоники, которых в 32-битном режиме не бывает: у `movsxd` тот же
        // опкод декодер читает там как другую инструкцию, а у `cdqe` и `cqo`
        // без `REX.W` нет самой 64-битной ширины.
        add("movsxd", &|a| a.movsxd(rax, ecx));
        add("cdqe", &|a| a.cdqe());
        add("cqo", &|a| a.cqo());
        // SSE-формы с памятью: адрес через `rsp`, и потому по режимам.
        add("movups r, m", &|a| a.movups(xmm0, xmmword_ptr(rsp + 0x10)));
        add("movups m, r", &|a| a.movups(xmmword_ptr(rsp + 0x10), xmm0));
        add("movaps m, r", &|a| a.movaps(xmmword_ptr(rsp + 0x10), xmm0));
        add("movdqa r, m", &|a| a.movdqa(xmm0, xmmword_ptr(rsp + 0x10)));
        add("movdqu m, r", &|a| a.movdqu(xmmword_ptr(rsp + 0x10), xmm0));
        add("movsd r, m", &|a| a.movsd_2(xmm0, qword_ptr(rsp + 8)));
        add("movsd m, r", &|a| a.movsd_2(qword_ptr(rsp + 8), xmm0));
        add("movss r, m", &|a| a.movss(xmm0, dword_ptr(rsp + 8)));
        add("movss m, r", &|a| a.movss(dword_ptr(rsp + 8), xmm0));
        add("movlpd r, m", &|a| a.movlpd(xmm0, qword_ptr(rsp + 8)));
        add("movlpd m, r", &|a| a.movlpd(qword_ptr(rsp + 8), xmm0));
        add("movlps r, m", &|a| a.movlps(xmm0, qword_ptr(rsp + 8)));
        add("movlps m, r", &|a| a.movlps(qword_ptr(rsp + 8), xmm0));
        add("movhpd r, m", &|a| a.movhpd(xmm0, qword_ptr(rsp + 8)));
        add("movhpd m, r", &|a| a.movhpd(qword_ptr(rsp + 8), xmm0));
        add("movhps r, m", &|a| a.movhps(xmm0, qword_ptr(rsp + 8)));
        add("movhps m, r", &|a| a.movhps(qword_ptr(rsp + 8), xmm0));
        add("movd xmm, m32", &|a| a.movd(xmm0, dword_ptr(rsp + 8)));
        add("movd m32, xmm", &|a| a.movd(dword_ptr(rsp + 8), xmm0));
        add("movq xmm, m64", &|a| a.movq(xmm0, qword_ptr(rsp + 8)));
        add("movq m64, xmm", &|a| a.movq(qword_ptr(rsp + 8), xmm0));
        add("pxor r, m", &|a| a.pxor(xmm0, xmmword_ptr(rsp + 0x10)));
        add("andnps r, m", &|a| a.andnps(xmm0, xmmword_ptr(rsp + 0x10)));
        // Только с REX.W: 64-битного общего регистра в 32-битном режиме нет.
        add("movq xmm, r64", &|a| a.movq(xmm0, rax));
        add("movq r64, xmm", &|a| a.movq(rax, xmm0));
        // Битовые проверки с памятью — по режимам из-за базы адреса; форма с
        // регистровым смещением адресует биты за операндом и потому названа
        // отдельно от формы с непосредственным.
        add("bt m, r", &|a| a.bt(qword_ptr(rsp + 8), rcx));
        add("bts m, imm", &|a| a.bts(qword_ptr(rsp + 8), 3u32));
        add("btr m, r", &|a| a.btr(dword_ptr(rsp + 8), ecx));
        add("btc m, imm", &|a| a.btc(word_ptr(rsp + 8), 3u32));
        // Строковые на восемь байт — только с REX.W.
        add("stosq", &|a| a.stosq());
        add("movsq", &|a| a.movsq());
        add("lodsq", &|a| a.lodsq());
        add("scasq", &|a| a.scasq());
        add("cmpsq", &|a| a.cmpsq());
        add("rep stosq", &|a| a.rep().stosq());
        add("rep movsq", &|a| a.rep().movsq());
        // `lock` — префикс, а не мнемоника; перепись держит его здесь, чтобы
        // форма с ним оставалась поднятой, а не выпала с новым отказом на
        // префикс в какой-нибудь ветке.
        add("lock xadd", &|a| a.lock().xadd(qword_ptr(rsp + 8), rcx));
        add("lock or", &|a| a.lock().or(qword_ptr(rsp + 8), rcx));
        add("lock inc", &|a| a.lock().inc(qword_ptr(rsp + 8)));
        add("lock bts", &|a| a.lock().bts(qword_ptr(rsp + 8), 3u32));
        // Семейство `loop`: условие в счётчике, каждой нужна своя метка.
        add("loop", &|a| {
            let mut l = a.create_label();
            a.loop_(l)?;
            a.set_label(&mut l)?;
            a.nop()
        });
        add("loope", &|a| {
            let mut l = a.create_label();
            a.loope(l)?;
            a.set_label(&mut l)?;
            a.nop()
        });
        add("loopne", &|a| {
            let mut l = a.create_label();
            a.loopne(l)?;
            a.set_label(&mut l)?;
            a.nop()
        });
        add("jrcxz", &|a| {
            let mut l = a.create_label();
            a.jrcxz(l)?;
            a.set_label(&mut l)?;
            a.nop()
        });
    } else {
        add("mov", &|a| a.mov(ebx, eax));
        add("add", &|a| a.add(eax, ecx));
        add("sub", &|a| a.sub(eax, ecx));
        add("adc", &|a| a.adc(eax, ecx));
        add("sbb", &|a| a.sbb(eax, ecx));
        add("cmp", &|a| a.cmp(eax, ecx));
        add("and", &|a| a.and(eax, ecx));
        add("or", &|a| a.or(eax, ecx));
        add("xor", &|a| a.xor(eax, ecx));
        add("test", &|a| a.test(eax, ecx));
        add("inc", &|a| a.inc(eax));
        add("dec", &|a| a.dec(eax));
        add("neg", &|a| a.neg(eax));
        add("not", &|a| a.not(eax));
        add("shl", &|a| a.shl(eax, 1u32));
        add("shr", &|a| a.shr(eax, 1u32));
        add("sar", &|a| a.sar(eax, 1u32));
        add("rol", &|a| a.rol(eax, 1u32));
        add("ror", &|a| a.ror(eax, 1u32));
        add("rcl", &|a| a.rcl(eax, 1u32));
        add("rcr", &|a| a.rcr(eax, 1u32));
        add("lea", &|a| a.lea(eax, dword_ptr(esp + 8)));
        add("movzx", &|a| a.movzx(eax, cl));
        add("movsx", &|a| a.movsx(eax, cl));
        add("push", &|a| a.push(eax));
        add("pop", &|a| a.pop(eax));
        add("pushfd", &|a| a.pushfd());
        add("popfd", &|a| a.popfd());
        add("ret", &|a| a.ret());
        add("leave", &|a| a.leave());
        add("cbw", &|a| a.cbw());
        add("cwde", &|a| a.cwde());
        add("cwd", &|a| a.cwd());
        add("cdq", &|a| a.cdq());
        add("xchg", &|a| a.xchg(eax, ecx));
        add("xadd", &|a| a.xadd(eax, ecx));
        add("bswap", &|a| a.bswap(eax));
        add("cmpxchg", &|a| a.cmpxchg(eax, ecx));
        add("cmpxchg m, r", &|a| a.cmpxchg(dword_ptr(esp + 8), ecx));
        add("cmpxchg8b", &|a| a.cmpxchg8b(qword_ptr(esp + 8)));
        add("imul", &|a| a.imul(ecx));
        add("imul r, r/m", &|a| a.imul_2(eax, ecx));
        add("imul r, r/m, imm", &|a| a.imul_3(eax, ecx, 0x1234i32));
        add("mul", &|a| a.mul(ecx));
        add("div", &|a| a.div(ecx));
        add("idiv", &|a| a.idiv(ecx));
        add("movups r, m", &|a| a.movups(xmm0, xmmword_ptr(esp + 0x10)));
        add("movups m, r", &|a| a.movups(xmmword_ptr(esp + 0x10), xmm0));
        add("movaps m, r", &|a| a.movaps(xmmword_ptr(esp + 0x10), xmm0));
        add("movdqa r, m", &|a| a.movdqa(xmm0, xmmword_ptr(esp + 0x10)));
        add("movdqu m, r", &|a| a.movdqu(xmmword_ptr(esp + 0x10), xmm0));
        add("movsd r, m", &|a| a.movsd_2(xmm0, qword_ptr(esp + 8)));
        add("movsd m, r", &|a| a.movsd_2(qword_ptr(esp + 8), xmm0));
        add("movss r, m", &|a| a.movss(xmm0, dword_ptr(esp + 8)));
        add("movss m, r", &|a| a.movss(dword_ptr(esp + 8), xmm0));
        add("movlpd r, m", &|a| a.movlpd(xmm0, qword_ptr(esp + 8)));
        add("movlpd m, r", &|a| a.movlpd(qword_ptr(esp + 8), xmm0));
        add("movlps r, m", &|a| a.movlps(xmm0, qword_ptr(esp + 8)));
        add("movlps m, r", &|a| a.movlps(qword_ptr(esp + 8), xmm0));
        add("movhpd r, m", &|a| a.movhpd(xmm0, qword_ptr(esp + 8)));
        add("movhpd m, r", &|a| a.movhpd(qword_ptr(esp + 8), xmm0));
        add("movhps r, m", &|a| a.movhps(xmm0, qword_ptr(esp + 8)));
        add("movhps m, r", &|a| a.movhps(qword_ptr(esp + 8), xmm0));
        add("movd xmm, m32", &|a| a.movd(xmm0, dword_ptr(esp + 8)));
        add("movd m32, xmm", &|a| a.movd(dword_ptr(esp + 8), xmm0));
        add("movq xmm, m64", &|a| a.movq(xmm0, qword_ptr(esp + 8)));
        add("movq m64, xmm", &|a| a.movq(qword_ptr(esp + 8), xmm0));
        add("pxor r, m", &|a| a.pxor(xmm0, xmmword_ptr(esp + 0x10)));
        add("andnps r, m", &|a| a.andnps(xmm0, xmmword_ptr(esp + 0x10)));
        add("bt m, r", &|a| a.bt(dword_ptr(esp + 8), ecx));
        add("bts m, imm", &|a| a.bts(dword_ptr(esp + 8), 3u32));
        add("btr m, r", &|a| a.btr(dword_ptr(esp + 8), ecx));
        add("btc m, imm", &|a| a.btc(word_ptr(esp + 8), 3u32));
        add("lock xadd", &|a| a.lock().xadd(dword_ptr(esp + 8), ecx));
        add("lock or", &|a| a.lock().or(dword_ptr(esp + 8), ecx));
        add("lock inc", &|a| a.lock().inc(dword_ptr(esp + 8)));
        add("lock bts", &|a| a.lock().bts(dword_ptr(esp + 8), 3u32));
        // Семейство `loop`: в 32-битном режиме счётчик — `ecx`. `loope`/
        // `loopne` кодируются в 32-битном режиме точно так же, как в
        // 64-битном, и раньше здесь не были названы — пробел самой
        // переписи, а не диспетчера: обе формы уже поднимались, просто
        // никто их здесь не считал.
        add("loop", &|a| {
            let mut l = a.create_label();
            a.loop_(l)?;
            a.set_label(&mut l)?;
            a.nop()
        });
        add("loope", &|a| {
            let mut l = a.create_label();
            a.loope(l)?;
            a.set_label(&mut l)?;
            a.nop()
        });
        add("loopne", &|a| {
            let mut l = a.create_label();
            a.loopne(l)?;
            a.set_label(&mut l)?;
            a.nop()
        });
        add("jecxz", &|a| {
            let mut l = a.create_label();
            a.jecxz(l)?;
            a.set_label(&mut l)?;
            a.nop()
        });
    }

    // SSE между регистрами — одним списком на оба режима: `xmm0..7` и
    // `eax` кодируются одинаково в обоих. Каждая мнемоника с регистровой
    // формой названа, потому что диспетчер отбирает их поимённо; формы с
    // памятью — выше, по режимам, из-за базы адреса.
    type Plain = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    const VECTOR_REGISTER_FORMS: &[(&str, Plain)] = &[
        ("movups", |a| a.movups(xmm0, xmm1)),
        ("movaps", |a| a.movaps(xmm0, xmm1)),
        ("movupd", |a| a.movupd(xmm0, xmm1)),
        ("movapd", |a| a.movapd(xmm0, xmm1)),
        ("movdqa", |a| a.movdqa(xmm0, xmm1)),
        ("movdqu", |a| a.movdqu(xmm0, xmm1)),
        ("movsd r, r", |a| a.movsd_2(xmm0, xmm1)),
        ("movss r, r", |a| a.movss(xmm0, xmm1)),
        ("movd xmm, r32", |a| a.movd(xmm0, eax)),
        ("movd r32, xmm", |a| a.movd(eax, xmm0)),
        ("movq xmm, xmm", |a| a.movq(xmm0, xmm1)),
        ("xorps", |a| a.xorps(xmm0, xmm1)),
        ("xorpd", |a| a.xorpd(xmm0, xmm1)),
        ("pxor", |a| a.pxor(xmm0, xmm1)),
        ("andps", |a| a.andps(xmm0, xmm1)),
        ("andpd", |a| a.andpd(xmm0, xmm1)),
        ("pand", |a| a.pand(xmm0, xmm1)),
        ("andnps", |a| a.andnps(xmm0, xmm1)),
        ("andnpd", |a| a.andnpd(xmm0, xmm1)),
        ("pandn", |a| a.pandn(xmm0, xmm1)),
        ("orps", |a| a.orps(xmm0, xmm1)),
        ("orpd", |a| a.orpd(xmm0, xmm1)),
        ("por", |a| a.por(xmm0, xmm1)),
    ];
    for &(name, build) in VECTOR_REGISTER_FORMS {
        add(name, &build);
    }

    // Битовые проверки в регистрах, строковые до четырёх байт и флаг
    // направления — одним списком на оба режима: `eax`/`ecx` кодируются
    // одинаково, а у строковых операндов нет вовсе — ширину адреса
    // ассемблер берёт из режима, и в каждом получается своя. Строковые
    // названы поимённо все: диспетчер отбирает их так же, и `movsd` с
    // `cmpsd` среди них — те самые, что делят мнемонику с SSE.
    const SCALAR_FORMS: &[(&str, Plain)] = &[
        ("bt", |a| a.bt(eax, ecx)),
        ("bts", |a| a.bts(eax, ecx)),
        ("btr", |a| a.btr(eax, 3u32)),
        ("btc", |a| a.btc(ax, cx)),
        ("shrd", |a| a.shrd(eax, ecx, 3u32)),
        ("shld", |a| a.shld(eax, ecx, cl)),
        ("stosb", |a| a.stosb()),
        ("stosw", |a| a.stosw()),
        ("stosd", |a| a.stosd()),
        ("movsb", |a| a.movsb()),
        ("movsw", |a| a.movsw()),
        ("movsd (string)", |a| a.movsd()),
        ("lodsb", |a| a.lodsb()),
        ("lodsw", |a| a.lodsw()),
        ("lodsd", |a| a.lodsd()),
        ("scasb", |a| a.scasb()),
        ("scasw", |a| a.scasw()),
        ("scasd", |a| a.scasd()),
        ("cmpsb", |a| a.cmpsb()),
        ("cmpsw", |a| a.cmpsw()),
        ("cmpsd (string)", |a| a.cmpsd()),
        ("cld", |a| a.cld()),
        ("std", |a| a.std()),
        // 16-битные `pushf`/`popf` — одним списком: `66 9C`/`66 9D`
        // кодируются одинаково в обоих режимах. В `code_asm` они зовутся
        // `pushf`/`popf` (не `pushfw`/`popfw` — тех имён нет), мнемоника
        // `Pushf`/`Popf`.
        ("pushf", |a| a.pushf()),
        ("popf", |a| a.popf()),
        ("rep stosb", |a| a.rep().stosb()),
        ("rep stosd", |a| a.rep().stosd()),
        ("rep movsb", |a| a.rep().movsb()),
        ("rep movsd", |a| a.rep().movsd()),
        ("rep lodsb", |a| a.rep().lodsb()),
        ("repe cmpsb", |a| a.repe().cmpsb()),
        ("repne scasb", |a| a.repne().scasb()),
        ("repe scasd", |a| a.repe().scasd()),
    ];
    for &(name, build) in SCALAR_FORMS {
        add(name, &build);
    }

    // Условные пересылки — тоже списком: их тридцать две, и различает их
    // только код условия. Диспетчер отбирает их поимённо, а не по коду
    // условия, поэтому перепись обязана назвать каждую: пропущенное имя в
    // диспетчере иначе не заметил бы никто. Формы одни на оба режима, как у
    // передач управления: `al` и `eax` кодируются одинаково в обоих, а
    // ширина приёмника — дело оракула, не переписи.
    const CONDITIONAL_MOVES: &[(&str, Plain)] = &[
        ("sete", |a| a.sete(al)),
        ("setne", |a| a.setne(al)),
        ("setb", |a| a.setb(al)),
        ("setae", |a| a.setae(al)),
        ("setbe", |a| a.setbe(al)),
        ("seta", |a| a.seta(al)),
        ("setl", |a| a.setl(al)),
        ("setge", |a| a.setge(al)),
        ("setle", |a| a.setle(al)),
        ("setg", |a| a.setg(al)),
        ("sets", |a| a.sets(al)),
        ("setns", |a| a.setns(al)),
        ("seto", |a| a.seto(al)),
        ("setno", |a| a.setno(al)),
        ("setp", |a| a.setp(al)),
        ("setnp", |a| a.setnp(al)),
        ("cmove", |a| a.cmove(eax, ecx)),
        ("cmovne", |a| a.cmovne(eax, ecx)),
        ("cmovb", |a| a.cmovb(eax, ecx)),
        ("cmovae", |a| a.cmovae(eax, ecx)),
        ("cmovbe", |a| a.cmovbe(eax, ecx)),
        ("cmova", |a| a.cmova(eax, ecx)),
        ("cmovl", |a| a.cmovl(eax, ecx)),
        ("cmovge", |a| a.cmovge(eax, ecx)),
        ("cmovle", |a| a.cmovle(eax, ecx)),
        ("cmovg", |a| a.cmovg(eax, ecx)),
        ("cmovs", |a| a.cmovs(eax, ecx)),
        ("cmovns", |a| a.cmovns(eax, ecx)),
        ("cmovo", |a| a.cmovo(eax, ecx)),
        ("cmovno", |a| a.cmovno(eax, ecx)),
        ("cmovp", |a| a.cmovp(eax, ecx)),
        ("cmovnp", |a| a.cmovnp(eax, ecx)),
    ];
    for &(name, build) in CONDITIONAL_MOVES {
        add(name, &build);
    }

    // Передачи управления — отдельным списком, потому что каждой нужна метка,
    // и повторить эту обвязку восемнадцать раз значило бы спрятать список за
    // обвязкой. Кодируются одинаково в обоих режимах, поэтому ветвления по
    // ширине здесь нет.
    //
    // Разбирается всё равно только первая инструкция, так что хвост из метки
    // и `nop` на перепись не влияет — он существует, чтобы ассемблеру было
    // куда целиться.
    type Transfer = fn(&mut CodeAssembler, CodeLabel) -> Result<(), IcedError>;
    const TRANSFERS: &[(&str, Transfer)] = &[
        ("jmp", |a, t| a.jmp(t)),
        ("call", |a, t| a.call(t)),
        ("je", |a, t| a.je(t)),
        ("jne", |a, t| a.jne(t)),
        ("jb", |a, t| a.jb(t)),
        ("jae", |a, t| a.jae(t)),
        ("jbe", |a, t| a.jbe(t)),
        ("ja", |a, t| a.ja(t)),
        ("jl", |a, t| a.jl(t)),
        ("jge", |a, t| a.jge(t)),
        ("jle", |a, t| a.jle(t)),
        ("jg", |a, t| a.jg(t)),
        ("js", |a, t| a.js(t)),
        ("jns", |a, t| a.jns(t)),
        ("jo", |a, t| a.jo(t)),
        ("jno", |a, t| a.jno(t)),
        ("jp", |a, t| a.jp(t)),
        ("jnp", |a, t| a.jnp(t)),
    ];
    for &(name, build) in TRANSFERS {
        let mut a = CodeAssembler::new(bits).expect("assembler");
        let mut target = a.create_label();
        build(&mut a, target).expect(name);
        a.set_label(&mut target).expect("label");
        a.nop().expect("nop");
        out.push((name, a.assemble(0x1000).expect("encodes")));
    }

    out
}

/// Инструкции, которые стадия отдаёт в `INTRINSIC`: по одной кодировке на
/// мнемонику из `intrinsic::is_intrinsic`, плюс вторые формы там, где
/// ширина приёмника меняет кодировку.
///
/// Отдельная таблица, а не строки в `covered`: интринсик — не подъём, и
/// перепись обязана считать его отдельно, иначе доля «честно поднятого»
/// росла бы от узлов, за которыми нет семантики.
fn intrinsics(bits: u32) -> Vec<(&'static str, Vec<u8>)> {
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

/// Подсказки: принимаются, как `nop`, и не дают ни одной операции.
fn hints(bits: u32) -> Vec<(&'static str, Vec<u8>)> {
    let mut out = Vec::new();
    let mut add = |name: &'static str, f: &dyn Fn(&mut CodeAssembler) -> Result<(), IcedError>| {
        let mut a = CodeAssembler::new(bits).expect("assembler");
        f(&mut a).expect(name);
        out.push((name, a.assemble(0x1000).expect("encodes")));
    };
    if bits == 64 {
        add("prefetchw", &|a| a.prefetchw(byte_ptr(rax)));
        add("prefetcht0", &|a| a.prefetcht0(byte_ptr(rax)));
        add("prefetcht1", &|a| a.prefetcht1(byte_ptr(rax)));
        add("prefetcht2", &|a| a.prefetcht2(byte_ptr(rax)));
        add("prefetchnta", &|a| a.prefetchnta(byte_ptr(rax)));
    } else {
        add("prefetchw", &|a| a.prefetchw(byte_ptr(eax)));
        add("prefetcht0", &|a| a.prefetcht0(byte_ptr(eax)));
        add("prefetcht1", &|a| a.prefetcht1(byte_ptr(eax)));
        add("prefetcht2", &|a| a.prefetcht2(byte_ptr(eax)));
        add("prefetchnta", &|a| a.prefetchnta(byte_ptr(eax)));
    }
    add("pause", &|a| a.pause());
    add("lfence", &|a| a.lfence());
    add("mfence", &|a| a.mfence());
    add("sfence", &|a| a.sfence());
    add("endbr64", &|a| a.endbr64());
    add("endbr32", &|a| a.endbr32());
    out
}

/// Что лифтер сделал с одной инструкцией.
///
/// Четыре исхода, а не два: «отказался», «поднял в операции», «принял, но
/// не произвёл ни одной операции» и «выдал интринсик». Третий законен для
/// `nop` и подсказок и обязан быть отличим от отказа — иначе тест,
/// названный «отказ, а не молчаливое выпадение», не умеет отличить одно от
/// другого и проходит по обоим. Четвёртый отличим от подъёма по той же
/// причине, что и в переписи по образу: узел без семантики — не подъём,
/// и считать его подъёмом значило бы отчитываться о том, чего нет.
#[derive(Debug, PartialEq, Eq)]
enum Lifted {
    Refused,
    Empty,
    Ops(usize),
    /// Сколько узлов `INTRINSIC` среди операций; обязан быть ровно один.
    Intrinsic(usize),
}

fn lift_one(bits: u32, code: &[u8]) -> Lifted {
    let mut decoder = Decoder::with_ip(bits, code, 0x1000, DecoderOptions::NONE);
    let mut insn = Instruction::default();
    decoder.decode_out(&mut insn);
    let mut ir = FuncIr::new();
    match X86Lifter::new(bits).lift(&insn, &mut ir) {
        Err(_) => Lifted::Refused,
        Ok(()) if ir.is_empty() => Lifted::Empty,
        Ok(()) => {
            let nodes = ir.ops().filter(|(_, op)| matches!(op.code, OpCode::Intrinsic(_))).count();
            if nodes == 0 { Lifted::Ops(ir.len()) } else { Lifted::Intrinsic(nodes) }
        }
    }
}

#[test]
fn every_mnemonic_this_stage_claims_is_actually_lifted() {
    for bits in [64u32, 32] {
        let mut missing = Vec::new();
        for (name, code) in covered(bits) {
            // Ни одна мнемоника переписи не безоперационна, поэтому здесь
            // требуются именно операции: `Empty` для них — такой же провал,
            // как отказ. И `Intrinsic` — тоже: обещание этого списка —
            // подъём, а не узел с честно названными входами.
            if !matches!(lift_one(bits, &code), Lifted::Ops(_)) {
                missing.push(format!("{name} ({bits}-bit)"));
            }
        }
        assert!(missing.is_empty(), "не поднимаются: {missing:?}");
    }
}

#[test]
fn every_intrinsic_mnemonic_yields_exactly_one_opaque_node() {
    for bits in [64u32, 32] {
        let mut wrong = Vec::new();
        for (name, code) in intrinsics(bits) {
            // Ровно один узел: инструкция — одна операция, сколько бы
            // приёмников она ни раздавала. Ноль — выпадение, два — двойной
            // счёт в переписи.
            let got = lift_one(bits, &code);
            if got != Lifted::Intrinsic(1) {
                wrong.push(format!("{name} ({bits}-bit): {got:?}"));
            }
        }
        assert!(wrong.is_empty(), "не интринсик или не один: {wrong:?}");
    }
}

#[test]
fn every_hint_is_accepted_and_produces_nothing() {
    for bits in [64u32, 32] {
        for (name, code) in hints(bits) {
            assert_eq!(lift_one(bits, &code), Lifted::Empty, "{name} ({bits}-bit)");
        }
    }
}

#[test]
fn an_instruction_outside_the_stage_is_refused_not_silently_dropped() {
    // Инструкция, выпавшая из VIR без отказа, превращается в анализ,
    // уверенно рассуждающий о коде, которого он не видел. `hlt` —
    // привилегированная, и в коде пользовательского режима ей делать
    // нечего; интринсиком она не станет.
    let mut a = CodeAssembler::new(64).expect("assembler");
    a.hlt().expect("hlt");
    let code = a.assemble(0x1000).expect("encodes");
    assert_eq!(lift_one(64, &code), Lifted::Refused);
}

#[test]
fn an_indirect_transfer_says_the_target_is_computed_not_that_it_is_zero() {
    use vect_ir::OpCode;

    // `near_branch_target()` отвечает нулём на всякий операнд, который не
    // ближний переход. Подъём, спрашивающий её не глядя, отправлял `jmp rax`
    // на адрес ноль — адреса, которого в образе не было, поданного анализу с
    // тем же видом, что и настоящий. У `call rax` при этом верно считался
    // стек, отчего подделка выглядела здоровой.
    let cases: &[(&str, &[u8], OpCode)] = &[
        ("jmp rax", &[0xFF, 0xE0], OpCode::BranchInd),
        ("jmp [rax]", &[0xFF, 0x20], OpCode::BranchInd),
        ("call rax", &[0xFF, 0xD0], OpCode::CallInd),
        ("call [rax]", &[0xFF, 0x10], OpCode::CallInd),
    ];

    for (name, code, expected) in cases {
        let mut decoder = Decoder::with_ip(64, code, 0x1000, DecoderOptions::NONE);
        let mut insn = Instruction::default();
        decoder.decode_out(&mut insn);
        let mut ir = FuncIr::new();
        X86Lifter::new(64).lift(&insn, &mut ir).unwrap_or_else(|e| panic!("{name}: {e}"));

        let (_, last) = ir.ops().last().expect("хоть одна операция");
        assert_eq!(last.code, *expected, "{name}: не тот опкод передачи управления");
        assert_ne!(
            last.inputs[0].space,
            vect_ir::Space::Const,
            "{name}: цель осталась константой — это и был выдуманный адрес"
        );
    }
}

#[test]
fn an_instruction_with_a_condition_code_that_does_not_branch_is_a_move_not_a_branch() {
    use vect_ir::{OpCode, Space};

    // `setcc` и `cmovcc` несут код условия и никуда не переходят. Отбор
    // условных переходов по наличию кода условия захватывал и их: `cmovs
    // eax, ecx` поднимался как `CBranch 0x0, SF` — пересылка данных,
    // превращённая в ветвление, да ещё с выдуманной целью.
    //
    // Нашлось это прогоном по настоящему notepad.exe, а не тестом: в тысяче
    // инструкций таких нашлось шесть. Пока лифтер их не умел, тест требовал
    // отказа; теперь они поднимаются, и он требует того, ради чего стоял
    // с самого начала: ни одной передачи управления в подъёме и ни одной
    // выдуманной цели. Что пересылка при этом верна, — дело оракула; здесь
    // проверяется её вид.
    //
    // Заодно — что ни одна операция не пишет во флаг: у обеих семей флаги
    // только читаются, и запись туда была бы побочным эффектом, которого у
    // процессора нет.
    let cases: &[(&str, &[u8])] = &[
        // 0f 45 c1 — cmovne eax, ecx
        ("cmovne eax, ecx", &[0x0F, 0x45, 0xC1]),
        // 0f 48 c1 — cmovs eax, ecx
        ("cmovs eax, ecx", &[0x0F, 0x48, 0xC1]),
        // 0f 95 c0 — setne al
        ("setne al", &[0x0F, 0x95, 0xC0]),
    ];
    let flags = vect_lift::x86::regfile::CF.offset..=vect_lift::x86::regfile::OF.offset;

    for (name, code) in cases {
        let mut decoder = Decoder::with_ip(64, code, 0x1000, DecoderOptions::NONE);
        let mut insn = Instruction::default();
        decoder.decode_out(&mut insn);
        let mut ir = FuncIr::new();
        X86Lifter::new(64).lift(&insn, &mut ir).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(!ir.is_empty(), "{name}: пересылка без единой операции");

        for (_, op) in ir.ops() {
            assert!(
                !matches!(
                    op.code,
                    OpCode::Branch
                        | OpCode::CBranch
                        | OpCode::BranchInd
                        | OpCode::Call
                        | OpCode::CallInd
                        | OpCode::Return
                ),
                "{name}: пересылка данных поднята как передача управления ({:?})",
                op.code
            );
            if let Some(out) = op.output {
                assert!(
                    !(out.space == Space::Register && flags.contains(&out.offset)),
                    "{name}: запись во флаг по смещению {}",
                    out.offset
                );
            }
        }
    }
}

#[test]
fn cmovcc_reads_its_memory_source_whether_or_not_it_will_use_it() {
    use vect_ir::OpCode;

    // `cmov r, m` при ложном условии на x86 всё равно обращается к памяти
    // (SDM; на невыделенной странице это #PF). Оракул этого не видит: в его
    // мире чтение без последствий, а страница всегда есть. Поэтому свойство
    // проверяется по виду подъёма: IR не умеет ветвиться внутри инструкции,
    // и `Load` в нём — безусловный по построению. Достаточно, чтобы он был.
    //
    // 48 0f 44 04 24 — cmove rax, [rsp].
    let code = [0x48, 0x0F, 0x44, 0x04, 0x24];
    let mut decoder = Decoder::with_ip(64, &code, 0x1000, DecoderOptions::NONE);
    let mut insn = Instruction::default();
    decoder.decode_out(&mut insn);
    let mut ir = FuncIr::new();
    X86Lifter::new(64).lift(&insn, &mut ir).expect("cmove rax, [rsp]");
    assert!(
        ir.ops().any(|(_, op)| op.code == OpCode::Load),
        "источник в памяти не прочитан — а процессор его читает при любом условии"
    );
}

#[test]
fn the_loop_family_is_lifted_with_the_counter_as_its_condition() {
    use vect_ir::OpCode;
    for (name, code) in [
        ("loop", &[0xE2u8, 0x00][..]),
        ("loope", &[0xE1, 0x00]),
        ("loopne", &[0xE0, 0x00]),
        ("jrcxz", &[0xE3, 0x00]),
    ] {
        let ir = ir_of(code);
        assert!(ir.ops().any(|(_, op)| op.code == OpCode::CBranch), "{name}: нет CBranch");
        assert!(
            ir.ops().any(|(_, op)| op
                .inputs
                .iter()
                .any(|v| v.space == vect_ir::Space::Register && v.offset == 8)),
            "{name}: не читает rcx"
        );
    }
}

#[test]
fn the_string_movsd_and_the_vector_one_are_told_apart_by_encoding() {
    use vect_ir::{OpCode, Space, Varnode};
    use vect_lift::x86::regfile;

    // У iced обе — `Mnemonic::Movsd`: `a5` — `movs dword [rdi], [rsi]`, а
    // `f2 0f 10 c1` — `movsd xmm0, xmm1`. Пока строковая не поднималась,
    // тест требовал от неё отказа; теперь обе поднимаются, и проверяется,
    // что каждая ушла своей дорогой: строковая — `Load` из `rsi` и `Store`,
    // не тронув ни одного xmm; векторная — ни одного обращения к памяти.
    // Значения сверяет оракул; здесь — что диспетчер их не перепутал.
    // `cmpsd` (`a7`) — та же пара, той же проверкой, только без `Store`.
    let si_reg = Varnode::reg(48, 8);
    for (name, code, stores) in [("movsd", [0xA5], true), ("cmpsd", [0xA7], false)] {
        let ir = ir_of(&code);
        assert!(
            ir.ops().any(|(_, op)| op.code == OpCode::Load && op.inputs[0] == si_reg),
            "строковая {name}: нет чтения по rsi"
        );
        assert_eq!(
            ir.ops().any(|(_, op)| op.code == OpCode::Store),
            stores,
            "строковая {name}: запись в память не там, где ей положено быть"
        );
        let touches_xmm = ir.ops().any(|(_, op)| {
            op.output.is_some_and(|o| o.space == Space::Register && o.offset >= regfile::XMM_BASE)
        });
        assert!(!touches_xmm, "строковая {name}: запись в xmm — ушла в SSE");
    }

    let vector = ir_of(&[0xF2, 0x0F, 0x10, 0xC1]);
    assert!(!vector.is_empty(), "векторная movsd не поднялась");
    for (_, op) in vector.ops() {
        assert!(
            !matches!(op.code, OpCode::Load | OpCode::Store),
            "векторная movsd xmm, xmm обратилась к памяти — ушла в строковую"
        );
    }
}

/// Подъём одной инструкции из байтов в 64-битном режиме; отказ — паника.
fn ir_of(code: &[u8]) -> FuncIr {
    let mut decoder = Decoder::with_ip(64, code, 0x1000, DecoderOptions::NONE);
    let mut insn = Instruction::default();
    decoder.decode_out(&mut insn);
    let mut ir = FuncIr::new();
    X86Lifter::new(64).lift(&insn, &mut ir).unwrap_or_else(|e| panic!("{code:02x?}: {e}"));
    ir
}

#[test]
fn a_rep_lift_has_the_loop_shape_the_processor_has() {
    // f3 48 ab — rep stosq. Форма: первая операция управления — CBranch на
    // next; последняя — Branch на сам адрес; между ними ровно один
    // декремент rcx. Мутация без декремента исчерпала бы топливо, без
    // проверки счётчика — не тронула бы память при rcx = 0; обе формы
    // здесь запрещены структурно, а семантика — оракулом.
    use vect_ir::{OpCode, Space};
    let ir = ir_of(&[0xF3, 0x48, 0xAB]);
    let ops: Vec<_> = ir.ops().map(|(_, op)| op.clone()).collect();
    let first_ctl = ops.iter().find(|op| op.code == OpCode::CBranch).expect("CBranch next");
    assert_eq!(first_ctl.inputs[0].offset, 0x1000 + 3, "цель — следующая инструкция");
    let last = ops.last().unwrap();
    assert_eq!(last.code, OpCode::Branch);
    assert_eq!(last.inputs[0].offset, 0x1000, "цель — сама инструкция");
    let decrements = ops
        .iter()
        .filter(|op| {
            op.code == OpCode::IntSub
                && op.output.map(|o| o.space == Space::Register && o.offset == 8).unwrap_or(false)
        })
        .count();
    assert_eq!(decrements, 1, "ровно один декремент rcx");
}

#[test]
fn a_string_op_with_an_address_size_override_or_a_segment_base_is_refused() {
    // `67 ab` — `stosd` по `edi` в 64-битном режиме. Складывать шаг с
    // половиной регистра значило бы считать не тот адрес молча — тот же
    // отказ, что у `effective_address` на префиксе `67`.
    assert_eq!(lift_one(64, &[0x67, 0xAB]), Lifted::Refused, "stosd с префиксом 67");
    // `64 a5` — `movsd` с источником `fs:[rsi]`: базу здесь никто не
    // прибавляет, и выбросить её молча нельзя.
    assert_eq!(lift_one(64, &[0x64, 0xA5]), Lifted::Refused, "movsd с fs:");
}

#[test]
fn the_mmx_forms_of_shared_mnemonics_are_refused() {
    // `pxor`, `movd`, `movq` существуют и для mm-регистров, под теми же
    // мнемониками. У MMX варнода нет, и формы с ним отказывают на операнде,
    // а не поднимаются в запись куда попало.
    let cases: &[(&str, &[u8])] = &[
        // 0f ef c1 — pxor mm0, mm1
        ("pxor mm0, mm1", &[0x0F, 0xEF, 0xC1]),
        // 0f 6e c0 — movd mm0, eax
        ("movd mm0, eax", &[0x0F, 0x6E, 0xC0]),
        // 0f 7e c0 — movd eax, mm0
        ("movd eax, mm0", &[0x0F, 0x7E, 0xC0]),
        // 0f 6f c1 — movq mm0, mm1
        ("movq mm0, mm1", &[0x0F, 0x6F, 0xC1]),
    ];
    for (name, code) in cases {
        assert_eq!(lift_one(64, code), Lifted::Refused, "{name} обязан быть отказом");
    }
}

#[test]
fn a_16_bit_bswap_is_refused_because_its_result_is_undefined() {
    // 66 0f c8 — bswap ax. Кодируется, но SDM оставляет результат
    // неопределённым; на разных процессорах он разный, и любой подъём был бы
    // догадкой об одном из них.
    assert_eq!(lift_one(64, &[0x66, 0x0F, 0xC8]), Lifted::Refused);
}

#[test]
fn a_far_transfer_is_refused_because_its_segment_is_not_modelled() {
    // У дальнего перехода есть селектор сегмента, которого стадия не знает.
    // Сделать вид, что смещения достаточно, — тот же правдоподобный неверный
    // ответ, что и ноль вместо вычисляемой цели.
    // ff /5 — jmp far [rax].
    assert_eq!(lift_one(64, &[0xFF, 0x28]), Lifted::Refused);
}

#[test]
fn a_gs_override_adds_the_segment_base_instead_of_being_dropped() {
    use vect_ir::{OpCode, Space};
    use vect_lift::x86::regfile;

    // 65 48 8b 04 25 30 00 00 00 — mov rax, gs:[0x30]. По этому адресу лежит
    // TEB, а по gs:[0x28] — стековый маркер; в прологах MSVC под x64 они
    // встречаются постоянно. Подъём, выбросивший префикс, читал бы линейный
    // адрес 0x30 с тем же уверенным видом, что и настоящее. Значение базы
    // сверяет оракул; здесь — вид подъёма: база `gs` входит в адрес ровно
    // одним сложением, и `Load` идёт не по голой константе.
    //
    // Вторая форма — RIP-относительная: у неё адрес известен декодеру
    // целиком, и ранний выход из вычисления адреса когда-то обошёл бы
    // сложение с базой. Тест держит обе на одном пути.
    let cases: &[(&str, &[u8])] = &[
        ("mov rax, gs:[0x30]", &[0x65, 0x48, 0x8B, 0x04, 0x25, 0x30, 0x00, 0x00, 0x00]),
        ("mov rax, gs:[rip+0x10]", &[0x65, 0x48, 0x8B, 0x05, 0x10, 0x00, 0x00, 0x00]),
    ];
    for (name, code) in cases {
        let mut decoder = Decoder::with_ip(64, code, 0x1000, DecoderOptions::NONE);
        let mut insn = Instruction::default();
        decoder.decode_out(&mut insn);
        let mut ir = FuncIr::new();
        X86Lifter::new(64).lift(&insn, &mut ir).unwrap_or_else(|e| panic!("{name}: {e}"));

        let reads_base = ir
            .ops()
            .filter(|(_, op)| op.inputs.contains(&regfile::GS_BASE))
            .map(|(_, op)| op.code)
            .collect::<Vec<_>>();
        assert_eq!(reads_base, [OpCode::IntAdd], "{name}: база gs должна войти в адрес один раз");
        let (_, load) = ir.ops().find(|(_, op)| op.code == OpCode::Load).expect("есть Load");
        assert_ne!(load.inputs[0].space, Space::Const, "{name}: адрес — константа, база потеряна");
    }
}

#[test]
fn ds_and_es_overrides_are_accepted_because_their_base_is_zero() {
    // 3e / 26 — явные префиксы `ds:` и `es:` перед mov rax, [rsp+0x10].
    // В плоской модели у них база ноль, и отказывать на них значило бы
    // терять обычную инструкцию из-за байта, который ничего не меняет.
    assert!(matches!(lift_one(64, &[0x3E, 0x48, 0x8B, 0x44, 0x24, 0x10]), Lifted::Ops(_)));
    assert!(matches!(lift_one(64, &[0x26, 0x48, 0x8B, 0x44, 0x24, 0x10]), Lifted::Ops(_)));
}

#[test]
fn a_nop_is_accepted_and_produces_nothing_which_is_not_the_same_as_refused() {
    // `nop` — первая инструкция стадии, законно дающая ноль операций;
    // подсказки из `hints` получили тот же исход позже. Тест закрепляет,
    // что это отдельный исход: если однажды `nop` начнёт отказываться,
    // разница будет видна здесь, а не в чужом падении.
    let mut a = CodeAssembler::new(64).expect("assembler");
    a.nop().expect("nop");
    let code = a.assemble(0x1000).expect("encodes");
    assert_eq!(lift_one(64, &code), Lifted::Empty);
}

#[test]
fn a_loop_with_a_16_bit_counter_is_refused() {
    // Префикс размера адреса `67` в 32-битном режиме даёт `loop`/`jcxz` с
    // 16-битным счётчиком (`cx`, не `ecx`) — `counter_of` знает только
    // 32- и 64-битный счётчик и отказывает, как задокументировано в
    // `x86/mod.rs`. `67 E2 00` — именно эта форма (`Loop_rel8_16_CX` в
    // терминах iced, если разобрать), не «обычный» `loop` с посторонним
    // байтом впереди.
    assert_eq!(lift_one(32, &[0x67, 0xE2, 0x00]), Lifted::Refused, "67 E2 00 (loop, cx)");
    assert_eq!(lift_one(32, &[0x67, 0xE3, 0x00]), Lifted::Refused, "67 E3 00 (jcxz)");
}
