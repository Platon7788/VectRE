//! Fixture encodings for instructions lifted to VIR.

use iced_x86::code_asm::*;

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
pub(super) fn covered(bits: u32) -> Vec<(&'static str, Vec<u8>)> {
    let mut out = Vec::new();
    let mut add = |name: &'static str, f: &dyn Fn(&mut CodeAssembler) -> Result<(), IcedError>| {
        let mut a = CodeAssembler::new(bits).expect("assembler");
        f(&mut a).expect(name);
        out.push((name, a.assemble(0x1000).expect("encodes")));
    };

    if bits == 64 {
        add("tzcnt", &|a| a.tzcnt(rax, rcx));
        add("lzcnt", &|a| a.lzcnt(rax, rcx));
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
        ("lahf", |a| a.lahf()),
        ("sahf", |a| a.sahf()),
        // 16-bit 66 9C/66 9D encode identically in both modes;
        // code_asm calls them pushf/popf, mnemonics Pushf/Popf.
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
    add("tzcnt r16", &|a| a.tzcnt(ax, cx));
    add("lzcnt r16", &|a| a.lzcnt(ax, cx));
    add("tzcnt r32", &|a| a.tzcnt(eax, ecx));
    add("lzcnt r32", &|a| a.lzcnt(eax, ecx));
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
