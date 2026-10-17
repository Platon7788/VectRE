use iced_x86::code_asm::*;
use vect_analysis::{CodeSource, FunctionChunks, discover_functions};
use vect_disasm::Disassembler;

const ORIGIN: u64 = 0x1_4000_1000;

struct Slice {
    base: u64,
    bytes: Vec<u8>,
}

impl CodeSource for Slice {
    fn bytes_at(&self, addr: u64, len: usize) -> Option<std::borrow::Cow<'_, [u8]>> {
        let off = usize::try_from(addr.checked_sub(self.base)?).ok()?;
        let end = off.checked_add(len)?;
        (end <= self.bytes.len()).then(|| std::borrow::Cow::Borrowed(&self.bytes[off..end]))
    }

    fn is_executable(&self, addr: u64) -> bool {
        (self.base..self.base + self.bytes.len() as u64).contains(&addr)
    }
}

#[test]
fn a_direct_call_makes_its_target_a_function() {
    let mut a = CodeAssembler::new(64).expect("assembler");
    let mut callee = a.create_label();
    a.call(callee).expect("call");
    a.ret().expect("ret");
    a.set_label(&mut callee).expect("label");
    a.mov(rax, 7i64).expect("mov");
    a.ret().expect("ret");
    let code = Slice { base: ORIGIN, bytes: a.assemble(ORIGIN).expect("encodes") };

    let dis = Disassembler::new(64).expect("valid bitness");
    let found = discover_functions(&code, &dis, &[ORIGIN], &[]);

    assert_eq!(found.len(), 2, "the entry and the thing it calls");
    assert_eq!(found[0], ORIGIN);
    assert!(found[1] > ORIGIN);
}

#[test]
fn results_are_sorted_and_deduplicated() {
    let mut a = CodeAssembler::new(64).expect("assembler");
    let mut callee = a.create_label();
    a.call(callee).expect("first call");
    a.call(callee).expect("second call to the same place");
    a.ret().expect("ret");
    a.set_label(&mut callee).expect("label");
    a.ret().expect("ret");
    let code = Slice { base: ORIGIN, bytes: a.assemble(ORIGIN).expect("encodes") };

    let dis = Disassembler::new(64).expect("valid bitness");
    let found = discover_functions(&code, &dis, &[ORIGIN], &[]);

    assert_eq!(found.len(), 2);
    assert!(found.windows(2).all(|w| w[0] < w[1]), "sorted, no duplicates");
}

#[test]
fn pdata_bounds_seeded_explicitly_by_the_caller_are_found() {
    // C4: `discover_functions` больше не сеет из `bounds` сам, чтобы
    // фрагмент с `UNW_FLAG_CHAININFO` не становился функцией. Кто хочет
    // сеять из `.pdata` — сеет сам, отфильтровав фрагменты; здесь
    // фильтровать нечего, добавляем начала обеих записей в `seeds`.
    let mut a = CodeAssembler::new(64).expect("assembler");
    a.ret().expect("ret");
    a.nop().expect("padding");
    a.mov(rax, 1i64).expect("orphan body");
    a.ret().expect("ret");
    let bytes = a.assemble(ORIGIN).expect("encodes");
    let orphan = ORIGIN + 2;
    let code = Slice { base: ORIGIN, bytes };

    let dis = Disassembler::new(64).expect("valid bitness");
    let found = discover_functions(&code, &dis, &[ORIGIN, orphan], &[(orphan, orphan + 8)]);

    assert!(found.contains(&ORIGIN));
    assert!(found.contains(&orphan), ".pdata declares it and the caller seeded it");
}

#[test]
fn a_seed_outside_executable_memory_is_dropped() {
    let code = Slice {
        base: ORIGIN,
        bytes: CodeAssembler::new(64)
            .and_then(|mut a| {
                a.ret()?;
                a.assemble(ORIGIN)
            })
            .expect("encodes"),
    };
    let dis = Disassembler::new(64).expect("valid bitness");

    let found = discover_functions(&code, &dis, &[ORIGIN, ORIGIN + 0x10_0000], &[]);
    assert_eq!(found, vec![ORIGIN]);
}

#[test]
fn no_seeds_means_no_functions_rather_than_a_linear_sweep() {
    let code = Slice {
        base: ORIGIN,
        bytes: CodeAssembler::new(64)
            .and_then(|mut a| {
                a.ret()?;
                a.assemble(ORIGIN)
            })
            .expect("encodes"),
    };
    let dis = Disassembler::new(64).expect("valid bitness");

    assert!(discover_functions(&code, &dis, &[], &[]).is_empty());
}

// ---------------------------------------------------------------------------
// Указатели на функции: как значение, таблицей в данных, таблицей переходов
// и хвостовым вызовом (стадия B0, задача 5: корпус с PDB показал, что без
// них lua на x86 виден на десятую часть).
// ---------------------------------------------------------------------------

/// Образ из кода и данных: код исполняем, данные — нет, читаются оба.
struct Memory {
    code: (u64, Vec<u8>),
    data: (u64, Vec<u8>),
}

impl Memory {
    fn slice(region: &(u64, Vec<u8>), addr: u64, len: usize) -> Option<&[u8]> {
        let off = usize::try_from(addr.checked_sub(region.0)?).ok()?;
        let end = off.checked_add(len)?;
        (end <= region.1.len()).then(|| &region.1[off..end])
    }
}

impl CodeSource for Memory {
    /// Байт кода — только из `code`, даже если `data` (заголовок `MZ` по
    /// базе) накрывает тот же адрес: окно у конца кода, которое не
    /// уместилось в `code`, не должно молча прочитаться нулями из `data`.
    fn bytes_at(&self, addr: u64, len: usize) -> Option<std::borrow::Cow<'_, [u8]>> {
        if self.is_executable(addr) {
            Self::slice(&self.code, addr, len).map(std::borrow::Cow::Borrowed)
        } else {
            Self::slice(&self.data, addr, len).map(std::borrow::Cow::Borrowed)
        }
    }

    fn is_executable(&self, addr: u64) -> bool {
        (self.code.0..self.code.0 + self.code.1.len() as u64).contains(&addr)
    }
}

const X86_CODE: u64 = 0x40_1000;
const X86_DATA: u64 = 0x40_3000;

fn le32(v: u64) -> [u8; 4] {
    (v as u32).to_le_bytes()
}

#[test]
fn a_function_pushed_as_an_argument_is_a_function() {
    // x86: `push offset callee; call sink; ret` — так `pmain` уходит в
    // `lua_pcallk`. `sink` зовёт по указателю, целью прямого вызова callee
    // не бывает.
    let mut a = CodeAssembler::new(32).expect("assembler");
    let mut sink = a.create_label();
    let mut callee = a.create_label();
    a.push(0x1234_5678i32).expect("placeholder: imm32, not imm8");
    a.call(sink).expect("call");
    a.ret().expect("ret");
    a.set_label(&mut sink).expect("label");
    a.mov(eax, dword_ptr(esp + 4)).expect("load the pointer");
    a.call(eax).expect("indirect call");
    a.ret().expect("ret");
    a.set_label(&mut callee).expect("label");
    a.mov(eax, 7).expect("body");
    a.ret().expect("ret");
    let mut bytes = a.assemble(X86_CODE).expect("encodes");
    let callee_addr = X86_CODE + bytes.len() as u64 - 6;
    // `push imm32` — 68 xx xx xx xx: вписываем адрес callee.
    bytes[1..5].copy_from_slice(&le32(callee_addr));
    let code = Memory { code: (X86_CODE, bytes), data: (X86_DATA, vec![]) };

    let dis = Disassembler::new(32).expect("valid bitness");
    let found = discover_functions(&code, &dis, &[X86_CODE], &[]);
    assert!(found.contains(&callee_addr), "{found:x?}");
    assert_eq!(found.len(), 3, "entry, sink, callee: {found:x?}");
}

#[test]
fn a_pointer_only_function_with_an_seh_prologue_is_a_function_x86() {
    // `push offset cb; call helper; ret` — cb известна только по указателю
    // и начинается прологом SEH: `mov eax,fs:[0]`. Смещение от базы `fs` —
    // не адрес образа, и `sane_function` не вправе отбросить cb за
    // «обращение по адресу 0» (финальная рецензия B0).
    let mut a = CodeAssembler::new(32).expect("assembler");
    let mut helper = a.create_label();
    let mut cb = a.create_label();
    a.push(0x1234_5678i32).expect("placeholder: imm32");
    a.call(helper).expect("call");
    a.ret().expect("ret");
    a.set_label(&mut helper).expect("label");
    a.mov(eax, dword_ptr(esp + 4)).expect("load the pointer");
    a.call(eax).expect("indirect call");
    a.ret().expect("ret");
    a.set_label(&mut cb).expect("label");
    a.mov(eax, dword_ptr(0).fs()).expect("mov eax,fs:[0]");
    a.push(eax).expect("push");
    a.mov(dword_ptr(0).fs(), esp).expect("mov fs:[0],esp");
    a.mov(eax, dword_ptr(eax)).expect("body");
    a.ret().expect("ret");
    let mut bytes = a.assemble(X86_CODE).expect("encodes");
    let cb_addr = X86_CODE + 5 + 5 + 1 + 4 + 2 + 1;
    bytes[1..5].copy_from_slice(&le32(cb_addr));
    let code = Memory { code: (X86_CODE, bytes), data: (X86_DATA, vec![]) };

    let dis = Disassembler::new(32).expect("valid bitness");
    let found = discover_functions(&code, &dis, &[X86_CODE], &[]);
    assert!(found.contains(&cb_addr), "the SEH callback is dropped: {found:x?}");
    assert_eq!(found.len(), 3, "entry, helper, cb: {found:x?}");
}

#[test]
fn a_pointer_only_function_reading_the_peb_is_a_function_x64() {
    // То же на x64: `lea rcx,[cb]; call helper; ret`, cb начинается
    // `mov rax,gs:[60h]` (`__readgsqword(0x60)` — PEB).
    let mut a = CodeAssembler::new(64).expect("assembler");
    let mut helper = a.create_label();
    let mut cb = a.create_label();
    a.lea(rcx, qword_ptr(cb)).expect("lea rcx,[cb]");
    a.call(helper).expect("call");
    a.ret().expect("ret");
    a.set_label(&mut helper).expect("label");
    a.call(rcx).expect("indirect call");
    a.ret().expect("ret");
    a.set_label(&mut cb).expect("label");
    a.mov(rax, qword_ptr(0x60).gs()).expect("mov rax,gs:[60h]");
    a.mov(eax, dword_ptr(rax + 0x30)).expect("body");
    a.ret().expect("ret");
    let bytes = a.assemble(ORIGIN).expect("encodes");
    // lea (7) + call (5) + ret (1) + call rcx (2) + ret (1).
    let cb_addr = ORIGIN + 16;
    let code = Slice { base: ORIGIN, bytes };

    let dis = Disassembler::new(64).expect("valid bitness");
    let found = discover_functions(&code, &dis, &[ORIGIN], &[]);
    assert!(found.contains(&cb_addr), "the PEB reader is dropped: {found:x?}");
    assert_eq!(found.len(), 3, "entry, helper, cb: {found:x?}");
}

#[test]
fn an_immediate_that_is_not_code_does_not_invent_a_function() {
    // Число вне образа — не адрес, хоть в `push`, хоть в `mov`.
    let mut a = CodeAssembler::new(32).expect("assembler");
    a.push(0x1234_5678i32).expect("push");
    a.mov(eax, 0x1234_5678u32).expect("mov");
    a.ret().expect("ret");
    let bytes = a.assemble(X86_CODE).expect("encodes");
    let code = Memory { code: (X86_CODE, bytes), data: (X86_DATA, vec![]) };
    let dis = Disassembler::new(32).expect("valid bitness");
    assert_eq!(discover_functions(&code, &dis, &[X86_CODE], &[]), vec![X86_CODE]);
}

#[test]
fn a_pointer_table_in_data_reached_through_call_names_its_functions() {
    // `call [ops + eax*4]` — три функции, встроенное целое (`10`), ещё одна
    // функция, потом длинный хвост нулей. По правилу C1 одинокое маленькое
    // целое таблицу не обрывает (иначе Rust-vtable отдал бы только `drop`,
    // без методов за `size`/`align`) — дочитываем до всех четырёх адресов;
    // хвост из [`MAX_NON_POINTER_RUN`] нулей закрывает обход.
    let mut a = CodeAssembler::new(32).expect("assembler");
    let mut f1 = a.create_label();
    let mut f2 = a.create_label();
    let mut f3 = a.create_label();
    let mut f4 = a.create_label();
    a.call(dword_ptr(eax * 4 + X86_DATA as u32)).expect("call through the table");
    a.ret().expect("ret");
    for f in [&mut f1, &mut f2, &mut f3, &mut f4] {
        a.set_label(f).expect("label");
        a.mov(eax, 1).expect("body");
        a.ret().expect("ret");
    }
    let bytes = a.assemble(X86_CODE).expect("encodes");
    let funcs: Vec<u64> = (0..4).map(|i| X86_CODE + 8 + i * 6).collect();
    let mut data = Vec::new();
    for f in &funcs[..3] {
        data.extend_from_slice(&le32(*f));
    }
    data.extend_from_slice(&[0x0A, 0x00, 0x00, 0x00]); // встроенное целое: обход продолжается
    data.extend_from_slice(&le32(funcs[3]));
    for _ in 0..12 {
        data.extend_from_slice(&[0, 0, 0, 0]);
    }
    let code = Memory { code: (X86_CODE, bytes), data: (X86_DATA, data) };

    let dis = Disassembler::new(32).expect("valid bitness");
    let found = discover_functions(&code, &dis, &[X86_CODE], &[]);
    assert_eq!(found, vec![X86_CODE, funcs[0], funcs[1], funcs[2], funcs[3]], "{found:x?}");
}

#[test]
fn an_seh_scope_table_is_not_a_pointer_table() {
    // `push offset scopetable` из пролога с `_except_handler4`: таблица
    // начинается с `-2`, и её указатели на середины функции не читаются.
    let mut a = CodeAssembler::new(32).expect("assembler");
    a.push(X86_DATA as i32).expect("push offset scopetable");
    a.ret().expect("ret");
    a.nop().expect("filter body");
    a.ret().expect("ret");
    let bytes = a.assemble(X86_CODE).expect("encodes");
    let inside = X86_CODE + 6;
    let mut data = Vec::new();
    data.extend_from_slice(&le32(0xFFFF_FFFE));
    data.extend_from_slice(&le32(inside));
    data.extend_from_slice(&le32(inside + 1));
    let code = Memory { code: (X86_CODE, bytes), data: (X86_DATA, data) };

    let dis = Disassembler::new(32).expect("valid bitness");
    assert_eq!(discover_functions(&code, &dis, &[X86_CODE], &[]), vec![X86_CODE]);
}

#[test]
fn calls_inside_switch_cases_behind_an_x86_jump_table_are_seen() {
    // `jmp [table + eax*4]`, таблица в `.text` за функцией, в одном из
    // `case` — `call callee`. Блоки `case` функциями не становятся, callee —
    // становится.
    let mut a = CodeAssembler::new(32).expect("assembler");
    let mut case0 = a.create_label();
    let mut case1 = a.create_label();
    let mut callee = a.create_label();
    let mut table = a.create_label();
    a.jmp(dword_ptr(eax * 4 + 0x1234_5678u32)).expect("jmp through the table");
    a.set_label(&mut case0).expect("label");
    a.mov(eax, 0).expect("case 0");
    a.ret().expect("ret");
    a.set_label(&mut case1).expect("label");
    a.call(callee).expect("case 1 calls");
    a.ret().expect("ret");
    a.set_label(&mut callee).expect("label");
    a.mov(eax, 9).expect("body");
    a.ret().expect("ret");
    a.set_label(&mut table).expect("label");
    a.db(&[0; 12]).expect("table placeholder");
    let mut bytes = a.assemble(X86_CODE).expect("encodes");
    let case0_addr = X86_CODE + 7;
    let case1_addr = case0_addr + 6;
    let callee_addr = case1_addr + 6;
    let table_addr = callee_addr + 6;
    bytes[3..7].copy_from_slice(&le32(table_addr));
    let t = (table_addr - X86_CODE) as usize;
    bytes[t..t + 4].copy_from_slice(&le32(case0_addr));
    bytes[t + 4..t + 8].copy_from_slice(&le32(case1_addr));
    bytes[t + 8..t + 12].copy_from_slice(&[0xCC; 4]); // за таблицей — не адрес
    let code = Memory { code: (X86_CODE, bytes), data: (X86_DATA, vec![]) };

    let dis = Disassembler::new(32).expect("valid bitness");
    let found = discover_functions(&code, &dis, &[X86_CODE], &[]);
    assert_eq!(found, vec![X86_CODE, callee_addr], "{found:x?}");
}

#[test]
fn calls_inside_switch_cases_behind_an_x64_rva_table_are_seen() {
    // x64: `lea rdx,[rip+__ImageBase]; mov ecx,[rdx+rax*4+table]; add rcx,rdx;
    // jmp rcx`. База узнаётся по `MZ`; таблица — RVA блоков `case`.
    const BASE: u64 = 0x1_4000_0000;
    const CODE: u64 = BASE + 0x1000;
    // lea rdx,[rip-0x1007]: 48 8D 15 disp32 (7 байт, следующая — CODE+7).
    let mut bytes: Vec<u8> = vec![0x48, 0x8D, 0x15];
    bytes.extend_from_slice(&(-(0x1007i32)).to_le_bytes());
    let mut a = CodeAssembler::new(64).expect("assembler");
    let mut case0 = a.create_label();
    let mut callee = a.create_label();
    a.mov(ecx, dword_ptr(rdx + rax * 4 + 0x2000)).expect("load rva");
    a.add(rcx, rdx).expect("add");
    a.jmp(rcx).expect("jmp");
    a.set_label(&mut case0).expect("label");
    a.call(callee).expect("case calls");
    a.ret().expect("ret");
    a.set_label(&mut callee).expect("label");
    a.mov(eax, 9).expect("body");
    a.ret().expect("ret");
    bytes.extend(a.assemble(CODE + 7).expect("encodes"));
    let case0_addr = CODE + 7 + 7 + 3 + 2;
    let callee_addr = case0_addr + 6;
    // Данные: заголовок с `MZ` по базе, таблица RVA по base+0x2000. Код
    // лежит по CODE, и `Memory` отдаёт его раньше данных.
    let mut data = vec![0u8; 0x2000 + 8];
    data[0] = b'M';
    data[1] = b'Z';
    data[0x2000..0x2004].copy_from_slice(&le32(case0_addr - BASE));
    data[0x2004..0x2008].copy_from_slice(&le32(0x0FFF_FFFF)); // за образом — конец
    let code = Memory { code: (CODE, bytes), data: (BASE, data) };

    let dis = Disassembler::new(64).expect("valid bitness");
    let found = discover_functions(&code, &dis, &[CODE], &[]);
    assert_eq!(found, vec![CODE, callee_addr], "{found:x?}");
}

#[test]
fn a_jump_out_of_the_pdata_range_into_no_range_is_a_tail_call() {
    // x64: `f: jmp g`, g — листовая функция без записи в `.pdata`.
    let mut a = CodeAssembler::new(64).expect("assembler");
    let mut g = a.create_label();
    a.mov(eax, 1).expect("body");
    a.jmp(g).expect("tail call");
    a.int3().expect("padding");
    a.set_label(&mut g).expect("label");
    a.mov(eax, 2).expect("body");
    a.ret().expect("ret");
    let bytes = a.assemble(ORIGIN).expect("encodes");
    let g_addr = ORIGIN + 5 + 2 + 1;
    let code = Slice { base: ORIGIN, bytes };
    let dis = Disassembler::new(64).expect("valid bitness");

    // С границами `.pdata` у f — хвостовой вызов. C4: `.pdata`-старты
    // сеет вызывающий; здесь f — единственный ORIGIN, g находится через
    // tail_jumps как «вне всех bounds».
    let found = discover_functions(&code, &dis, &[ORIGIN], &[(ORIGIN, ORIGIN + 7)]);
    assert_eq!(found, vec![ORIGIN, g_addr], "{found:x?}");
    // Цель внутри чужого диапазона `.pdata` — фрагмент функции, не вызов.
    // Вызывающий сеет и `g_addr - 1` как отдельную `.pdata`-запись.
    let found = discover_functions(
        &code,
        &dis,
        &[ORIGIN, g_addr - 1],
        &[(ORIGIN, ORIGIN + 7), (g_addr - 1, g_addr + 8)],
    );
    assert_eq!(found, vec![ORIGIN, g_addr - 1], "{found:x?}");
    // Без `.pdata` вовсе (x86) правила нет.
    let found = discover_functions(&code, &dis, &[ORIGIN], &[]);
    assert_eq!(found, vec![ORIGIN], "{found:x?}");
}

/// `call` в середину функции с записью `.pdata` — код той функции, не
/// новая: компилятор x64 так не зовёт, VMP зовёт тысячами (CRASH-CLM,
/// `clmods64.dll`). Без `.pdata` (x86) цель вызова — функция, как всегда.
#[test]
fn a_call_into_the_middle_of_a_pdata_function_is_not_a_function() {
    let mut a = CodeAssembler::new(64).expect("assembler");
    let mut mid = a.create_label();
    a.call(mid).expect("call");
    a.ret().expect("ret");
    a.nop().expect("g");
    a.nop().expect("g");
    a.set_label(&mut mid).expect("label");
    a.mov(eax, 2).expect("body");
    a.ret().expect("ret");
    let bytes = a.assemble(ORIGIN).expect("encodes");
    let g = ORIGIN + 5 + 1;
    let end = ORIGIN + bytes.len() as u64;
    let code = Slice { base: ORIGIN, bytes };
    let dis = Disassembler::new(64).expect("valid bitness");

    let found = discover_functions(&code, &dis, &[ORIGIN, g], &[(ORIGIN, g), (g, end)]);
    assert_eq!(found, vec![ORIGIN, g], "{found:x?}");
    let found = discover_functions(&code, &dis, &[ORIGIN], &[]);
    assert_eq!(found, vec![ORIGIN, g + 2], "{found:x?}");
}

#[test]
fn a_function_without_pdata_is_bounded_by_the_next_range_for_tail_calls() {
    // f без записи `.pdata`, за ней h с записью; `jmp g` вперёд за h — вызов.
    let mut a = CodeAssembler::new(64).expect("assembler");
    let mut g = a.create_label();
    let mut h = a.create_label();
    a.mov(eax, 1).expect("f body");
    a.jmp(g).expect("tail call forward");
    a.set_label(&mut h).expect("label");
    a.ret().expect("h");
    a.set_label(&mut g).expect("label");
    a.ret().expect("g");
    let bytes = a.assemble(ORIGIN).expect("encodes");
    let h_addr = ORIGIN + 5 + 2;
    let g_addr = h_addr + 1;
    let code = Slice { base: ORIGIN, bytes };
    let dis = Disassembler::new(64).expect("valid bitness");

    // C4: h — `.pdata`-запись, сеет её вызывающий.
    let found = discover_functions(&code, &dis, &[ORIGIN, h_addr], &[(h_addr, h_addr + 1)]);
    assert_eq!(found, vec![ORIGIN, h_addr, g_addr], "{found:x?}");
}

#[test]
fn a_jump_table_entry_named_as_a_value_stays_a_block_of_its_function() {
    // Тот же `switch`, но `case 1` кладёт адрес `case 0` в регистр
    // (`mov eax, offset case0`) — так после `call` в noreturn-функцию
    // `recover_cfg` читает элементы таблицы как непосредственные операнды.
    // Блок `case` — не функция.
    let mut a = CodeAssembler::new(32).expect("assembler");
    let mut case0 = a.create_label();
    let mut case1 = a.create_label();
    let mut table = a.create_label();
    a.jmp(dword_ptr(eax * 4 + 0x1234_5678u32)).expect("jmp through the table");
    a.set_label(&mut case0).expect("label");
    a.mov(eax, 0).expect("case 0");
    a.ret().expect("ret");
    a.set_label(&mut case1).expect("label");
    a.mov(eax, 0x1234_5678u32).expect("case 1: mov eax, offset case0");
    a.ret().expect("ret");
    a.set_label(&mut table).expect("label");
    a.db(&[0; 12]).expect("table placeholder");
    let mut bytes = a.assemble(X86_CODE).expect("encodes");
    let case0_addr = X86_CODE + 7;
    let case1_addr = case0_addr + 6;
    let table_addr = case1_addr + 6;
    bytes[3..7].copy_from_slice(&le32(table_addr));
    let m = (case1_addr - X86_CODE) as usize;
    bytes[m + 1..m + 5].copy_from_slice(&le32(case0_addr));
    let t = (table_addr - X86_CODE) as usize;
    bytes[t..t + 4].copy_from_slice(&le32(case0_addr));
    bytes[t + 4..t + 8].copy_from_slice(&le32(case1_addr));
    bytes[t + 8..t + 12].copy_from_slice(&[0xCC; 4]);
    let code = Memory { code: (X86_CODE, bytes), data: (X86_DATA, vec![]) };

    let dis = Disassembler::new(32).expect("valid bitness");
    let found = discover_functions(&code, &dis, &[X86_CODE], &[]);
    assert_eq!(found, vec![X86_CODE], "{found:x?}");
}

// ---------------------------------------------------------------------------
// Ловушки (корпус B0, задача 6): адреса, которые выглядят как функции, но
// ими не являются.

#[test]
fn a_call_to_its_own_next_instruction_is_not_a_function() {
    // `call $+5; pop rax; add rax, 8; jmp rax` — get-PC: «вызванное» — это
    // следующая инструкция той же функции, и в списке функций её нет.
    let mut a = CodeAssembler::new(64).expect("assembler");
    let mut here = a.create_label();
    let mut real = a.create_label();
    a.call(here).expect("call $+5");
    a.set_label(&mut here).expect("label");
    a.pop(rax).expect("pop");
    a.add(rax, 8).expect("add");
    a.jmp(rax).expect("jmp rax");
    a.int3().expect("junk");
    a.lea(eax, dword_ptr(rcx + 3)).expect("body");
    a.ret().expect("ret");
    a.call(real).expect("a real call, for contrast");
    a.ret().expect("ret");
    a.set_label(&mut real).expect("label");
    a.ret().expect("ret");
    let bytes = a.assemble(ORIGIN).expect("encodes");
    let real_addr = ORIGIN + bytes.len() as u64 - 1;
    let code = Slice { base: ORIGIN, bytes };

    let dis = Disassembler::new(64).expect("valid bitness");
    let found = discover_functions(&code, &dis, &[ORIGIN, ORIGIN + 17], &[]);
    assert!(
        !found.contains(&(ORIGIN + 5)),
        "the pop after `call $+5` is not a function: {found:x?}"
    );
    assert!(found.contains(&real_addr), "a call five bytes further on is: {found:x?}");
}

#[test]
fn an_address_pushed_and_returned_to_is_a_jump_not_a_function_x64() {
    // `lea rax,[tail]; push rax; ret` — это `jmp tail`; `tail` — продолжение
    // той же функции. Рядом для контраста — `lea rcx,[f]` без `push/ret`,
    // взятый как значение по-настоящему: `f` функцией остаётся.
    let mut a = CodeAssembler::new(64).expect("assembler");
    let mut tail = a.create_label();
    let mut f = a.create_label();
    a.lea(rcx, qword_ptr(f)).expect("lea rcx,[f]");
    a.lea(rax, qword_ptr(tail)).expect("lea rax,[tail]");
    a.push(rax).expect("push rax");
    a.ret().expect("ret");
    a.set_label(&mut tail).expect("label");
    a.lea(eax, dword_ptr(rcx + 2)).expect("tail body");
    a.ret().expect("ret");
    a.set_label(&mut f).expect("label");
    a.mov(eax, 7).expect("f body");
    a.ret().expect("ret");
    let bytes = a.assemble(ORIGIN).expect("encodes");
    let f_addr = ORIGIN + bytes.len() as u64 - 6;
    let tail_addr = f_addr - 4;
    let code = Slice { base: ORIGIN, bytes };

    let dis = Disassembler::new(64).expect("valid bitness");
    let found = discover_functions(&code, &dis, &[ORIGIN], &[]);
    assert!(!found.contains(&tail_addr), "push/ret target promoted: {found:x?}");
    assert!(found.contains(&f_addr), "a plain lea of code is still a function: {found:x?}");
}

#[test]
fn an_address_pushed_and_returned_to_is_a_jump_not_a_function_x86() {
    // `push offset tail; ret` — то же на x86, где `push imm32` несёт адрес сам.
    // За хвостом — выравнивание и ещё одна функция, как в настоящем exe:
    // без них окно `plausible_code` у конца образа слишком коротко, чтобы
    // хвост вообще был похож на функцию.
    let mut a = CodeAssembler::new(32).expect("assembler");
    a.mov(eax, dword_ptr(esp + 4)).expect("arg");
    a.push(0x1234_5678i32).expect("placeholder: imm32");
    a.ret().expect("ret");
    a.add(eax, 2).expect("tail body");
    a.ret().expect("ret");
    a.int3().expect("padding");
    a.int3().expect("padding");
    a.push(ebp).expect("another function");
    a.mov(ebp, esp).expect("frame");
    a.mov(eax, 7).expect("body");
    a.pop(ebp).expect("frame");
    a.ret().expect("ret");
    let mut bytes = a.assemble(X86_CODE).expect("encodes");
    let tail_addr = X86_CODE + 10;
    // `push imm32` — 68 xx xx xx xx после четырёхбайтового `mov`.
    bytes[5..9].copy_from_slice(&le32(tail_addr));
    let code = Memory { code: (X86_CODE, bytes), data: (X86_DATA, vec![]) };

    let dis = Disassembler::new(32).expect("valid bitness");
    let found = discover_functions(&code, &dis, &[X86_CODE], &[]);
    assert_eq!(found, vec![X86_CODE], "push/ret target promoted: {found:x?}");
}

/// ANA-5: семя-эвристика (слот таблицы указателей) в середину инструкции
/// или в данные внутри `.text` не становится функцией: оно проходит те же
/// `looks_like_code` + `sane_function`, что кандидат из указателя.
/// Доверенное семя по тому же адресу (экспорт, `.pdata`) идёт как есть.
#[test]
fn an_untrusted_seed_must_look_like_a_function_a_trusted_one_need_not() {
    use vect_analysis::discover_functions_checked;
    // f: mov eax, imm32; ret   junk: "CRYPT32\0" — текст в `.text`.
    let mut bytes = vec![0xB8, 1, 0, 0, 0, 0xC3];
    let junk = ORIGIN + bytes.len() as u64;
    bytes.extend_from_slice(b"CRYPT32\0");
    let good = ORIGIN;
    let code = Slice { base: ORIGIN, bytes };
    let dis = Disassembler::new(32).expect("valid bitness");

    let found = discover_functions_checked(
        &code,
        &dis,
        &[good, junk],
        &[good, junk],
        &[],
        &FunctionChunks::default(),
    );
    assert_eq!(found, vec![good], "text promoted from an untrusted seed: {found:x?}");
    // Середина инструкции `mov` — тоже не функция.
    let found = discover_functions_checked(
        &code,
        &dis,
        &[good + 1],
        &[good + 1],
        &[],
        &FunctionChunks::default(),
    );
    assert!(!found.contains(&(good + 1)), "{found:x?}");
    // Доверенное семя не проверяется: так было и остаётся.
    let found = discover_functions_checked(
        &code,
        &dis,
        &[good, junk],
        &[],
        &[],
        &FunctionChunks::default(),
    );
    assert_eq!(found, vec![good, junk]);
}

/// UI-C-14: флаг отмены, поднятый посреди обхода, прерывает его с
/// `DiscoveryCancelled` — без частичного результата; снятый флаг — полный
/// список, как у `discover_functions`. Флаг поднимает сам источник кода
/// после N чтений: детерминированно, без второго потока.
#[test]
fn a_flag_raised_mid_walk_cancels_discovery_and_a_cleared_one_does_not() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use vect_analysis::{
        DiscoveryCancelled, clear_cancel, discover_functions_cancellable, install_cancel,
    };

    // Цепочка из 300 функций: f_i: call f_{i+1}; ret.
    let mut a = CodeAssembler::new(64).expect("assembler");
    let mut labels: Vec<CodeLabel> = (0..300).map(|_| a.create_label()).collect();
    for i in 0..300 {
        a.set_label(&mut labels[i]).expect("label");
        if i + 1 < 300 {
            a.call(labels[i + 1]).expect("call");
        }
        a.ret().expect("ret");
    }
    let bytes = a.assemble(ORIGIN).expect("encodes");

    struct Tripwire {
        inner: Slice,
        reads: AtomicUsize,
        after: usize,
        flag: Arc<AtomicBool>,
    }
    impl CodeSource for Tripwire {
        fn bytes_at(&self, addr: u64, len: usize) -> Option<std::borrow::Cow<'_, [u8]>> {
            if self.reads.fetch_add(1, Ordering::Relaxed) == self.after {
                self.flag.store(true, Ordering::Relaxed);
            }
            self.inner.bytes_at(addr, len)
        }
        fn is_executable(&self, addr: u64) -> bool {
            self.inner.is_executable(addr)
        }
    }

    let dis = Disassembler::new(64).expect("valid bitness");
    let full =
        discover_functions(&Slice { base: ORIGIN, bytes: bytes.clone() }, &dis, &[ORIGIN], &[]);
    assert_eq!(full.len(), 300);

    let flag = Arc::new(AtomicBool::new(false));
    let code = Tripwire {
        inner: Slice { base: ORIGIN, bytes: bytes.clone() },
        reads: AtomicUsize::new(0),
        after: 200,
        flag: flag.clone(),
    };
    install_cancel(flag);
    let cancelled = discover_functions_cancellable(
        &code,
        &dis,
        &[ORIGIN],
        &[],
        &[],
        &FunctionChunks::default(),
    );
    clear_cancel();
    assert_eq!(cancelled, Err(DiscoveryCancelled));

    // Без флага на потоке — полный список.
    let code = Slice { base: ORIGIN, bytes };
    assert_eq!(
        discover_functions_cancellable(
            &code,
            &dis,
            &[ORIGIN],
            &[],
            &[],
            &FunctionChunks::default()
        ),
        Ok(full)
    );
}

/// Задержка отмены не зависит от размера одной функции: флаг смотрят и
/// внутри спуска по CFG. Прежде — раз в 64 корня, и один корень на 29 МБ
/// нулей Engine.dll (10–20 с) держал выход из программы; здесь одна функция
/// на миллион инструкций, флаг поднимается на тысячном чтении, и спуск
/// обязан остановиться через несколько тысяч чтений, а не через миллион.
#[test]
fn a_flag_raised_inside_one_huge_function_stops_the_walk_within_a_few_thousand_reads() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use vect_analysis::{
        DiscoveryCancelled, clear_cancel, discover_functions_cancellable, install_cancel,
    };

    const NOPS: usize = 1_000_000;
    const RAISE_AT: usize = 1_000;
    let mut bytes = vec![0x90u8; NOPS];
    bytes.push(0xC3);

    struct Tripwire {
        inner: Slice,
        reads: AtomicUsize,
        flag: Arc<AtomicBool>,
    }
    impl CodeSource for Tripwire {
        fn bytes_at(&self, addr: u64, len: usize) -> Option<std::borrow::Cow<'_, [u8]>> {
            if self.reads.fetch_add(1, Ordering::Relaxed) == RAISE_AT {
                self.flag.store(true, Ordering::Relaxed);
            }
            self.inner.bytes_at(addr, len)
        }
        fn is_executable(&self, addr: u64) -> bool {
            self.inner.is_executable(addr)
        }
    }

    let dis = Disassembler::new(64).expect("valid bitness");
    let flag = Arc::new(AtomicBool::new(false));
    let code = Tripwire {
        inner: Slice { base: ORIGIN, bytes },
        reads: AtomicUsize::new(0),
        flag: flag.clone(),
    };
    install_cancel(flag);
    let result = discover_functions_cancellable(
        &code,
        &dis,
        &[ORIGIN],
        &[],
        &[],
        &FunctionChunks::default(),
    );
    clear_cancel();
    assert_eq!(result, Err(DiscoveryCancelled));
    let reads = code.reads.load(Ordering::Relaxed);
    assert!(reads < RAISE_AT + 3 * 4096, "walk went on for {reads} reads after the flag");
}

/// Регион дампа `[ORIGIN, MODULE)` вне модулей и модуль с `MODULE`.
struct WithModule(Slice);

const MODULE: u64 = ORIGIN + 0x100;

impl CodeSource for WithModule {
    fn bytes_at(&self, addr: u64, len: usize) -> Option<std::borrow::Cow<'_, [u8]>> {
        self.0.bytes_at(addr, len)
    }

    fn is_executable(&self, addr: u64) -> bool {
        self.0.is_executable(addr)
    }

    fn module_of(&self, addr: u64) -> Option<u64> {
        (addr >= MODULE).then_some(MODULE)
    }
}

/// RGN-2: распакованный код региона зовёт середину функции модуля и
/// прыгает в неё (возврат за украденными байтами) — это не начало функции,
/// и тело функции региона не заходит в модуль; функции модуля находит его
/// собственный обход.
#[test]
fn region_code_does_not_make_a_function_inside_a_module() {
    let mut r = CodeAssembler::new(64).expect("assembler");
    r.call(MODULE + 5).expect("call into the middle");
    r.jmp(MODULE + 5).expect("jump back into the middle");
    let mut bytes = r.assemble(ORIGIN).expect("encodes");
    bytes.resize(0x100, 0xCC);
    let mut m = CodeAssembler::new(64).expect("assembler");
    let mut g = m.create_label();
    m.mov(eax, 1).expect("f, 5 bytes");
    m.mov(eax, 2).expect("the middle");
    m.call(g).expect("call");
    m.ret().expect("ret");
    m.set_label(&mut g).expect("label");
    m.ret().expect("g");
    let module = m.assemble(MODULE).expect("encodes");
    let g_addr = MODULE + module.len() as u64 - 1;
    bytes.extend(module);
    let code = WithModule(Slice { base: ORIGIN, bytes });
    let dis = Disassembler::new(64).expect("valid bitness");

    let found = discover_functions(&code, &dis, &[ORIGIN], &[]);
    assert_eq!(found, vec![ORIGIN], "{found:x?}");
    let found = discover_functions(&code, &dis, &[ORIGIN, MODULE], &[]);
    assert_eq!(found, vec![ORIGIN, MODULE, g_addr], "{found:x?}");
    let cfg = vect_analysis::recover_cfg(&code, &dis, ORIGIN, None);
    assert!(cfg.blocks().all(|(_, b)| b.end <= MODULE), "the region's body stays outside");
}
