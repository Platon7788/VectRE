//! Дополнительные декодирования счётчиков для FLAG-1, без исполнения.

const GROUP_2: &[(&str, u8)] =
    &[("rol", 0), ("ror", 1), ("rcl", 2), ("rcr", 3), ("shl", 4), ("shr", 5), ("sar", 7)];

// Ноль, единица и несколько шагов; 32/33 и 64/65 проверяют маски
// счётчика. Для byte/word важны границы ширины и ширины+1: сдвиги
// и разные виды поворотов не сводят эти счётчики одинаково.
const WIDTHS: &[(u32, &[u8], &[u8])] = &[
    (8, &[], &[0, 1, 2, 7, 8, 9, 10, 32, 33]),
    (16, &[0x66], &[0, 1, 2, 15, 16, 17, 18, 32, 33]),
    (32, &[], &[0, 1, 2, 32, 33]),
    (64, &[0x48], &[0, 1, 2, 32, 33, 64, 65]),
];

pub(super) fn count_cases(bits: u32) -> Vec<(&'static str, Vec<u8>)> {
    assert!(matches!(bits, 32 | 64));
    let mut cases = Vec::new();
    for &(width, prefix, immediates) in WIDTHS {
        if width > bits {
            continue;
        }
        let mut add = |name, opcode: &[u8], modrm, count| {
            let mut bytes = prefix.to_vec();
            bytes.extend_from_slice(opcode);
            bytes.push(modrm);
            bytes.extend(count);
            cases.push((name, bytes));
        };
        let wide = u8::from(width != 8);
        // mod=11/rm=0: AL, AX, EAX или RAX; mod=00/rm=0: [EAX] или [RAX].
        for mode in [0xC0, 0x00] {
            for &(name, digit) in GROUP_2 {
                let modrm = mode | (digit << 3);
                add(name, &[0xD0 + wide], modrm, None); // неявная 1
                add(name, &[0xD2 + wide], modrm, None); // CL
                for &count in immediates {
                    // C0/C1 передаёт imm8 буквально, даже когда он равен 1.
                    add(name, &[0xC0 + wide], modrm, Some(count));
                }
            }
            if width == 8 {
                continue; // у SHLD/SHRD нет byte-формы
            }
            // reg=1: CX, ECX или RCX. Вторая кодировка каждого опкода — CL.
            let modrm = mode | 0x08;
            for (name, opcode) in [("shld", 0xA4), ("shrd", 0xAC)] {
                add(name, &[0x0F, opcode + 1], modrm, None);
                for &count in immediates {
                    add(name, &[0x0F, opcode], modrm, Some(count));
                }
            }
        }
    }
    cases
}
