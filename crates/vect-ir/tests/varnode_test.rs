use vect_ir::{Space, Varnode};

#[test]
fn subregisters_of_one_register_overlap_by_construction() {
    // Вся идея варнода: AL, AH, AX, EAX и RAX — не пять сущностей, а пять
    // окон в один регистровый файл. Перекрытие тогда считается, а не
    // перечисляется таблицей особых случаев.
    let rax = Varnode::reg(0, 8);
    let eax = Varnode::reg(0, 4);
    let ax = Varnode::reg(0, 2);
    let al = Varnode::reg(0, 1);
    let ah = Varnode::reg(1, 1);

    assert!(rax.overlaps(&eax));
    assert!(rax.contains(&al));
    assert!(rax.contains(&ah));
    assert!(ax.overlaps(&al));
    assert!(ax.overlaps(&ah));
    assert!(!al.overlaps(&ah), "AL и AH — соседние байты, а не один");
}

#[test]
fn different_registers_do_not_overlap() {
    let rax = Varnode::reg(0, 8);
    let rcx = Varnode::reg(8, 8);

    assert!(!rax.overlaps(&rcx));
    assert_eq!(rax.end(), 8);
}

#[test]
fn spaces_are_disjoint_even_at_the_same_offset() {
    // Смещение 0 в регистровом файле и адрес 0 в памяти — разные вещи.
    let reg = Varnode::reg(0, 8);
    let ram = Varnode::ram(0, 8);

    assert!(!reg.overlaps(&ram));
    assert_ne!(reg, ram);
}

#[test]
fn a_constant_carries_its_value_in_the_offset() {
    let c = Varnode::constant(0x1337, 4);

    assert_eq!(c.space, Space::Const);
    assert_eq!(c.offset, 0x1337);
    assert_eq!(c.size, 4);
}

#[test]
fn temporaries_are_distinguished_by_offset() {
    assert_ne!(Varnode::temp(0, 8), Varnode::temp(8, 8));
    assert!(!Varnode::temp(0, 8).overlaps(&Varnode::temp(8, 8)));
}

#[test]
fn a_zero_sized_varnode_overlaps_nothing_even_from_inside() {
    // Ловушка полуоткрытых интервалов: у края формула и так даёт «нет», а
    // строго внутри — ложное «да». Поэтому проверяется именно середина.
    let whole = Varnode::reg(0, 8);
    let empty_inside = Varnode::reg(4, 0);

    assert!(!whole.overlaps(&empty_inside));
    assert!(!empty_inside.overlaps(&whole));
    assert!(!whole.contains(&empty_inside));
}

#[test]
fn a_varnode_overlaps_and_contains_itself() {
    let vn = Varnode::reg(0, 8);
    assert!(vn.overlaps(&vn));
    assert!(vn.contains(&vn));
}

#[test]
fn containment_includes_the_shared_end() {
    // Полуоткрытый интервал: `[4,8)` лежит в `[0,8)`, хотя концы совпадают.
    let whole = Varnode::reg(0, 8);
    let tail = Varnode::reg(4, 4);

    assert!(whole.contains(&tail));
    assert!(!tail.contains(&whole));
}

#[test]
fn an_address_at_the_top_of_the_space_saturates_instead_of_wrapping() {
    // Ровно тот случай, ради которого `end()` насыщает: адрес `Ram` приходит
    // из файла, и ничто не мешает ему стоять у самого потолка.
    let high = Varnode::ram(u64::MAX - 2, 8);

    assert_eq!(high.end(), u64::MAX);
    assert!(high.overlaps(&Varnode::ram(u64::MAX - 1, 1)));
}
