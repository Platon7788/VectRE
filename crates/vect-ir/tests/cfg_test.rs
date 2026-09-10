use vect_ir::CfgBuilder;

#[test]
fn a_diamond_has_four_blocks_and_the_edges_that_make_it_one() {
    //   entry ──┬──> then ──┐
    //           └──> else ──┴──> join
    let mut b = CfgBuilder::new(0x1000);
    let entry = b.add_block(0x1000, 0x1010);
    let then_ = b.add_block(0x1010, 0x1020);
    let else_ = b.add_block(0x1020, 0x1030);
    let join = b.add_block(0x1030, 0x1040);
    b.add_edge(entry, then_);
    b.add_edge(entry, else_);
    b.add_edge(then_, join);
    b.add_edge(else_, join);
    let cfg = b.build();

    assert_eq!(cfg.len(), 4);
    assert_eq!(cfg.entry(), Some(entry));
    assert_eq!(cfg.block(entry).succs.len(), 2);
    assert_eq!(cfg.block(join).succs.len(), 0);
}

#[test]
fn an_empty_builder_yields_a_graph_with_no_entry_rather_than_a_dangling_one() {
    // Пустой граф — законное значение: `recover_cfg` возвращает его для точки
    // входа, которая не является кодом. Раз входного блока нет, `entry()`
    // обязан сказать `None`, а не выдать индекс, по которому `block()`
    // запаникует.
    let cfg = CfgBuilder::new(0x1000).build();

    assert!(cfg.is_empty());
    assert_eq!(cfg.entry(), None);
    assert_eq!(cfg.block_at(0x1000), None);
}

#[test]
fn block_at_finds_the_block_containing_an_address_not_only_its_start() {
    let mut b = CfgBuilder::new(0x1000);
    let first = b.add_block(0x1000, 0x1010);
    let second = b.add_block(0x1010, 0x1020);
    let cfg = b.build();

    assert_eq!(cfg.block_at(0x1000), Some(first));
    assert_eq!(
        cfg.block_at(0x1008),
        Some(first),
        "an address inside the block"
    );
    assert_eq!(cfg.block_at(0x1010), Some(second), "end is exclusive");
    assert_eq!(cfg.block_at(0x0FFF), None);
    assert_eq!(cfg.block_at(0x1020), None);
}

#[test]
fn a_duplicate_edge_is_recorded_once() {
    // `jz` на собственную следующую инструкцию даёт две одинаковые дуги.
    // В CFG это одна дуга, иначе счёт предшественников поедет.
    let mut b = CfgBuilder::new(0x1000);
    let one = b.add_block(0x1000, 0x1010);
    let two = b.add_block(0x1010, 0x1020);
    b.add_edge(one, two);
    b.add_edge(one, two);
    let cfg = b.build();

    // Проверяем не только количество: строитель, который просто выбрасывает
    // каждую вторую дугу независимо от цели, дал бы ту же единицу.
    assert_eq!(cfg.block(one).succs.len(), 1);
    assert_eq!(cfg.block(one).succs[0], two);
}
