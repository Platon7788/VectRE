//! Перенос состояния дерева через пересборку арены (egui-vtree
//! `TreeState::remap_by_key`) при своём правиле раскрытия.
//!
//! `remap_by_key` переносит выделение, якорь, курсор, отложенную прокрутку
//! к узлу и правку по ключам узлов — и раскрытие тоже. У деревьев VectRE
//! раскрытие решает своё правило: хаб — множество раскрытых проектов
//! (`ProjectModalState::expanded`), Импорты — «фильтр раскрывает всё»,
//! свёрнутость библиотек по имени. Новая арена приходит уже раскрытой по
//! правилу; здесь оно переживает перенос.

use egui_vtree::{NodeId, TreeArena, TreeNode, TreeState};

/// Перенести состояние `state` со старой арены `old` на новую `new` по
/// ключам узлов, оставив раскрытие `new` таким, каким его собрали.
pub(crate) fn remap_keeping_expansion<T: TreeNode>(
    state: &mut TreeState,
    old: &TreeArena<T>,
    new: &mut TreeArena<T>,
) {
    let policy: Vec<(NodeId, bool)> =
        new.preorder().filter_map(|id| new.get(id).map(|n| (id, n.expanded()))).collect();
    let _ = state.remap_by_key(old, new);
    for (id, open) in policy {
        let _ = new.set_expanded(id, open);
    }
}
