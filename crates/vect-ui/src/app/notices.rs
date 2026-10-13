//! UI-3 (UIB-1): доставка уведомлений ([`crate::notice`]) в тосты и F3 /
//! Shift+F3 листинга — «найти далее / ранее» по находкам окна «Поиск».

use super::App;
use crate::notice::{self, Notice};
use crate::view::LoadState;

impl App {
    /// Раз в кадр: всё, что компоненты положили в ящик, — тостом с группой.
    pub(crate) fn deliver_notices(&mut self, ctx: &egui::Context) {
        crate::graph::menu::poll_export(ctx);
        for n in notice::drain(ctx) {
            self.notify(&n);
        }
    }

    /// Одно уведомление — тост его группы (общий путь и для мест, у которых
    /// есть `&mut App`, но нет контекста).
    pub(crate) fn notify(&mut self, n: &Notice) {
        let loc = self.locale();
        let text = n.text(loc, self.va_bits());
        // UI-6: копия упёрлась в предел — в тосте кнопка «Экспортировать
        // всё в файл…» той же таблицы.
        let action = n
            .action()
            .or_else(|| match n {
                Notice::CopyTruncated { surface, .. } | Notice::CopyRejected { surface, .. } => {
                    self.export_target_of(*surface).map(notice::NoticeAction::ExportAll)
                }
                _ => None,
            })
            .map(|a| (loc.t(a.label()).to_owned(), a));
        self.toasts.push_grouped_with(n.level(), n.group(), text, action);
    }

    /// F3 в листинге (`back == false`): следующая по адресу находка
    /// текущего поиска после курсора; за последней — снова первая (с
    /// уведомлением). Shift+F3 (`back`): предыдущая до курсора; перед
    /// первой — снова последняя. Поиска нет, он идёт или пуст —
    /// уведомление, курсор на месте.
    pub(crate) fn find_hit(&mut self, image_id: u64, back: bool) {
        let cursor = self.listing_cursor(image_id);
        let step = if back { prev_hit } else { next_hit };
        let target = match self.search_state.state_of(image_id) {
            None | Some(LoadState::Failed(_)) => Err(Notice::FindNoSearch),
            Some(LoadState::Loading) => Err(Notice::FindPending),
            Some(LoadState::Ready(hits)) => {
                step(hits.iter().map(|h| h.addr), cursor).ok_or(Notice::FindNoHits)
            }
        };
        match target {
            Err(n) => self.notify(&n),
            Ok((addr, wrapped)) => {
                if wrapped {
                    self.notify(&Notice::FindWrapped { back });
                }
                if let Some(LoadState::Ready(hits)) = self.search_state.state_of(image_id)
                    && let Some(hit) = hits.iter().find(|h| h.addr == addr).cloned()
                {
                    let _ = self.view.select_search_hit(&hit);
                }
                self.listing_goto(addr);
            }
        }
    }
}

/// Следующий адрес строго после `cursor` (нет курсора — первый); нет
/// такого — наименьший и `true` (круг). Пусто — `None`.
#[must_use]
pub(crate) fn next_hit(
    addrs: impl Iterator<Item = u64> + Clone,
    cursor: Option<u64>,
) -> Option<(u64, bool)> {
    let first = addrs.clone().min()?;
    let Some(cur) = cursor else {
        return Some((first, false));
    };
    match addrs.filter(|&a| a > cur).min() {
        Some(a) => Some((a, false)),
        None => Some((first, true)),
    }
}

/// Предыдущий адрес строго до `cursor` (нет курсора — последний); нет
/// такого — наибольший и `true` (круг). Пусто — `None`.
#[must_use]
pub(crate) fn prev_hit(
    addrs: impl Iterator<Item = u64> + Clone,
    cursor: Option<u64>,
) -> Option<(u64, bool)> {
    let last = addrs.clone().max()?;
    let Some(cur) = cursor else {
        return Some((last, false));
    };
    match addrs.filter(|&a| a < cur).max() {
        Some(a) => Some((a, false)),
        None => Some((last, true)),
    }
}

#[cfg(test)]
mod tests {
    use super::{next_hit, prev_hit};

    #[test]
    fn f3_goes_to_the_next_hit_after_the_cursor_and_wraps() {
        let hits = [0x30_u64, 0x10, 0x20];
        assert_eq!(next_hit(hits.iter().copied(), None), Some((0x10, false)));
        assert_eq!(next_hit(hits.iter().copied(), Some(0x10)), Some((0x20, false)));
        assert_eq!(next_hit(hits.iter().copied(), Some(0x15)), Some((0x20, false)));
        assert_eq!(next_hit(hits.iter().copied(), Some(0x30)), Some((0x10, true)), "wraps");
        assert_eq!(next_hit(std::iter::empty(), Some(0x30)), None);
    }

    #[test]
    fn shift_f3_goes_to_the_previous_hit_before_the_cursor_and_wraps() {
        let hits = [0x30_u64, 0x10, 0x20];
        assert_eq!(prev_hit(hits.iter().copied(), None), Some((0x30, false)));
        assert_eq!(prev_hit(hits.iter().copied(), Some(0x30)), Some((0x20, false)));
        assert_eq!(prev_hit(hits.iter().copied(), Some(0x25)), Some((0x20, false)));
        assert_eq!(prev_hit(hits.iter().copied(), Some(0x10)), Some((0x30, true)), "wraps");
        assert_eq!(prev_hit(std::iter::empty(), Some(0x30)), None);
    }
}
