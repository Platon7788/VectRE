//! System-tray icon (notification area / «скрытые значки»).
//!
//! Pattern from E-NxT `crates/shell/src/tray.rs`. The same `.ico` is
//! embedded in the exe (build.rs) and decoded here for winit + tray-icon.

/// Tray menu / click this tick.
///
/// Variants are constructed by the Windows tray impl only. Off Windows
/// the stub never raises them; keep the type so `event_loop` stays shared.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub enum TrayAction {
    Restore,
    Quit,
}

#[cfg(windows)]
mod imp {
    use std::sync::mpsc::{self, Receiver};

    use super::TrayAction;
    use tray_icon::{
        Icon, TrayIcon, TrayIconBuilder, TrayIconEvent,
        menu::{Menu, MenuEvent, MenuId, MenuItem},
    };

    pub struct Tray {
        icon: Option<TrayIcon>,
        restore_id: MenuId,
        quit_id: MenuId,
        tooltip: String,
        rgba: Vec<u8>,
        side: u32,
        /// UI-C-20: события приходят через обработчики `tray-icon` / `muda`,
        /// которые будят цикл событий, — без опроса каждые 250 мс.
        menu_rx: Receiver<MenuEvent>,
        tray_rx: Receiver<TrayIconEvent>,
    }

    impl Tray {
        /// `wake` зовётся из потока меню / трея на каждое событие.
        pub fn new(
            ico_bytes: &[u8],
            tooltip: impl Into<String>,
            wake: impl Fn() + Send + Sync + Clone + 'static,
        ) -> Self {
            let (rgba, side) = decode_ico_best_frame(ico_bytes).unwrap_or_else(|| (vec![], 0));
            let (menu_tx, menu_rx) = mpsc::channel();
            let (tray_tx, tray_rx) = mpsc::channel();
            let menu_wake = wake.clone();
            MenuEvent::set_event_handler(Some(move |event: MenuEvent| {
                let _ = menu_tx.send(event);
                menu_wake();
            }));
            TrayIconEvent::set_event_handler(Some(move |event: TrayIconEvent| {
                let _ = tray_tx.send(event);
                wake();
            }));
            Self {
                icon: None,
                restore_id: MenuId::new("vectre-restore"),
                quit_id: MenuId::new("vectre-quit"),
                tooltip: tooltip.into(),
                rgba,
                side,
                menu_rx,
                tray_rx,
            }
        }

        pub fn show(&mut self) {
            if self.icon.is_some() || self.rgba.is_empty() || self.side == 0 {
                return;
            }
            let Ok(icon) = Icon::from_rgba(self.rgba.clone(), self.side, self.side) else {
                return;
            };
            let menu = Menu::new();
            let restore = MenuItem::with_id(self.restore_id.clone(), "Show VectRE", true, None);
            let quit = MenuItem::with_id(self.quit_id.clone(), "Quit", true, None);
            if menu.append(&restore).is_err() || menu.append(&quit).is_err() {
                return;
            }
            self.icon = TrayIconBuilder::new()
                .with_tooltip(&self.tooltip)
                .with_icon(icon)
                .with_menu(Box::new(menu))
                .with_menu_on_left_click(false)
                .build()
                .ok();
        }

        #[allow(dead_code)]
        pub fn hide(&mut self) {
            self.icon = None;
        }

        pub fn poll(&self) -> Option<TrayAction> {
            let mut action = None;
            while let Ok(event) = self.menu_rx.try_recv() {
                if event.id == self.quit_id {
                    return Some(TrayAction::Quit);
                }
                if event.id == self.restore_id {
                    action = Some(TrayAction::Restore);
                }
            }
            while let Ok(event) = self.tray_rx.try_recv() {
                if let TrayIconEvent::Click { button, .. }
                | TrayIconEvent::DoubleClick { button, .. } = event
                    && button == tray_icon::MouseButton::Left
                {
                    action = Some(TrayAction::Restore);
                }
            }
            action
        }
    }

    /// Prefer 32px (tray at 100% DPI); else largest square ≤ 128.
    fn decode_ico_best_frame(bytes: &[u8]) -> Option<(Vec<u8>, u32)> {
        let dir = ico::IconDir::read(std::io::Cursor::new(bytes)).ok()?;
        let mut best: Option<(u32, ico::IconImage)> = None;
        for entry in dir.entries() {
            let img = entry.decode().ok()?;
            let side = img.width().min(img.height());
            let take = match &best {
                None => true,
                Some((cur, _)) => {
                    (side == 32 && *cur != 32) || (*cur != 32 && side > *cur && side <= 128)
                }
            };
            if take {
                best = Some((side, img));
            }
        }
        let (side, img) = best?;
        Some((img.rgba_data().to_vec(), side))
    }
}

#[cfg(not(windows))]
#[allow(dead_code)]
mod imp {
    use super::TrayAction;

    pub struct Tray;

    impl Tray {
        pub fn new(
            _ico_bytes: &[u8],
            _tooltip: impl Into<String>,
            _wake: impl Fn() + Send + Sync + Clone + 'static,
        ) -> Self {
            Self
        }
        pub fn show(&mut self) {}
        pub fn hide(&mut self) {}
        pub fn poll(&self) -> Option<TrayAction> {
            None
        }
    }
}

pub use imp::Tray;

/// Decode a frame for `winit::window::Icon` (taskbar while the window is shown).
pub fn load_window_icon(ico_bytes: &[u8]) -> Option<winit::window::Icon> {
    let dir = ico::IconDir::read(std::io::Cursor::new(ico_bytes)).ok()?;
    let mut best: Option<(u32, ico::IconImage)> = None;
    for entry in dir.entries() {
        let img = entry.decode().ok()?;
        let side = img.width().min(img.height());
        let take = match &best {
            None => true,
            Some((cur, _)) => {
                (side == 32 && *cur != 32) || (*cur != 32 && side > *cur && side <= 128)
            }
        };
        if take {
            best = Some((side, img));
        }
    }
    let (side, img) = best?;
    winit::window::Icon::from_rgba(img.rgba_data().to_vec(), side, side).ok()
}

#[cfg(test)]
mod tests {
    const ICO: &[u8] = include_bytes!("../../../app/VectRE.ico");

    #[test]
    fn packaged_ico_decodes_and_has_multiple_sizes() {
        let dir = ico::IconDir::read(std::io::Cursor::new(ICO)).expect("ico");
        assert!(dir.entries().len() >= 4, "need several sizes for Explorer/taskbar");
        assert!(super::load_window_icon(ICO).is_some());
    }
}
