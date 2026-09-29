//! Набор для тестов двух хостов (фича `testkit`): поддельный GUI
//! ([`FakeGuiLink`]) для GUI-бэкенда в vect-mcp. Сборка `vectre-mcp` его не
//! видит.

pub mod fake_gui;

pub use fake_gui::{FakeGuiLink, HoldUntil, JobHold};
