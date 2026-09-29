//! Набор для тестов двух хостов (фича `testkit`): сценарии зеркала
//! ([`mod@scenarios`]) и поддельный GUI ([`FakeGuiLink`]) для GUI-бэкенда в
//! vect-mcp. Сборка `vectre-mcp` его не видит.

pub mod agent_job;
pub mod fake_gui;
pub mod scenarios;

pub use agent_job::{JobOutcome, PendingOutcome, agent_job};
pub use fake_gui::{FakeGuiLink, HoldUntil, JobHold};
pub use scenarios::{CliText, Expect, Group, Probe, SAMPLES, Scenario, present_samples, scenarios};
