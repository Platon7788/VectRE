//! Общее для тестов `vect-db`: корпус и правда PDB.
//!
//! `#![allow(dead_code)]` — каждый тестовый бинарь собирает этот модуль
//! целиком, а использует только часть: без него сборка `frame_gate`
//! ругалась бы на неиспользуемые помощники, нужные только `corpus_gate`, и
//! наоборот.

#![allow(dead_code)]

pub mod completeness;
pub mod corpus;
pub mod oracle_ssa;
pub mod ret_dyn;
pub mod ret_oracle_x64;
pub mod ret_oracle_x86;
pub mod ret_proof;
