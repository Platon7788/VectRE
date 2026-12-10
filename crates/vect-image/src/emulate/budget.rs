//! Admission policy for one bounded guest operation. Nothing runs here.
//!
//! Callers can request less work, but cannot supply or replace host ceilings.
//! `HostPayloadBytes` is backing charged by the engine's memory ledger, not
//! the process RSS or the cost of initial input parsing.

use std::fmt;
use std::num::NonZeroU64;

#[cfg(test)]
mod tests;

/// A caller-supplied request. Omission selects the host's default for that
/// resource; zero is invalid, not a way to ask for no ceiling.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RequestedLimits {
    pub instructions: Option<u64>,
    pub wall_ms: Option<u64>,
    pub api_calls: Option<u64>,
    pub host_payload_bytes: Option<u64>,
}

/// Read-only result of successful admission. Only this module creates it.
/// In particular it has no deserializer, default or unchecked constructor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ValidatedLimits {
    instructions: NonZeroU64,
    wall_ms: NonZeroU64,
    api_calls: NonZeroU64,
    host_payload_bytes: NonZeroU64,
}

impl ValidatedLimits {
    pub const fn instructions(self) -> u64 {
        self.instructions.get()
    }

    pub const fn wall_ms(self) -> u64 {
        self.wall_ms.get()
    }

    pub const fn api_calls(self) -> u64 {
        self.api_calls.get()
    }

    pub const fn host_payload_bytes(self) -> u64 {
        self.host_payload_bytes.get()
    }
}

/// One operation-level limit. The names identify the resource and its units.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LimitResource {
    Instructions,
    WallMs,
    ApiCalls,
    HostPayloadBytes,
}

impl LimitResource {
    /// The public ceiling is inspectable, not mutable.
    pub const fn ceiling(self) -> u64 {
        self.policy().ceiling
    }

    /// The value a run gets when it names none.
    pub const fn default_value(self) -> u64 {
        self.policy().default
    }

    const fn policy(self) -> HostPolicy {
        // Defaults stay what CLI and GUI always used; the ceilings leave an
        // agent room to ask for a longer run when the first one ran out
        // (owner 2026-12-10: agents choose their own budget, within these).
        let (default, ceiling) = match self {
            // rdex refuses a run above its own step ceiling; read it.
            Self::Instructions => (1_000_000, rdex::facts::PROBE_MAX_STEPS_CEILING),
            Self::WallMs => (5_000, 120_000),
            Self::ApiCalls => (1_024, 100_000),
            // A guest commits no more than rdex allows; a larger host
            // budget would buy nothing.
            Self::HostPayloadBytes => {
                (rdex::facts::MAX_GUEST_COMMIT, rdex::facts::MAX_GUEST_COMMIT)
            }
        };
        HostPolicy { default, ceiling }
    }
}

impl fmt::Display for LimitResource {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(match self {
            Self::Instructions => "instructions",
            Self::WallMs => "wall_ms",
            Self::ApiCalls => "api_calls",
            Self::HostPayloadBytes => "host_payload_bytes",
        })
    }
}

struct HostPolicy {
    default: u64,
    ceiling: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rejection {
    Zero,
    AboveCeiling,
}

/// A refused operation budget, before any work can use it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LimitError {
    pub resource: LimitResource,
    pub requested: u64,
    pub ceiling: u64,
    pub kind: Rejection,
}

impl fmt::Display for LimitError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self { resource, requested, ceiling, kind } = self;
        match kind {
            Rejection::Zero => {
                write!(out, "{resource}: requested zero; allowed range is 1..={ceiling}")
            }
            Rejection::AboveCeiling => {
                write!(out, "{resource}: requested {requested} exceeds the host ceiling {ceiling}")
            }
        }
    }
}

impl std::error::Error for LimitError {}

impl RequestedLimits {
    /// Admit all four fields as a single operation. Reject the first invalid
    /// dimension in declaration order, without clamping any supplied number.
    pub fn validate(self) -> Result<ValidatedLimits, LimitError> {
        Ok(ValidatedLimits {
            instructions: check(LimitResource::Instructions, self.instructions)?,
            wall_ms: check(LimitResource::WallMs, self.wall_ms)?,
            api_calls: check(LimitResource::ApiCalls, self.api_calls)?,
            host_payload_bytes: check(LimitResource::HostPayloadBytes, self.host_payload_bytes)?,
        })
    }
}

fn check(resource: LimitResource, requested: Option<u64>) -> Result<NonZeroU64, LimitError> {
    let HostPolicy { default, ceiling } = resource.policy();
    let requested = requested.unwrap_or(default);
    let fail = |kind| LimitError { resource, requested, ceiling, kind };
    let n = NonZeroU64::new(requested).ok_or_else(|| fail(Rejection::Zero))?;
    if requested > ceiling {
        return Err(fail(Rejection::AboveCeiling));
    }
    Ok(n)
}
