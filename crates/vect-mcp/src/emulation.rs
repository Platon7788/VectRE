//! One immutable proposal and a bounded receipt. Only the local GUI may approve a run.

use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use crate::credentials::KeyGeneration;
use vect_image::emulate::budget::ValidatedLimits;
use vect_image::emulate::{Outcome, Refusal, Request};

const APPROVAL_TTL: Duration = Duration::from_secs(60);
const RECEIPT_TTL: Duration = Duration::from_secs(180);
pub(crate) mod outcome;
pub(crate) mod request;

pub(crate) use outcome::Decision;

pub(crate) fn is_tool(name: &str) -> bool {
    matches!(name, "emulate_request" | "emulate_status")
}

/// Proposal passed to the GUI by the host. It cannot itself launch anything.
pub struct EmulationProposal {
    request: Request,
    limits: ValidatedLimits,
    origin: String,
    credential: Option<KeyGeneration>,
    expires_at: Instant,
    state: Mutex<Phase>,
}

impl fmt::Debug for EmulationProposal {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("EmulationProposal").finish_non_exhaustive()
    }
}

impl PartialEq for EmulationProposal {
    fn eq(&self, other: &Self) -> bool {
        std::ptr::eq(self, other)
    }
}

impl Eq for EmulationProposal {}

enum Phase {
    Pending,
    Running,
    Finished(Decision, Instant),
}

impl EmulationProposal {
    /// Builds a pending proposal, never a guest session. A GUI can use this
    /// to test its own explicit approval path without starting an MCP server.
    #[must_use]
    pub fn new(mut request: Request, limits: ValidatedLimits, origin: String) -> Self {
        request.steps = limits.instructions();
        Self {
            request,
            limits,
            origin,
            credential: None,
            expires_at: Instant::now() + APPROVAL_TTL,
            state: Mutex::new(Phase::Pending),
        }
    }

    #[must_use]
    pub fn request(&self) -> &Request {
        &self.request
    }

    #[must_use]
    pub fn limits(&self) -> ValidatedLimits {
        self.limits
    }

    #[must_use]
    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// Blocking, read-only revalidation just before guest work. Call this
    /// on the already-approved worker, not the UI thread. Shared-token
    /// and bridge approvals are still scoped to the current GUI host.
    #[must_use]
    pub fn credential_is_current(&self) -> bool {
        self.credential.as_ref().is_none_or(KeyGeneration::is_current)
    }

    /// Finish an approved proposal without starting a guest, when its
    /// named credential was revoked or cannot be verified.
    pub fn reject_revoked_credential(&self) -> bool {
        self.finish_running(Decision::Refused { reason: "credential_revoked", detail: None })
    }

    fn phase(&self) -> MutexGuard<'_, Phase> {
        let mut phase = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        if matches!(*phase, Phase::Pending) && now >= self.expires_at {
            *phase = Phase::Finished(Decision::Expired, self.expires_at);
        }
        phase
    }

    #[must_use]
    pub fn is_pending(&self) -> bool {
        matches!(*self.phase(), Phase::Pending)
    }

    /// Called only on an explicit local approval, after revalidating the tab.
    /// False means stale, expired or already used: the worker must not be started.
    pub fn mark_running(&self) -> bool {
        let mut phase = self.phase();
        if !matches!(*phase, Phase::Pending) {
            return false;
        }
        *phase = Phase::Running;
        true
    }

    /// The local operator declined the still-pending proposal.
    pub fn decline(&self) -> bool {
        self.finish_pending(Decision::Declined)
    }

    /// The proposal was invalidated before starting (closing/replacing the tab).
    pub fn expire(&self) -> bool {
        self.finish_pending(Decision::Expired)
    }

    fn finish_pending(&self, decision: Decision) -> bool {
        let mut phase = self.phase();
        if !matches!(*phase, Phase::Pending) {
            return false;
        }
        *phase = Phase::Finished(decision, Instant::now());
        true
    }

    /// Called after a cancelled worker is no longer running.
    pub fn cancel(&self) -> bool {
        self.finish_running(Decision::Cancelled)
    }

    /// Publish once, only after an operator-approved call. Stop/refusal has no
    /// return register or buffers. Runtime text from the guest is never stored.
    pub fn complete(&self, result: Result<Outcome, Refusal>) -> bool {
        self.finish_running(outcome::project(result, self.limits))
    }

    fn finish_running(&self, decision: Decision) -> bool {
        let mut phase = self.phase();
        if !matches!(*phase, Phase::Running) {
            return false;
        }
        *phase = Phase::Finished(decision, Instant::now());
        true
    }

    fn decision(&self) -> Option<Decision> {
        match &*self.phase() {
            Phase::Pending => Some(Decision::Pending),
            Phase::Running => Some(Decision::Running),
            Phase::Finished(decision, finished) if finished.elapsed() < RECEIPT_TTL => {
                Some(decision.clone())
            }
            Phase::Finished(..) => None,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) enum Principal {
    SharedToken,
    Bridge,
    Named(KeyGeneration),
}

impl Principal {
    pub(crate) fn origin(&self) -> String {
        // A claimed header/client label on a shared door does not prove a
        // particular agent's identity to the operator.
        let label = match self {
            Self::SharedToken => "shared-token",
            Self::Bridge => crate::caller::BRIDGE_KEY,
            Self::Named(key) => key.name(),
        };
        vect_project::origin::agent(label)
    }
}

struct Entry {
    token: String,
    principal: Principal,
    proposal: Arc<EmulationProposal>,
}

#[derive(Default)]
pub(crate) struct Proposals {
    current: Option<Entry>,
    previous: Option<Entry>,
}

impl Proposals {
    pub(crate) fn add(
        &mut self,
        principal: Principal,
        request: Request,
        limits: ValidatedLimits,
        origin: String,
    ) -> Option<(String, Arc<EmulationProposal>)> {
        if let Some(current) = &self.current {
            match current.proposal.decision() {
                Some(Decision::Pending | Decision::Running) => return None,
                Some(_) => self.previous = self.current.take(),
                None => self.current = None,
            }
        }
        self.reap();
        let mut proposal = EmulationProposal::new(request, limits, origin);
        if let Principal::Named(key) = &principal {
            proposal.credential = Some(key.clone());
        }
        let proposal = Arc::new(proposal);
        let token = crate::http::fresh_token();
        self.current =
            Some(Entry { token: token.clone(), principal, proposal: Arc::clone(&proposal) });
        Some((token, proposal))
    }

    pub(crate) fn get(&mut self, principal: &Principal, token: &str) -> Option<Decision> {
        self.reap();
        [self.current.as_ref(), self.previous.as_ref()]
            .into_iter()
            .flatten()
            .find(|e| {
                e.principal == *principal
                    && crate::http::same_secret(e.token.as_bytes(), token.as_bytes())
            })
            .and_then(|e| e.proposal.decision())
    }

    fn reap(&mut self) {
        for entry in [&mut self.current, &mut self.previous] {
            if entry.as_ref().is_some_and(|e| e.proposal.decision().is_none()) {
                *entry = None;
            }
        }
    }
}

#[cfg(test)]
mod tests;
