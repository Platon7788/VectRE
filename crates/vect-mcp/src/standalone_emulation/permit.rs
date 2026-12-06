//! One operator approval for one already-open snapshot and one function.
//!
//! This is an admission model: it opens no file, serves no transport, and
//! runs nothing. Server authentication is not this approval. A trusted
//! startup path binds the permit to one local caller/session and verifies the
//! selected PE and executable address before enabling it.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};

#[cfg(test)]
mod tests;

/// A server-side identity for an explicitly approved local session. Cloning
/// preserves the identity; creating a new binding does not. Do not construct
/// it from a request field or substitute the server authentication token.
#[derive(Clone)]
pub(crate) struct CallerBinding(Arc<()>);

impl CallerBinding {
    pub(crate) fn new() -> Self {
        Self(Arc::new(()))
    }
}

/// Opaque open-image ID and exact function VA, never a path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Target {
    pub(crate) image_id: u64,
    pub(crate) entry: u64,
}

/// The current snapshot read from the trusted open-image registry. A fresh
/// open must use a fresh generation even if the `Arc` was reused.
pub(crate) struct CurrentSnapshot<'a, S> {
    pub(crate) generation: u64,
    pub(crate) image: &'a Arc<S>,
}

impl<S> Copy for CurrentSnapshot<'_, S> {}

impl<S> Clone for CurrentSnapshot<'_, S> {
    fn clone(&self) -> Self {
        *self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refused {
    Disabled,
    UnapprovedCaller,
    ForeignCaller,
    WrongImage,
    WrongEntry,
    StaleSnapshot,
    AlreadyUsed,
    StatePoisoned,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum AttemptError<E> {
    Refused(Refused),
    /// The caller's typed request (including its independently validated
    /// budget) failed before the gate granted anything.
    InvalidOperation(E),
}

/// Observes source withdrawal without being able to clear it. An adapter
/// passes a clone into the guest runtime's cooperative cancellation probe.
#[derive(Clone)]
pub(crate) struct Cancellation(Arc<AtomicBool>);

impl Cancellation {
    pub(crate) fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }

    fn signal(&self) {
        self.0.store(true, Ordering::Release);
    }
}

/// A single dispatch grant, intentionally not `Clone`. No retry or re-arm
/// follows even if the subsequently attempted operation refuses or stops.
pub(crate) struct Grant<S, P> {
    image: Arc<S>,
    target: Target,
    prepared: P,
    cancel: Cancellation,
}

impl<S, P> Grant<S, P> {
    /// Consume the grant to hand its immutable snapshot, exact target and
    /// validated operation to the one execution lane. Attach `cancel` before
    /// attempting setup, and never retry this dispatch.
    pub(crate) fn into_parts(self) -> (Arc<S>, Target, P, Cancellation) {
        (self.image, self.target, self.prepared, self.cancel)
    }
}

struct Approval<S> {
    caller: CallerBinding,
    target: Target,
    generation: u64,
    /// Identity without retaining the entire closed snapshot, and without
    /// address reuse while the permit itself lives.
    image: Weak<S>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Ready,
    Stale,
    Spent,
}

/// Default-off one-shot permit, shared by local request handlers. There is no
/// method to replace an approval or replenish a spent permit. Keep its owner
/// alive for the authorized operation; dropping it withdraws consent.
pub(crate) struct OperatorPermit<S> {
    approval: Option<Approval<S>>,
    phase: Mutex<Phase>,
    cancel: Cancellation,
}

impl<S> Drop for OperatorPermit<S> {
    fn drop(&mut self) {
        self.cancel.signal();
    }
}

impl<S> OperatorPermit<S> {
    #[cfg(test)]
    pub(crate) fn disabled() -> Self {
        Self::new(None)
    }

    /// Trusted startup only, after the operator selects an already-open PE,
    /// exact executable VA and one authorized local caller/session.
    pub(crate) fn authorize_at_startup(
        caller: &CallerBinding,
        target: Target,
        selected: CurrentSnapshot<'_, S>,
    ) -> Self {
        Self::new(Some(Approval {
            caller: caller.clone(),
            target,
            generation: selected.generation,
            image: Arc::downgrade(selected.image),
        }))
    }

    fn new(approval: Option<Approval<S>>) -> Self {
        Self {
            approval,
            phase: Mutex::new(Phase::Ready),
            cancel: Cancellation(Arc::new(AtomicBool::new(false))),
        }
    }

    /// Close or replace the selected source, withdraw consent or end the
    /// approved session. The registry calls this *before* removing or
    /// replacing that generation. It serializes with admission; if a grant
    /// was already issued, its probe observes cancellation instead.
    pub(crate) fn revoke(&self) {
        let mut state = self.phase.lock();
        self.cancel.signal();
        if let Ok(phase) = &mut state
            && **phase == Phase::Ready
        {
            **phase = Phase::Stale;
        }
    }

    /// Validate the caller and target against the trusted current snapshot,
    /// then spend the permit exactly once. `prepared` is the outcome of prior
    /// argument and budget validation, computed outside the gate's lock.
    /// `caller` and `current` come from the server, not from request JSON.
    pub(crate) fn try_consume<P, E>(
        &self,
        caller: Option<&CallerBinding>,
        target: Target,
        current: Option<CurrentSnapshot<'_, S>>,
        prepared: Result<P, E>,
    ) -> Result<Grant<S, P>, AttemptError<E>> {
        let refuse = AttemptError::Refused;
        let approval = self.approval.as_ref().ok_or(refuse(Refused::Disabled))?;
        let caller = caller.ok_or(refuse(Refused::UnapprovedCaller))?;
        if !Arc::ptr_eq(&caller.0, &approval.caller.0) {
            return Err(refuse(Refused::ForeignCaller));
        }
        if target.image_id != approval.target.image_id {
            return Err(refuse(Refused::WrongImage));
        }
        if target.entry != approval.target.entry {
            return Err(refuse(Refused::WrongEntry));
        }

        let mut phase = self.phase.lock().map_err(|_| refuse(Refused::StatePoisoned))?;
        match *phase {
            Phase::Ready => {}
            Phase::Stale => return Err(refuse(Refused::StaleSnapshot)),
            Phase::Spent => return Err(refuse(Refused::AlreadyUsed)),
        }

        let Some(current) = current.filter(|seen| {
            seen.generation == approval.generation
                && Weak::ptr_eq(&approval.image, &Arc::downgrade(seen.image))
        }) else {
            // Genuine staleness is final even if a stale handle is handed
            // back later. A foreign caller or different target cannot reach
            // this transition.
            *phase = Phase::Stale;
            self.cancel.signal();
            return Err(refuse(Refused::StaleSnapshot));
        };
        let prepared = prepared.map_err(AttemptError::InvalidOperation)?;
        *phase = Phase::Spent;
        Ok(Grant {
            image: Arc::clone(current.image),
            target: approval.target,
            prepared,
            cancel: self.cancel.clone(),
        })
    }
}
