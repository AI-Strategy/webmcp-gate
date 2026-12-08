mod counter_and_hitl;
mod engine;
mod proposal;
mod session;
mod settlement;

#[cfg(test)]
pub(super) use self::counter_and_hitl::{
    max_discount_bps_preserving_min_unit, min_discount_bps_meeting_max_unit,
};
pub use self::engine::NegotiationArbiter;
pub use self::proposal::*;
pub use self::session::{NegotiationSession, SessionLifecycle};
pub use self::settlement::*;
