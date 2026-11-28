//! Native custody for the default-off Linux managed create-new composition.
//!
//! These adapters are for a trusted application. The application verifies the
//! independently selected activation, current selector, and qualification
//! before spending a slot or admitting child effects. A copied observation or
//! record is insufficient to resume an invocation.

pub use super::job::managed_apply::{ManagedDestination, ManagedJobCreationError};
pub use super::named_read::ManagedCopySourceRoot;
pub use super::sync_profile_store::{
	Boundary, ClaimAdmission, ClaimEffect, ClaimError, ConfirmedChildGate, ExpectedParentSubstrate,
	FrameControl, FrameGuard, FrameKind, FrameWindow, ManagedSegment, MutableActionScope,
	MutableScopeRequest, ParentSubstrate, SpentAction,
};
