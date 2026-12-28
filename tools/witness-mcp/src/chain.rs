//! What the server needs of a chain: the simulator's, or a JAM node's.

use std::{fmt, time::Duration};
use witness_types::Slot;

pub trait Chain: Send {
	/// The current slot. Reading it passes none.
	fn slot(&mut self) -> Result<Slot, ChainError>;
	/// The value at a raw storage key (an encoded `witness_types::StorageKey`) of the witness service.
	fn storage(&mut self, key: &[u8]) -> Result<Option<Vec<u8>>, ChainError>;
	/// Submit one work item: an encoded `witness_types::Op` and its extrinsics. `Unknown` if it may
	/// still land; the caller reconciles from storage. An error means nothing was sent.
	fn submit(&mut self, payload: &[u8], extrinsics: &[Vec<u8>]) -> Result<Submitted, ChainError>;
	/// Return the slot once it is `slot` or later, or whatever it is after `at_most`.
	fn wait_for_slot(&mut self, slot: Slot, at_most: Duration) -> Result<Slot, ChainError>;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Submitted {
	Applied,
	/// It wasn't applied and never will be, and why.
	Rejected(String),
	Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChainError {
	/// The chain can't be reached, or gave no usable answer. Trying again may work.
	Unavailable(String),
	/// Trying again won't help: it isn't the chain the configuration names, or can't be used as
	/// configured.
	Unusable(String),
}

impl fmt::Display for ChainError {
	fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
		match self {
			ChainError::Unavailable(why) => write!(f, "the chain is unavailable: {why}"),
			ChainError::Unusable(why) => write!(f, "the chain can't be used: {why}"),
		}
	}
}

impl std::error::Error for ChainError {}
