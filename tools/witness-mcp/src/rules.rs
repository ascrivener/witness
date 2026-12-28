//! The service's own rules, run here on the chain's state before anything is submitted.

use crate::{
	chain::Chain,
	error::{Result, ToolError},
	worker::Runner,
};
use codec::{DecodeAll, Encode};
use std::{
	cell::{Cell, RefCell},
	collections::BTreeMap,
};
use witness_rules::{Effects, RefineEnv, State};
use witness_types::{Account, AccountId, Amount, Asset, Bounty, BountyId, Config, Gas, Hash, Op, Rejection, Slot, StorageKey, Verified, blake2b256};

/// The service's state as it was when first looked at: every key is read once, so one call's
/// answers agree with each other.
pub struct View<'a> {
	chain: RefCell<&'a mut dyn Chain>,
	/// The slot it's of. Read before the state, so nothing that lands before it is missed.
	pub slot: Slot,
	read: RefCell<BTreeMap<Vec<u8>, Option<Vec<u8>>>>,
	failed: RefCell<Option<ToolError>>,
}

impl State for View<'_> {
	/// The rules can't be told a read failed, so it's kept for whoever ran them.
	fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
		if let Some(value) = self.read.borrow().get(key) {
			return value.clone();
		}
		match self.chain.borrow_mut().storage(key) {
			Ok(value) => {
				self.read.borrow_mut().insert(key.to_vec(), value.clone());
				value
			},
			Err(e) => {
				self.failed.borrow_mut().get_or_insert(e.into());
				None
			},
		}
	}
}

impl<'a> View<'a> {
	pub fn new(chain: &'a mut dyn Chain) -> Result<View<'a>> {
		let slot = chain.slot()?;
		Ok(View { chain: RefCell::new(chain), slot, read: Default::default(), failed: Default::default() })
	}

	/// The first slot something submitted now can land in.
	pub fn next(&self) -> Slot {
		self.slot.saturating_add(1)
	}

	fn checked<T>(&self, value: T) -> Result<T> {
		self.failed.take().map_or(Ok(value), Err)
	}

	pub fn get<T: DecodeAll>(&self, key: &StorageKey) -> Result<Option<T>> {
		let value = State::get(self, &key.encode());
		let Some(value) = self.checked(value)? else { return Ok(None) };
		T::decode_all(&mut &value[..]).map(Some).or_else(|_| {
			crate::error::error("chain_unusable", "the service's state isn't what this version of witness writes")
		})
	}

	pub fn nonce(&self, account: &AccountId) -> Result<u64> {
		Ok(self.get::<Account>(&StorageKey::Account(*account))?.unwrap_or_default().nonce)
	}

	pub fn balance(&self, account: &AccountId, asset: Asset) -> Result<Amount> {
		Ok(self.get(&StorageKey::Balance(*account, asset))?.unwrap_or(0))
	}

	pub fn config(&self) -> Result<Config> {
		Ok(self.get(&StorageKey::Config)?.unwrap_or_default())
	}

	pub fn next_bounty(&self) -> Result<BountyId> {
		Ok(self.get(&StorageKey::NextBountyId)?.unwrap_or(0))
	}

	pub fn bounty(&self, id: BountyId) -> Result<Option<Bounty>> {
		self.get(&StorageKey::Bounty(id))
	}

	/// What `verified` would do at slot `at`, or why it would do nothing.
	pub fn accumulate(&self, verified: Verified, at: Slot) -> Result<std::result::Result<Effects, &'static str>> {
		let effects = witness_rules::accumulate(self, verified, at);
		self.checked(effects)
	}

	/// See the state as `effects` leave it.
	pub fn assume(&self, effects: &Effects) {
		self.read.borrow_mut().extend(effects.writes.clone());
	}
}

/// Refine's environment: one op's extrinsics, and a place to run its check.
struct Env<'a> {
	extrinsics: &'a [Vec<u8>],
	runner: &'a dyn Runner,
	used: Cell<Option<Gas>>,
	failed: RefCell<Option<ToolError>>,
}

impl RefineEnv for Env<'_> {
	fn extrinsic(&self, index: usize) -> Option<Vec<u8>> {
		self.extrinsics.get(index).cloned()
	}

	fn extrinsic_hash(&self, index: usize) -> Option<Hash> {
		self.extrinsics.get(index).map(|x| blake2b256(x))
	}

	fn run_check(&self, blob: &[u8], args: &[u8], gas: Gas) -> std::result::Result<(), Rejection> {
		match self.runner.run(blob, args, gas) {
			Ok((result, used)) => {
				self.used.set(Some(used));
				result
			},
			Err(e) => {
				*self.failed.borrow_mut() = Some(e);
				Err(Rejection::BadCheckBlob)
			},
		}
	}
}

/// Refine `op`: what it comes to, and the gas its check used, if it ran one. An error if the check
/// couldn't be run, which says nothing of the op.
pub fn refine(op: Op, extrinsics: &[Vec<u8>], service: u32, runner: &dyn Runner) -> Result<(Verified, Option<Gas>)> {
	let env = Env { extrinsics, runner, used: Cell::new(None), failed: RefCell::new(None) };
	let verified = witness_rules::refine(&env, service, op);
	match env.failed.take() {
		Some(e) => Err(e),
		None => Ok((verified, env.used.get())),
	}
}

/// Why refine refused an op, in words.
pub fn why(rejection: &Rejection) -> String {
	use witness_types::CheckFailure::*;
	match rejection {
		Rejection::CheckFailed(False) => "the check said no",
		Rejection::CheckFailed(Panic) => "the check panicked, as many do on malformed input",
		Rejection::CheckFailed(OutOfGas) => "the check ran out of the gas it's allowed",
		Rejection::CheckFailed(PageFault) => "the check touched memory it doesn't have",
		Rejection::CheckFailed(HostCall) => "the check made a host call, which checks may not",
		Rejection::BadCheckBlob => "the check isn't a valid program, or needs more memory than checks get",
		Rejection::BadTrustedRef => "what it trusts doesn't cover the bounty's attested blobs, or names a subject twice or not there",
		Rejection::ForeignAttestation => "it trusts attestations by another check, or with other params",
		Rejection::BlobsTooLarge => "the blobs are too many or too big",
		other => return format!("{other:?}"),
	}
	.into()
}
