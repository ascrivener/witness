//! [`Chain`] over the simulator: a directory that several servers may share.
//!
//! A simulated chain runs checks itself, so submitting happens in a child under the same limits as
//! any check. Its directory's lock is held for one question at a time.

use crate::{
	chain::{Chain, ChainError, Submitted},
	config::CheckLimits,
	worker::{Died, child, limit_self},
};
use codec::{DecodeAll, Encode};
use std::{
	ffi::OsStr,
	io::{Read, Write},
	path::{Path, PathBuf},
	time::Duration,
};
use witness_sim::{Outcome, Sim};
use witness_types::{MAX_DISCLOSURE_WINDOW, Slot};

/// Time given to submitting beyond what a check may take: others may hold the chain.
const GRACE: u64 = 60;

pub struct SimChain {
	dir: PathBuf,
	program: PathBuf,
	limits: CheckLimits,
}

fn unavailable(e: impl ToString) -> ChainError {
	ChainError::Unavailable(e.to_string())
}

impl SimChain {
	/// The chain in `dir`, which must have the witness service.
	pub fn open(dir: &Path, service: u32, program: PathBuf, limits: CheckLimits) -> Result<SimChain, ChainError> {
		if service != witness_sim::SERVICE {
			return Err(ChainError::Unusable(format!("a simulated chain's witness service is {}", witness_sim::SERVICE)));
		}
		if !dir.is_dir() || !Sim::open(dir).map_err(unavailable)?.has_service() {
			return Err(ChainError::Unusable(format!("there is no simulated chain in {}: witness-mcp init makes one", dir.display())));
		}
		let dir = std::fs::canonicalize(dir).map_err(unavailable)?;
		Ok(SimChain { dir, program, limits })
	}

	fn sim(&self) -> Result<Sim, ChainError> {
		Sim::open(&self.dir).map_err(unavailable)
	}
}

impl Chain for SimChain {
	fn slot(&mut self) -> Result<Slot, ChainError> {
		Ok(self.sim()?.slot())
	}

	fn storage(&mut self, key: &[u8]) -> Result<Option<Vec<u8>>, ChainError> {
		Ok(self.sim()?.storage(key))
	}

	fn submit(&mut self, payload: &[u8], extrinsics: &[Vec<u8>]) -> Result<Submitted, ChainError> {
		let limits = CheckLimits { seconds: self.limits.seconds.saturating_add(GRACE), ..self.limits };
		match child(&self.program, "sim-submit", &[self.dir.as_os_str()], (payload, extrinsics).encode(), limits) {
			Ok(answer) => match std::result::Result::<(u8, String), String>::decode_all(&mut &answer[..]) {
				Ok(Ok((0, _))) => Ok(Submitted::Applied),
				Ok(Ok((_, why))) => Ok(Submitted::Rejected(why)),
				Ok(Err(why)) => Err(ChainError::Unavailable(why)),
				Err(_) => Ok(Submitted::Unknown),
			},
			Err(Died::NotRun(why)) => Err(ChainError::Unavailable(why)),
			// It may have died just after changing the chain.
			Err(Died::TimedOut | Died::Crashed) => Ok(Submitted::Unknown),
		}
	}

	/// Nobody else passes the time, so this does: at once, and at most the longest wait there is.
	fn wait_for_slot(&mut self, slot: Slot, _at_most: Duration) -> Result<Slot, ChainError> {
		let mut sim = self.sim()?;
		match slot.saturating_sub(sim.slot()).min(MAX_DISCLOSURE_WINDOW) {
			0 => Ok(sim.slot()),
			slots => sim.pass_slots(slots).map_err(unavailable),
		}
	}
}

/// `sim-submit MEMORY_MB SECONDS DIR`, with the payload and extrinsics on stdin. Answers whether it
/// was applied (0) or not (1) and why, or that it couldn't be tried.
pub fn submit_main(memory_mb: u64, seconds: u64, dir: &OsStr) -> std::io::Result<()> {
	limit_self(memory_mb, seconds)?;
	let mut input = Vec::new();
	std::io::stdin().lock().read_to_end(&mut input)?;
	let item = <(Vec<u8>, Vec<Vec<u8>>)>::decode_all(&mut &input[..]).map_err(std::io::Error::other)?;
	drop(input);
	let outcome = Sim::open(Path::new(dir)).and_then(|mut sim| sim.submit_all(&[item]));
	let answer: std::result::Result<(u8, String), String> = outcome.and_then(|mut outcomes| match outcomes.remove(0) {
		Outcome::Applied => Ok((0, String::new())),
		Outcome::CouldntRun(why) => Err(format!("the check couldn't be run: {why}")),
		outcome => Ok((1, outcome.to_string())),
	});
	std::io::stdout().lock().write_all(&answer.encode())
}
